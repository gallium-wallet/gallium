#!/bin/sh
# Builds Illidium in Docker; nothing but Docker is needed on the host.
#
#   ./build.sh            macOS (Apple Silicon): dist/Illidium.app, signed ad hoc
#                         with the hardened runtime (SIGN_IDENTITY and
#                         NOTARY_PROFILE: Developer ID and notarized, see
#                         sign_macos)
#   ./build.sh demo       the same, then starts it with --demo
#   ./build.sh signer     the same, then opens the signer device preview
#   ./build.sh check      rustfmt check, clippy (deny warnings) and tests
#   ./build.sh linux      Linux x86_64 + aarch64 (glibc 2.17+): dist/linux-*/illidium
#   ./build.sh windows    Windows x86_64 + arm64: dist/windows-*/illidium.exe
#   ./build.sh shots      render every window headlessly to dist/shots/*.png
#                         (and the signer's screens to dist/signer-shots/)
#   ./build.sh fuzz [T] [S]  run fuzz target T (default: all) for S seconds
#                         each (default 60); crashes land in fuzz/artifacts/
#   ./build.sh all        check, macos, linux, windows
#   ./build.sh shell      a shell in the build container
#
# Cargo registry, build output and zig cache live in Docker volumes
# (illidium-*), so rebuilds are incremental. Version: packaging/app.conf.
set -eu
cd "$(dirname "$0")"
. packaging/app.conf

IMAGE=illidium-builder
mkdir -p dist

targets=${*:-macos}
[ "$targets" = all ] && targets="check macos linux windows"

builder() {
  docker build -q -t "$IMAGE" . >/dev/null
}

# run <shell script>: runs in the build container with the repo at /src.
run() {
  tty=; [ -t 1 ] && tty=-t
  docker run --rm $tty \
    -v "$PWD":/src \
    -v illidium-cargo-registry:/usr/local/cargo/registry \
    -v illidium-cargo-git:/usr/local/cargo/git \
    -v illidium-target:/target \
    -v illidium-cache:/root/.cache \
    -e VERSION="$VERSION" -e BUNDLE_ID="$BUNDLE_ID" \
    "$IMAGE" sh -euc "$1"
}

build_check() {
  builder
  run '
    echo "== fmt";    cargo fmt --all --check
    echo "== clippy"; cargo clippy --workspace --all-targets --locked -- -D warnings
                      ILLIDIUM_STYLE=cupertino cargo clippy -p illidium-gui --features screenshot --locked -- -D warnings
                      cargo clippy -p illidium-signer --features screenshot --locked -- -D warnings
    echo "== test";   cargo test --workspace --locked
  '
}

build_fuzz() {
  builder
  run "FUZZ_TARGET='$1' FUZZ_SECONDS='$2' sh fuzz/run.sh"
}

build_shots() {
  builder
  run '
    rm -rf dist/shots
    ILLIDIUM_STYLE=${ILLIDIUM_STYLE:-cupertino} cargo run --release --locked -p illidium-gui --features screenshot -- --screenshot dist/shots
    rm -rf dist/signer-shots
    cargo run --release --locked -p illidium-signer --features screenshot -- --screenshot dist/signer-shots
  '
}

build_macos() {
  builder
  run '
    echo "== build (macOS aarch64)"
    cargo zigbuild --release --locked -p illidium-gui -p illidium-signer --target aarch64-apple-darwin
    # icon <svg> <out.icns>
    icon() {
      tmp=$(mktemp -d)
      for px in 16 32 128 256 512; do rsvg-convert -w $px -h $px "$1" -o $tmp/$px.png; done
      png2icns "$2" $tmp/*.png >/dev/null
      rm -rf $tmp
    }
    app=dist/Illidium.app/Contents
    rm -rf dist/Illidium.app
    mkdir -p $app/MacOS $app/Resources
    sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Info.plist >$app/Info.plist
    cp /target/aarch64-apple-darwin/release/illidium $app/MacOS/
    icon assets/icon.svg $app/Resources/AppIcon.icns
    # The signer: its own small app inside this one (own name, icon, process).
    sig="$app/Helpers/Illidium Signer.app/Contents"
    mkdir -p "$sig/MacOS" "$sig/Resources"
    sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Signer-Info.plist >"$sig/Info.plist"
    cp /target/aarch64-apple-darwin/release/illidium-signer "$sig/MacOS/"
    icon assets/signer-icon.svg "$sig/Resources/AppIcon.icns"
  '
  if command -v codesign >/dev/null; then
    sign_macos
  else
    echo "codesign not found: dist/Illidium.app is unsigned and will not start on Apple Silicon" >&2
  fi
}

# Signs on the Mac, inside out, both with the hardened runtime and no
# entitlements (packaging/macos/*.entitlements): other programs cannot
# attach to, inject into or read the memory of either process.
#   default             ad hoc: runs on this Mac only
#   SIGN_IDENTITY=…     a "Developer ID Application: …" identity from the
#                       keychain, with a secure timestamp: runs on any Mac
#   NOTARY_PROFILE=…    with SIGN_IDENTITY: also notarize (xcrun notarytool,
#                       a keychain profile made with `notarytool
#                       store-credentials`) and staple the ticket
sign_macos() {
  id=${SIGN_IDENTITY:--}
  set -- -f -o runtime -s "$id"
  [ "$id" = - ] || set -- "$@" --timestamp
  codesign "$@" --entitlements packaging/macos/signer.entitlements \
    "dist/Illidium.app/Contents/Helpers/Illidium Signer.app"
  codesign "$@" --entitlements packaging/macos/app.entitlements dist/Illidium.app
  codesign --verify --strict --deep dist/Illidium.app
  if [ -n "${NOTARY_PROFILE:-}" ]; then
    [ "$id" != - ] || { echo "NOTARY_PROFILE needs SIGN_IDENTITY" >&2; exit 2; }
    rm -f dist/Illidium.zip
    ditto -c -k --keepParent dist/Illidium.app dist/Illidium.zip
    xcrun notarytool submit dist/Illidium.zip --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple dist/Illidium.app
    rm dist/Illidium.zip
  fi
  # The signer checks the result itself: network, programs, debugging.
  "dist/Illidium.app/Contents/Helpers/Illidium Signer.app/Contents/MacOS/illidium-signer" --self-check
}

build_linux() {
  builder
  run '
    for arch in x86_64 aarch64; do
      echo "== build (Linux $arch, glibc 2.17)"
      cargo zigbuild --release --locked -p illidium-gui -p illidium-signer --target $arch-unknown-linux-gnu.2.17
      mkdir -p dist/linux-$arch
      cp /target/$arch-unknown-linux-gnu/release/illidium /target/$arch-unknown-linux-gnu/release/illidium-signer dist/linux-$arch/
      (cd dist/linux-$arch && sha256sum illidium illidium-signer >SHA256SUMS)
    done
  '
}

build_windows() {
  builder
  run '
    for t in x86_64-pc-windows-gnu aarch64-pc-windows-gnullvm; do
      echo "== build ($t)"
      cargo zigbuild --release --locked -p illidium-gui -p illidium-signer --target $t
      out=dist/windows-${t%%-*}
      mkdir -p $out
      cp /target/$t/release/illidium.exe /target/$t/release/illidium-signer.exe $out/
      (cd $out && sha256sum illidium.exe illidium-signer.exe >SHA256SUMS)
    done
  '
}

if [ "${1:-}" = fuzz ]; then
  t=${2:-all}; [ "$t" = all ] && t=
  build_fuzz "$t" "${3:-60}"
  exit
fi

for t in $targets; do
  case $t in
    check) build_check ;;
    shots) build_shots ;;
    macos) build_macos ;;
    demo) build_macos; exec dist/Illidium.app/Contents/MacOS/illidium --demo ;;
    signer) build_macos; exec "dist/Illidium.app/Contents/Helpers/Illidium Signer.app/Contents/MacOS/illidium-signer" --preview ;;
    linux) build_linux ;;
    windows) build_windows ;;
    shell) builder; docker run --rm -it -v "$PWD":/src \
             -v illidium-cargo-registry:/usr/local/cargo/registry \
             -v illidium-cargo-git:/usr/local/cargo/git \
             -v illidium-target:/target -v illidium-cache:/root/.cache "$IMAGE" bash ;;
    *) echo "unknown target $t (want check, shots, macos, demo, signer, linux, windows, fuzz, all or shell)" >&2; exit 2 ;;
  esac
done
