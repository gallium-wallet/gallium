#!/bin/sh
# Builds Gallium in Docker; nothing but Docker is needed on the host.
#
#   ./build.sh            macOS (Apple Silicon): dist/Gallium.app, signed ad hoc
#                         with the hardened runtime (SIGN_IDENTITY and
#                         NOTARY_PROFILE: Developer ID and notarized, see
#                         sign_macos)
#   ./build.sh demo       the same, then starts it with --demo
#   ./build.sh signer     the same, then opens the signer device preview
#   ./build.sh check      rustfmt check, clippy (deny warnings) and tests
#   ./build.sh linux      Linux x86_64 + aarch64 (glibc 2.17+): dist/linux-*/gallium
#   ./build.sh windows    Windows x86_64 + arm64: dist/windows-*/gallium.exe
#   ./build.sh shots      render every window headlessly to dist/shots/*.png
#                         (and the signer's screens to dist/signer-shots/)
#   ./build.sh sim        the BitBox02 driver against BitBox's firmware
#                         simulator (downloaded once to dist/sim, checksum
#                         checked; runs as x86-64 in Docker)
#   ./build.sh fuzz [T] [S]  run fuzz target T (default: all) for S seconds
#                         each (default 60); crashes land in fuzz/artifacts/
#   ./build.sh all        check, macos, linux, windows
#   ./build.sh shell      a shell in the build container
#
# Cargo registry, build output and zig cache live in Docker volumes
# (gallium-*), so rebuilds are incremental. Version: packaging/app.conf.
set -eu
cd "$(dirname "$0")"
. packaging/app.conf

IMAGE=gallium-builder
mkdir -p dist

targets=${*:-macos}
[ "$targets" = all ] && targets="check macos linux windows"

builder() {
  docker build -q -t "$IMAGE" . >/dev/null
}

# run <shell script>: runs in the build container with the repo at /src.
run() {
  tty=; [ -t 1 ] && tty=-t
  docker run --rm $tty ${RUN_NET:+--network "$RUN_NET"} \
    -v "$PWD":/src \
    -v gallium-cargo-registry:/usr/local/cargo/registry \
    -v gallium-cargo-git:/usr/local/cargo/git \
    -v gallium-target:/target \
    -v gallium-cache:/root/.cache \
    -e VERSION="$VERSION" -e BUNDLE_ID="$BUNDLE_ID" \
    "$IMAGE" sh -euc "$1"
}

build_check() {
  builder
  run '
    echo "== fmt";    cargo fmt --all --check
    echo "== clippy"; cargo clippy --workspace --all-targets --locked -- -D warnings
                      GALLIUM_STYLE=cupertino cargo clippy -p gallium-gui --features screenshot --locked -- -D warnings
                      cargo clippy -p gallium-signer --features screenshot --locked -- -D warnings
                      # The camera only builds for macOS; USB has a macOS backend of its own.
                      cargo-zigbuild clippy -p gallium-camera -p gallium-usb -p gallium-hw-bitbox -p gallium-signer --target aarch64-apple-darwin --locked -- -D warnings
    echo "== test";   cargo test --workspace --locked
  '
}

# The BitBox02 simulator: the vendor's firmware built for Linux, with a
# fixed test seed; it confirms every screen by itself. Version and checksum
# as listed in bitbox-api's tests (tests/simulators.json).
BITBOX_SIM=https://github.com/BitBoxSwiss/bitbox02-firmware/releases/download/firmware%2Fv9.29.0/bitbox02-multi-v9.29.0-simulator1.0.0-linux-amd64
BITBOX_SIM_SHA256=4680422baba4be26ad3d72ff3e6cc3c1d7cb95f5c4cb95f5acdf653a5bee53ed

build_sim() {
  builder
  run "
    mkdir -p dist/sim
    [ -f dist/sim/bitbox02 ] || curl -sSfL -o dist/sim/bitbox02 '$BITBOX_SIM'
    echo '$BITBOX_SIM_SHA256  dist/sim/bitbox02' | sha256sum -c --quiet || { rm -f dist/sim/bitbox02; exit 1; }
    chmod +x dist/sim/bitbox02
    cargo build --locked -p gallium-hw-bitbox --features simulator --example simulator
  "
  docker rm -f gallium-bbsim >/dev/null 2>&1 || true
  docker run -d --name gallium-bbsim --platform linux/amd64 -v "$PWD/dist/sim":/sim:ro \
    debian:bookworm-slim /sim/bitbox02 >/dev/null
  trap 'docker rm -f gallium-bbsim >/dev/null 2>&1' EXIT
  RUN_NET=container:gallium-bbsim run 'timeout 180 /target/debug/examples/simulator'
}

build_fuzz() {
  builder
  run "FUZZ_TARGET='$1' FUZZ_SECONDS='$2' sh fuzz/run.sh"
}

build_shots() {
  builder
  run '
    rm -rf dist/shots
    GALLIUM_STYLE=${GALLIUM_STYLE:-cupertino} cargo run --release --locked -p gallium-gui --features screenshot -- --screenshot dist/shots
    rm -rf dist/signer-shots
    cargo run --release --locked -p gallium-signer --features screenshot -- --screenshot dist/signer-shots
  '
}

build_macos() {
  builder
  run '
    echo "== build (macOS aarch64)"
    cargo zigbuild --release --locked -p gallium-gui -p gallium-signer --target aarch64-apple-darwin
    # icon <svg> <out.icns>
    icon() {
      tmp=$(mktemp -d)
      for px in 16 32 128 256 512; do rsvg-convert -w $px -h $px "$1" -o $tmp/$px.png; done
      png2icns "$2" $tmp/*.png >/dev/null
      rm -rf $tmp
    }
    app=dist/Gallium.app/Contents
    rm -rf dist/Gallium.app
    mkdir -p $app/MacOS $app/Resources
    sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Info.plist >$app/Info.plist
    cp /target/aarch64-apple-darwin/release/gallium $app/MacOS/
    icon assets/icon.svg $app/Resources/AppIcon.icns
    # The signer: its own small app inside this one (own name, icon, process).
    sig="$app/Helpers/Gallium Signer.app/Contents"
    mkdir -p "$sig/MacOS" "$sig/Resources"
    sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Signer-Info.plist >"$sig/Info.plist"
    cp /target/aarch64-apple-darwin/release/gallium-signer "$sig/MacOS/"
    icon assets/signer-icon.svg "$sig/Resources/AppIcon.icns"
  '
  if command -v codesign >/dev/null; then
    sign_macos
  else
    echo "codesign not found: dist/Gallium.app is unsigned and will not start on Apple Silicon" >&2
  fi
}

# Signs on the Mac, inside out, both with the hardened runtime and no
# entitlements but the camera (packaging/macos/*.entitlements; macOS
# checks the outer app's, and only the signer opens it):
# other programs cannot attach to, inject into or read the memory of
# either process.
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
    "dist/Gallium.app/Contents/Helpers/Gallium Signer.app"
  codesign "$@" --entitlements packaging/macos/app.entitlements dist/Gallium.app
  codesign --verify --strict --deep dist/Gallium.app
  if [ -n "${NOTARY_PROFILE:-}" ]; then
    [ "$id" != - ] || { echo "NOTARY_PROFILE needs SIGN_IDENTITY" >&2; exit 2; }
    rm -f dist/Gallium.zip
    ditto -c -k --keepParent dist/Gallium.app dist/Gallium.zip
    xcrun notarytool submit dist/Gallium.zip --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple dist/Gallium.app
    rm dist/Gallium.zip
  fi
  # The signer checks the result itself: network, programs, debugging.
  "dist/Gallium.app/Contents/Helpers/Gallium Signer.app/Contents/MacOS/gallium-signer" --self-check
}

build_linux() {
  builder
  run '
    for arch in x86_64 aarch64; do
      echo "== build (Linux $arch, glibc 2.17)"
      cargo zigbuild --release --locked -p gallium-gui -p gallium-signer --target $arch-unknown-linux-gnu.2.17
      mkdir -p dist/linux-$arch
      cp /target/$arch-unknown-linux-gnu/release/gallium /target/$arch-unknown-linux-gnu/release/gallium-signer dist/linux-$arch/
      (cd dist/linux-$arch && sha256sum gallium gallium-signer >SHA256SUMS)
    done
  '
}

build_windows() {
  builder
  run '
    for t in x86_64-pc-windows-gnu aarch64-pc-windows-gnullvm; do
      echo "== build ($t)"
      cargo zigbuild --release --locked -p gallium-gui -p gallium-signer --target $t
      out=dist/windows-${t%%-*}
      mkdir -p $out
      cp /target/$t/release/gallium.exe /target/$t/release/gallium-signer.exe $out/
      (cd $out && sha256sum gallium.exe gallium-signer.exe >SHA256SUMS)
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
    demo) build_macos; exec dist/Gallium.app/Contents/MacOS/gallium --demo ;;
    signer) build_macos; exec "dist/Gallium.app/Contents/Helpers/Gallium Signer.app/Contents/MacOS/gallium-signer" --preview ;;
    linux) build_linux ;;
    sim) build_sim ;;
    windows) build_windows ;;
    shell) builder; docker run --rm -it -v "$PWD":/src \
             -v gallium-cargo-registry:/usr/local/cargo/registry \
             -v gallium-cargo-git:/usr/local/cargo/git \
             -v gallium-target:/target -v gallium-cache:/root/.cache "$IMAGE" bash ;;
    *) echo "unknown target $t (want check, shots, macos, demo, signer, linux, windows, sim, fuzz, all or shell)" >&2; exit 2 ;;
  esac
done
