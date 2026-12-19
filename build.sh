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
#   ./build.sh trezor-sim [M…]  the Trezor driver against Trezor's emulators
#                         (models T1B1 T2T1 T3B1 T3T1 T3W1, default all;
#                         release builds downloaded once to dist/sim/trezor,
#                         checksum checked; run as x86-64 in Docker)
#   ./build.sh ledger-sim the Ledger driver against Ledger's Speculos emulator
#                         (Bitcoin Test app 2.4.2 for Nano S Plus, built
#                         once with Ledger's app builder into dist/sim/ledger)
#   ./build.sh ledger-emulator [stop]  starts (or stops) Speculos with the
#                         Bitcoin app for demo mode: APDU port 9999, its
#                         screen and buttons at http://127.0.0.1:5000; then
#                         dist/Gallium.app/Contents/MacOS/gallium --demo
#                         --ledger-emulator 9999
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
                      cargo-zigbuild clippy -p gallium-camera -p gallium-usb -p gallium-hw-bitbox -p gallium-hw-trezor -p gallium-hw-ledger -p gallium-signer --target aarch64-apple-darwin --locked -- -D warnings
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

# Trezor's emulators: release builds for x86-64 Linux (the debug link
# included), with checksums taken when pinned. The Safe 7 also needs
# Tropic Square's secure element model (tvl) and its configuration, as
# trezor-user-env runs them.
TREZOR_EMU=https://data.trezor.io/dev/firmware/releases/emulators-new
TREZOR_EMUS="
T1B1 trezor-emu-legacy-T1B1-v1.15.0 25a7c567ae05c00ea5d345417b9e62183750b761ea9bd915d41f4904ca9d5b79
T2T1 trezor-emu-core-T2T1-v2.13.2 a5f70890c439e89b119916902f0cacdcf91e5eda892be0a10534abf36b1cdc13
T3B1 trezor-emu-core-T3B1-v2.13.2 19c5d91082096328760ecd46af94c1bef1f135f90a703476b001ba12d09f5ce8
T3T1 trezor-emu-core-T3T1-v2.13.2 d77c7699d66edd3c70c7134bba3e5d0aeea3d04bc57e4a8786901ef5c6abd806
T3W1 trezor-emu-core-T3W1-v2.13.2 49c74dff627f3c7a0fb85620043a4435a13ff603a6e26f07eb64955188b1c1ef
"
TVL=https://github.com/tropicsquare/ts-tvl/releases/download/2.5/tvl-2.5-py3-none-any.whl
TVL_SHA256=c51c5dd35a6e075d9dd71c17abba53f4669d54cb4b96500295ee279a9c192ed2
TROPIC_CONFIG=https://raw.githubusercontent.com/trezor/trezor-user-env/a1aa2a2164f9b23b9894a419f9baffcbe494bab9/tropic_model/configs/current.yml
TROPIC_CONFIG_SHA256=deae849d718309600696201a74c6013e772798b74ebd3ded640f02a2264109e3

# fetch URL FILE SHA256: downloads once, then checks.
fetch() {
  [ -f "$2" ] || curl -sSfL -o "$2" "$1"
  echo "$3  $2" | shasum -a 256 -c --quiet - || { rm -f "$2"; echo "checksum of $2 differs" >&2; exit 1; }
}

build_trezor_sim() {
  builder
  d=dist/sim/trezor
  mkdir -p $d/tropic $d/image
  models=${*:-T1B1 T2T1 T3B1 T3T1 T3W1}
  for m in $models; do
    line=$(echo "$TREZOR_EMUS" | grep "^$m ") || { echo "unknown Trezor model $m" >&2; exit 1; }
    set -- $line
    fetch "$TREZOR_EMU/$1/$2" "$d/$2" "$3"
    chmod +x "$d/$2"
  done
  fetch "$TROPIC_CONFIG" $d/tropic/model.yml "$TROPIC_CONFIG_SHA256"
  fetch "$TVL" $d/image/tvl-2.5-py3-none-any.whl "$TVL_SHA256"
  cp packaging/trezor-emu/Dockerfile packaging/trezor-emu/run.sh $d/image/
  docker build -q --platform linux/amd64 -t gallium-trezor-emu $d/image >/dev/null
  run 'cargo build --locked -p gallium-hw-trezor --features emulator --example emulator'
  trap 'docker rm -f gallium-trezor-emu >/dev/null 2>&1' EXIT
  failed=
  for m in $models; do
    set -- $(echo "$TREZOR_EMUS" | grep "^$m ")
    docker rm -f gallium-trezor-emu >/dev/null 2>&1 || true
    docker run -d --name gallium-trezor-emu --platform linux/amd64 \
      -v "$PWD/$d":/sim:ro gallium-trezor-emu "$2" >/dev/null
    RUN_NET=container:gallium-trezor-emu run "timeout 600 /target/debug/examples/emulator $m" \
      || { failed="$failed $m"; docker logs --tail 30 gallium-trezor-emu >&2; }
  done
  [ -z "$failed" ] || { echo "failed:$failed" >&2; exit 1; }
}

# Ledger: its Bitcoin app (built from source at the release tag, with the
# app builder of that time) in its emulator, both images pinned.
LEDGER_APP_TAG=2.4.2
LEDGER_APP_COMMIT=2c7956fe566bd7f6f690288130033441fabc5f10
LEDGER_BUILDER=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-builder-lite@sha256:480fc6d51fb8ec349b0179e07d443302b80c5098f94a482fca2ef3bd9264c8a9
SPECULOS=ghcr.io/ledgerhq/speculos@sha256:56c7ec84c903147dac28e68706d3241218a3d9beb9562dd4a8c02947b2a24f47
# The test seed (Trezor's and many others'): known keys, never real coins.
TEST_SEED="all all all all all all all all all all all all"

# ledger_app: dist/sim/ledger/{mainnet,testnet}-nanosp.elf, built once.
ledger_app() {
  d=dist/sim/ledger
  mkdir -p $d
  [ -f $d/mainnet-nanosp.elf ] && [ -f $d/testnet-nanosp.elf ] && return
  [ -d $d/app-bitcoin ] || git clone -q --depth 1 --branch $LEDGER_APP_TAG https://github.com/LedgerHQ/app-bitcoin.git $d/app-bitcoin
  [ "$(git -C $d/app-bitcoin rev-parse HEAD)" = $LEDGER_APP_COMMIT ] || { echo "app-bitcoin $LEDGER_APP_TAG is not commit $LEDGER_APP_COMMIT" >&2; exit 1; }
  docker run --rm -v "$PWD/$d/app-bitcoin":/app -w /app "$LEDGER_BUILDER" sh -euc '
    make clean >/dev/null 2>&1; make -j8 BOLOS_SDK=$NANOSP_SDK COIN=bitcoin_testnet >/dev/null; cp bin/app.elf testnet-nanosp.elf
    make clean >/dev/null 2>&1; make -j8 BOLOS_SDK=$NANOSP_SDK COIN=bitcoin >/dev/null; cp bin/app.elf mainnet-nanosp.elf'
  mv $d/app-bitcoin/testnet-nanosp.elf $d/app-bitcoin/mainnet-nanosp.elf $d/
}

# speculos NAME ELF [PORTS]: Speculos in the background, Nano S Plus.
speculos() {
  docker rm -f "$1" >/dev/null 2>&1 || true
  docker run -d --name "$1" ${3:-} -v "$PWD/dist/sim/ledger":/apps:ro "$SPECULOS" \
    --model nanosp "/apps/$2" --display headless --apdu-port 9999 --api-port 5000 \
    --seed "$TEST_SEED" >/dev/null
}

build_ledger_sim() {
  builder
  ledger_app
  run 'cargo build --locked -p gallium-hw-ledger --example speculos'
  speculos gallium-speculos testnet-nanosp.elf
  trap 'docker rm -f gallium-speculos >/dev/null 2>&1' EXIT
  RUN_NET=container:gallium-speculos run 'timeout 600 /target/debug/examples/speculos 9999 5000'
}

build_ledger_emulator() {
  if [ "${1:-}" = stop ]; then
    docker rm -f gallium-ledger-emulator >/dev/null 2>&1 || true
    echo "Ledger emulator stopped."
    return
  fi
  ledger_app
  speculos gallium-ledger-emulator mainnet-nanosp.elf "-p 127.0.0.1:9999:9999 -p 127.0.0.1:5000:5000"
  echo "Ledger emulator (Bitcoin app $LEDGER_APP_TAG, Nano S Plus, test seed) running:"
  echo "  APDU port 127.0.0.1:9999; screen and buttons: http://127.0.0.1:5000"
  echo "  dist/Gallium.app/Contents/MacOS/gallium --demo --ledger-emulator 9999"
  echo "  ./build.sh ledger-emulator stop   when done"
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

if [ "${1:-}" = ledger-emulator ]; then
  build_ledger_emulator "${2:-}"
  exit
fi

if [ "${1:-}" = trezor-sim ]; then
  shift
  build_trezor_sim "$@"
  exit
fi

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
    ledger-sim) build_ledger_sim ;;
    windows) build_windows ;;
    shell) builder; docker run --rm -it -v "$PWD":/src \
             -v gallium-cargo-registry:/usr/local/cargo/registry \
             -v gallium-cargo-git:/usr/local/cargo/git \
             -v gallium-target:/target -v gallium-cache:/root/.cache "$IMAGE" bash ;;
    *) echo "unknown target $t (want check, shots, macos, demo, signer, linux, windows, sim, trezor-sim, ledger-sim, ledger-emulator, fuzz, all or shell)" >&2; exit 2 ;;
  esac
done
