#!/bin/sh
# ledger.sh sim|emulator|stop
#   sim       the Ledger driver against Ledger's Speculos emulator
#   emulator  Speculos with the Bitcoin app for demo mode: APDU port 9999,
#             its screen and buttons at http://127.0.0.1:5000
#   stop      stops that emulator
# Its Bitcoin app (Test app 2.4.2 for Nano S Plus) is built from source at
# the release tag, with the app builder of that time, once into
# target/sim/ledger; both images are pinned.
. "$(dirname "$0")/common.sh"
LEDGER_APP_TAG=2.4.2
LEDGER_APP_COMMIT=2c7956fe566bd7f6f690288130033441fabc5f10
LEDGER_BUILDER=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-builder-lite@sha256:480fc6d51fb8ec349b0179e07d443302b80c5098f94a482fca2ef3bd9264c8a9
SPECULOS=ghcr.io/ledgerhq/speculos@sha256:56c7ec84c903147dac28e68706d3241218a3d9beb9562dd4a8c02947b2a24f47
# The test seed (Trezor's and many others'): known keys, never real coins.
TEST_SEED="all all all all all all all all all all all all"

# ledger_app: target/sim/ledger/{mainnet,testnet}-nanosp.elf, built once.
ledger_app() {
  d=target/sim/ledger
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
  docker run -d --name "$1" ${3:-} -v "$PWD/target/sim/ledger":/apps:ro "$SPECULOS" \
    --model nanosp "/apps/$2" --display headless --apdu-port 9999 --api-port 5000 \
    --seed "$TEST_SEED" >/dev/null
}

case ${1:-} in
  sim)
    builder
    ledger_app
    run 'cargo build --locked -p gallium-hw-ledger --features emulator --example speculos'
    speculos gallium-speculos testnet-nanosp.elf
    trap 'docker rm -f gallium-speculos >/dev/null 2>&1' EXIT
    RUN_NET=container:gallium-speculos run 'timeout 600 /target/debug/examples/speculos 9999 5000'
    ;;
  emulator)
    ledger_app
    speculos gallium-ledger-emulator mainnet-nanosp.elf "-p 127.0.0.1:9999:9999 -p 127.0.0.1:5000:5000"
    echo "Ledger emulator (Bitcoin app $LEDGER_APP_TAG, Nano S Plus, test seed) running:"
    echo "  APDU port 127.0.0.1:9999; screen and buttons: http://127.0.0.1:5000"
    echo "  dist/Gallium.app/Contents/MacOS/gallium-launcher --demo --ledger-emulator 9999"
    echo "  make ledger-emulator-stop   when done"
    ;;
  stop)
    docker rm -f gallium-ledger-emulator >/dev/null 2>&1 || true
    echo "Ledger emulator stopped."
    ;;
  *) echo "usage: ledger.sh sim|emulator|stop" >&2; exit 2 ;;
esac
