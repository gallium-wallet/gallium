#!/bin/sh
# trezor-sim.sh [MODEL…]: the Trezor driver against Trezor's emulators
# (T1B1 T2T1 T3B1 T3T1 T3W1, and with the last firmware tried that cannot
# sort a multisig's keys T1B1-1.12.1 T2T1-2.7.2; default all): release
# builds for x86-64 Linux (the debug link included), downloaded once to
# target/sim/trezor with checksums taken when pinned. The Safe 7 also needs Tropic Square's
# secure element model (tvl) and its configuration, as trezor-user-env
# runs them.
. "$(dirname "$0")/common.sh"
TREZOR_EMU=https://data.trezor.io/dev/firmware/releases/emulators-new
TREZOR_EMUS="
T1B1 trezor-emu-legacy-T1B1-v1.15.0 25a7c567ae05c00ea5d345417b9e62183750b761ea9bd915d41f4904ca9d5b79
T1B1-1.12.1 trezor-emu-legacy-T1B1-v1.12.1 2038f417153bc07eafd51786910c5fac4019d086cc14d74f6e3489720553bd4e
T2T1-2.7.2 trezor-emu-core-T2T1-v2.7.2 8d390c5489bda568a7d5a8832e7994ce13d8ecac99e538452f9a39999df248c4
T2T1 trezor-emu-core-T2T1-v2.13.2 a5f70890c439e89b119916902f0cacdcf91e5eda892be0a10534abf36b1cdc13
T3B1 trezor-emu-core-T3B1-v2.13.2 19c5d91082096328760ecd46af94c1bef1f135f90a703476b001ba12d09f5ce8
T3T1 trezor-emu-core-T3T1-v2.13.2 d77c7699d66edd3c70c7134bba3e5d0aeea3d04bc57e4a8786901ef5c6abd806
T3W1 trezor-emu-core-T3W1-v2.13.2 49c74dff627f3c7a0fb85620043a4435a13ff603a6e26f07eb64955188b1c1ef
"
TVL=https://github.com/tropicsquare/ts-tvl/releases/download/2.5/tvl-2.5-py3-none-any.whl
TVL_SHA256=c51c5dd35a6e075d9dd71c17abba53f4669d54cb4b96500295ee279a9c192ed2
TROPIC_CONFIG=https://raw.githubusercontent.com/trezor/trezor-user-env/a1aa2a2164f9b23b9894a419f9baffcbe494bab9/tropic_model/configs/current.yml
TROPIC_CONFIG_SHA256=deae849d718309600696201a74c6013e772798b74ebd3ded640f02a2264109e3

builder
d=target/sim/trezor
mkdir -p $d/tropic $d/image
models=${*:-T1B1-1.12.1 T1B1 T2T1-2.7.2 T2T1 T3B1 T3T1 T3W1}
for m in $models; do
  line=$(echo "$TREZOR_EMUS" | grep "^$m ") || { echo "unknown Trezor model $m" >&2; exit 1; }
  set -- $line
  fetch "$TREZOR_EMU/${1%%-*}/$2" "$d/$2" "$3"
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
  RUN_NET=container:gallium-trezor-emu run "timeout 600 /target/debug/examples/emulator ${m%%-*}" \
    || { failed="$failed $m"; docker logs --tail 30 gallium-trezor-emu >&2; }
done
[ -z "$failed" ] || { echo "failed:$failed" >&2; exit 1; }
