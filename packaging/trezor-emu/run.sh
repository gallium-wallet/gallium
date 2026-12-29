#!/bin/sh
# run.sh EMULATOR: starts /sim/EMULATOR headless on UDP 21324 (debug link
# 21325), with a fresh profile; the Safe 7 (T3W1) also gets the Tropic
# model it needs, on port 28992.
set -eu
emu=$1
mkdir -p /profile
cd /profile
case "$emu" in
  *T3W1*)
    /tvl/bin/model_server tcp -c /sim/tropic/model.yml -p 28992 -o /profile/tropic-out.yml \
      >/profile/tropic.log 2>&1 &
    sleep 4 ;;
esac
export SDL_VIDEODRIVER=dummy TREZOR_PROFILE_DIR=/profile TREZOR_DISABLE_ANIMATION=1 \
  TREZOR_DISABLE_FADE=1 TREZOR_UDP_PORT=21324 TROPIC_MODEL_PORT=28992
# The builds expect Nix's loader; Debian's runs them, from that path (the
# older builds have a fixed address and crash when the loader is named).
loader=$(grep -a -o -m1 '/nix/store/[^/]*/lib/ld-linux-x86-64.so.2' "/sim/$emu" | head -n 1)
mkdir -p "$(dirname "$loader")"
ln -sf /lib64/ld-linux-x86-64.so.2 "$loader"
case "$emu" in
  *legacy*) exec "/sim/$emu" ;;
  *) exec "/sim/$emu" -O0 -X heapsize=20M -m main ;;
esac
