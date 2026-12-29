#!/bin/sh
# The Coldcard driver against Coldcard's own firmware in Coinkite's
# simulator (packaging/coldcard-emu, pinned by commit): a new Mk5 and a new
# Q, each in a container of its own, talking over a Unix socket in a shared
# volume.
. "$(dirname "$0")/common.sh"
builder
docker build -q -t gallium-coldcard-emu packaging/coldcard-emu >/dev/null
docker volume create gallium-coldcard-sock >/dev/null
trap 'docker rm -f gallium-coldcard >/dev/null 2>&1' EXIT
run "cargo build --locked -q -p gallium-hw-coldcard --features emulator --example coldcard"
for model in mk5 q1; do
  docker rm -f gallium-coldcard >/dev/null 2>&1 || true
  docker run -d --name gallium-coldcard -v gallium-coldcard-sock:/sock gallium-coldcard-emu "--$model" \
    --seed "all all all all all all all all all all all all" --set chain=BTC >/dev/null
  ready=
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    docker logs gallium-coldcard 2>&1 | grep -q '^Start: mainline' && ready=1 && break
    sleep 1
  done
  [ -n "$ready" ] || { echo "the simulator did not start" >&2; docker logs gallium-coldcard >&2; exit 1; }
  echo "== $model"
  RUN_ENV="-v gallium-coldcard-sock:/sock" run "timeout 300 /target/debug/examples/coldcard /sock/ckcc-simulator.sock" ||
    { docker logs --tail 60 gallium-coldcard >&2; exit 1; }
done
