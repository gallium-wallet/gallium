#!/bin/sh
# The Keycard driver against Keycard's own applet in a card simulator
# (packaging/keycard-emu, pinned by commit): a new card of each version,
# in a container of its own, talking over a Unix socket in a shared volume.
. "$(dirname "$0")/common.sh"
builder
docker build -q -t gallium-keycard-emu packaging/keycard-emu >/dev/null
docker volume create gallium-keycard-sock >/dev/null
trap 'docker rm -f gallium-keycard >/dev/null 2>&1' EXIT
run "cargo build --locked -q -p gallium-hw-keycard --features emulator --example keycard"
for version in 3.1.2 3.2 4.0.1; do
  docker rm -f gallium-keycard >/dev/null 2>&1 || true
  docker run -d --name gallium-keycard -v gallium-keycard-sock:/sock gallium-keycard-emu "$version" /sock/keycard >/dev/null
  ready=
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    docker logs gallium-keycard 2>&1 | grep -q '^ready' && ready=1 && break
    sleep 1
  done
  [ -n "$ready" ] || { echo "the simulator did not start" >&2; docker logs gallium-keycard >&2; exit 1; }
  echo "== applet $version"
  RUN_ENV="-v gallium-keycard-sock:/sock" run "timeout 300 /target/debug/examples/keycard /sock/keycard $version"
done
