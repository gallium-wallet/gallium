#!/bin/sh
# The TAPSIGNER and SATSCARD code against Coinkite's card emulator
# (emulator/ecard.py, pinned in packaging/cktap-emu): a TAPSIGNER, then a
# SATSCARD, each in a container of its own, talking over a Unix socket in
# a shared volume. The emulator's factory root comes from its own log.
. "$(dirname "$0")/common.sh"
builder
docker build -q -t gallium-cktap-emu packaging/cktap-emu >/dev/null
docker volume create gallium-cktap-sock >/dev/null
trap 'docker rm -f gallium-cktap >/dev/null 2>&1' EXIT
run "cargo build --locked -q -p gallium-hw-cktap --features emulator --example emulator"
for kind in tapsigner satscard; do
  docker rm -f gallium-cktap >/dev/null 2>&1 || true
  flag=; [ $kind = tapsigner ] && flag=-t
  docker run -d --name gallium-cktap -v gallium-cktap-sock:/sock gallium-cktap-emu emulate $flag -p /sock/ecard >/dev/null
  root=
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    root=$(docker logs gallium-cktap 2>&1 | sed -n 's/.*Root cert pubkey today is: //p')
    docker logs gallium-cktap 2>&1 | grep -q "Waiting for new connection" && break
    sleep 1
  done
  [ -n "$root" ] || { echo "the emulator did not start" >&2; docker logs gallium-cktap >&2; exit 1; }
  echo "== $kind"
  RUN_ENV="-v gallium-cktap-sock:/sock" run "timeout 180 /target/debug/examples/emulator $kind /sock/ecard $root"
done
