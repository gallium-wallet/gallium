#!/bin/sh
# The BitBox02 driver against BitBox's firmware simulator: the vendor's
# firmware built for Linux, with a fixed test seed; it confirms every
# screen by itself. Version and checksum as listed in bitbox-api's tests
# (tests/simulators.json). Runs as x86-64 in Docker.
. "$(dirname "$0")/common.sh"
BITBOX_SIM=https://github.com/BitBoxSwiss/bitbox02-firmware/releases/download/firmware%2Fv9.29.0/bitbox02-multi-v9.29.0-simulator1.0.0-linux-amd64
BITBOX_SIM_SHA256=4680422baba4be26ad3d72ff3e6cc3c1d7cb95f5c4cb95f5acdf653a5bee53ed

builder
run "
  mkdir -p target/sim
  [ -f target/sim/bitbox02 ] || curl -sSfL -o target/sim/bitbox02 '$BITBOX_SIM'
  echo '$BITBOX_SIM_SHA256  target/sim/bitbox02' | sha256sum -c --quiet || { rm -f target/sim/bitbox02; exit 1; }
  chmod +x target/sim/bitbox02
  cargo build --locked -p gallium-hw-bitbox --features simulator --example simulator
"
docker rm -f gallium-bbsim >/dev/null 2>&1 || true
docker run -d --name gallium-bbsim --platform linux/amd64 -v "$PWD/target/sim":/sim:ro \
  debian:bookworm-slim /sim/bitbox02 >/dev/null
trap 'docker rm -f gallium-bbsim >/dev/null 2>&1' EXIT
RUN_NET=container:gallium-bbsim run 'timeout 180 /target/debug/examples/simulator'
