#!/bin/sh
# The Keycard Shell profile against the Shell's own firmware, built for
# this computer (packaging/shell-emu, pinned by commit) and run by the
# test itself.
. "$(dirname "$0")/common.sh"
builder
docker build -q -t gallium-shell-emu packaging/shell-emu >/dev/null
docker volume create gallium-shell-emu >/dev/null
docker run --rm -v gallium-shell-emu:/out gallium-shell-emu cp /shell /out/shell
run "cargo build --locked -q -p gallium-hw-qr --example shell"
RUN_ENV="-v gallium-shell-emu:/emu:ro" run "timeout 300 /target/debug/examples/shell /emu/shell"
