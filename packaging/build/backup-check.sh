#!/bin/sh
# Gallium's backups against Bitcoin Core (crates/core/examples/backup_check.rs):
# Core on regtest, in a container with no network at all, so no chain is ever
# downloaded and nothing leaves it.
. "$(dirname "$0")/common.sh"
builder
docker build -q --target core -t gallium-core-regtest packaging/core-regtest >/dev/null
run "cargo build --locked -q -p gallium-core --example backup_check"
docker run --rm --security-opt label=disable --network none -v gallium-target:/target:ro \
  gallium-core-regtest timeout 600 /target/debug/examples/backup_check
