#!/bin/sh
# Payments that go wrong (crates/chain/examples/payments_check.rs): Bitcoin
# Core and electrs on regtest, in a container with no network but its own
# loopback, so no chain is ever downloaded and nothing leaves it.
. "$(dirname "$0")/common.sh"
builder
docker build -q --target electrs -t gallium-electrs-regtest packaging/core-regtest >/dev/null
run "cargo build --locked -q -p gallium-chain --example payments_check"
docker run --rm --security-opt label=disable --network none -v gallium-target:/target:ro \
  gallium-electrs-regtest timeout 900 /target/debug/examples/payments_check
