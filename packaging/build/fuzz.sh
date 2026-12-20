#!/bin/sh
# fuzz.sh [TARGET|all] [SECONDS]: fuzz/run.sh in the build container.
. "$(dirname "$0")/common.sh"
t=${1:-all}; [ "$t" = all ] && t=
builder
RUN_ENV="-e FUZZ_TARGET=$t -e FUZZ_SECONDS=${2:-60}" run 'sh fuzz/run.sh'
