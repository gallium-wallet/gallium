#!/bin/sh
# in-docker.sh SCRIPT: runs one of the scripts beside this one in the
# build container (building the image first if needed).
. "$(dirname "$0")/common.sh"
builder
run "sh -eu packaging/build/$1"
