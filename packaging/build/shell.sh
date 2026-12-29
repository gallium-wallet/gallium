#!/bin/sh
# An interactive shell in the build container.
. "$(dirname "$0")/common.sh"
builder
docker run --rm --security-opt label=disable -it -v "$PWD":/src \
  -v gallium-cargo-registry:/usr/local/cargo/registry \
  -v gallium-cargo-git:/usr/local/cargo/git \
  -v gallium-target:/target -v gallium-cache:/root/.cache "$IMAGE" bash
