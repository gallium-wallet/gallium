# Sourced by the host-side build scripts (see the Makefile): the build
# image and how to run a command in it with the repo at /src.
set -eu
cd "$(dirname "$0")/../.."
. packaging/app.conf
VERSION=$(sh packaging/build/version.sh)

IMAGE=gallium-builder
mkdir -p dist

builder() {
  docker build -q -t "$IMAGE" . >/dev/null
}

# run <shell script>: runs in the build container. RUN_NET=… joins another
# container's network (an emulator's); SRC_DIR=… and TARGET_VOLUME=… build
# another tree in another target volume (repro-check.sh).
run() {
  tty=; [ -t 1 ] && tty=-t
  docker run --rm $tty ${RUN_NET:+--network "$RUN_NET"} \
    -v "${SRC_DIR:-$PWD}":/src \
    -v gallium-cargo-registry:/usr/local/cargo/registry \
    -v gallium-cargo-git:/usr/local/cargo/git \
    -v "${TARGET_VOLUME:-gallium-target}":/target \
    -v gallium-cache:/root/.cache \
    -e VERSION="$VERSION" -e BUNDLE_ID="$BUNDLE_ID" \
    ${RUN_ENV:-} \
    "$IMAGE" sh -euc "$1"
}

# fetch URL FILE SHA256: downloads once, then checks.
fetch() {
  [ -f "$2" ] || curl -sSfL -o "$2" "$1"
  echo "$3  $2" | shasum -a 256 -c --quiet - || { rm -f "$2"; echo "checksum of $2 differs" >&2; exit 1; }
}
