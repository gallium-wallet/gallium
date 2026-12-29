#!/bin/sh
# repro-check.sh [REV]: builds a commit (default HEAD) twice from nothing,
# each in a fresh target volume and its own copy of the tree
# (target/repro/a, target/repro/b), for macOS, Linux and Windows, and checks
# that every file of each build is the same (repro.pl manifest: the macOS
# app with its signatures left out, which the container does not make).
# Takes a while: everything is compiled four times over, twice.
. "$(dirname "$0")/common.sh"
rev=${1:-HEAD}
commit=$(git rev-parse --verify "$rev^{commit}")
builder
rm -rf target/repro
for run in a b; do
  src=$PWD/target/repro/$run
  mkdir -p "$src"
  git archive "$commit" | tar -x -C "$src"
  docker volume rm -f gallium-repro-$run >/dev/null 2>&1 || true
  for script in macos.sh linux.sh windows.sh; do
    echo "== build $run: $script ($commit)"
    SRC_DIR=$src TARGET_VOLUME=gallium-repro-$run run "sh -eu packaging/build/$script" >"$src/$script.log" 2>&1 \
      || { echo "build $run failed: target/repro/$run/$script.log" >&2; exit 1; }
  done
  (cd "$src" && for d in Gallium.app linux-x86_64 linux-aarch64 windows-x86_64 windows-aarch64; do
    echo "# $d"
    perl packaging/build/repro.pl manifest "dist/$d"
  done) >"target/repro/$run.sha256"
  docker volume rm -f gallium-repro-$run >/dev/null
done
if cmp -s target/repro/a.sha256 target/repro/b.sha256; then
  echo "== reproducible: both builds of $commit are the same, file by file:"
  cat target/repro/a.sha256
else
  echo "== NOT reproducible: the builds of $commit differ:" >&2
  diff target/repro/a.sha256 target/repro/b.sha256 >&2 || true
  exit 1
fi
