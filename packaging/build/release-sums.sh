#!/bin/sh
# The known checksums of a release: checksums/<version>-x86.sha256 and
# checksums/<version>-arm.sha256, by the processor of the machine that
# builds. Each holds the manifests (repro.pl manifest) of all five builds:
# cargo mixes the build machine's own target into names that reach the
# programs, so an x86-64 and an ARM machine give different bytes.
#
#   release-sums.sh record [X.Y.Z]   before the tag: builds the commit that
#                                    is to become the release and writes this
#                                    machine's list (make release-sums); an
#                                    existing one is compared, never replaced
#   release-sums.sh check [X.Y.Z]    builds the release and compares it with
#                                    this machine's list (make verify-release)
#
# Default: the version in Cargo.toml. ONLY="linux windows" builds just
# these with check. What is built is the tag v<version> or, if there is none
# yet, this commit (record only): exactly, the last commit that changed
# anything but checksums/ (version.sh built), exported to
# target/release-sums/src, with its own build scripts and a target volume
# from nothing. The lists are read from this tree.
. "$(dirname "$0")/common.sh"
what=${1:-}
version=${2:-$VERSION}
only=${ONLY:-macos linux windows}
case $what in
record) [ "$only" = "macos linux windows" ] || { echo "a list has every platform: no ONLY" >&2; exit 2; } ;;
check) ;;
*) echo "usage: release-sums.sh record|check [X.Y.Z]" >&2; exit 2 ;;
esac
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "not a version (X.Y.Z): $version" >&2; exit 2; }
dirs=
for platform in $only; do
  case $platform in
  macos) dirs="$dirs Gallium.app" ;;
  linux) dirs="$dirs linux-x86_64 linux-aarch64" ;;
  windows) dirs="$dirs windows-x86_64 windows-aarch64" ;;
  *) echo "ONLY: macos, linux or windows, not $platform" >&2; exit 2 ;;
  esac
done
tag=v$version
[ "$(git rev-parse --is-shallow-repository)" = false ] || { echo "this clone has no history (git fetch --unshallow)" >&2; exit 2; }
if git rev-parse -q --verify "refs/tags/$tag^{commit}" >/dev/null; then
  commit=$(sh packaging/build/version.sh built "refs/tags/$tag")
elif [ "$what" = check ]; then
  echo "no tag $tag here (git fetch --tags)" >&2; exit 2
else
  [ "$version" = "$VERSION" ] || { echo "neither a tag nor this commit's version ($VERSION): $version" >&2; exit 2; }
  [ -z "$(git status --porcelain -- . ':!checksums')" ] || { echo "uncommitted changes or new files: the list must be of a commit (git status)" >&2; exit 1; }
  commit=$(sh packaging/build/version.sh built)
fi

builder
# The container's processor, not the host's: that is what counts.
machine=$(docker run --rm "$IMAGE" uname -m)
case $machine in
x86_64) kind=x86 ;;
aarch64) kind=arm ;;
*) echo "no lists for build machines of type $machine" >&2; exit 2 ;;
esac
list=checksums/$version-$kind.sha256
if [ -f "$list" ]; then
  grep -q "^## .* commit $commit\$" "$list" || { echo "$list is not for the commit of $tag here ($commit)" >&2; exit 1; }
elif [ "$what" = check ]; then
  echo "$list: not found; there is no list of $version for $kind build machines here (git pull?)" >&2
  exit 2
fi

# On Linux the container's files belong to root: it removes them itself.
out=target/release-sums
mkdir -p "$out"
docker run --rm --security-opt label=disable -v "$PWD/$out":/out "$IMAGE" rm -rf /out/src
mkdir "$out/src"
git archive "$commit" | tar -x -C "$out/src"
volume=gallium-release-sums
docker volume rm -f $volume >/dev/null 2>&1 || true
for platform in $only; do
  echo "== building $platform of $tag ($commit) on $kind"
  TARGET_VOLUME=$volume sh "$out/src/packaging/build/in-docker.sh" "$platform.sh" >"$out/$platform.log" 2>&1 \
    || { tail -20 "$out/$platform.log" >&2; echo "the build failed: $out/$platform.log" >&2; exit 1; }
  # What goes into the Linux packages (not in releases before 1.0.11).
  if [ "$platform" = linux ] && [ -f "$out/src/packaging/build/known.sh" ]; then
    for pack in deb rpm; do
      RUN_ENV="-e LIST_ONLY=1 -e SOURCE_DATE_EPOCH=$(git log -1 --format=%ct "$commit")" TARGET_VOLUME=$volume \
        sh "$out/src/packaging/build/in-docker.sh" "linux-package.sh $pack" >>"$out/$platform.log" 2>&1 \
        || { tail -20 "$out/$platform.log" >&2; echo "listing the $pack packages failed: $out/$platform.log" >&2; exit 1; }
      dirs="$dirs linux-$pack-x86_64 linux-$pack-aarch64"
    done
  fi
done
docker volume rm -f $volume >/dev/null

for dir in $dirs; do
  echo "# $dir"
  case $dir in
  linux-deb-* | linux-rpm-*) cat "$out/src/dist/$dir.sha256" ;;
  *) perl packaging/build/repro.pl manifest "$out/src/dist/$dir" ;;
  esac
done >"$out/built.sha256"

if [ "$what" = record ] && [ ! -f "$list" ]; then
  mkdir -p checksums
  {
    echo "## Gallium $version built on $kind, commit $commit"
    cat "$out/built.sha256"
  } >"$list"
  echo "== written: $list (commit it)"
  exit 0
fi
# The list's part for what was built.
awk -v dirs="$dirs " '/^## / { next } /^# / { on = index(dirs, " " $2 " ") } on' "$list" >"$out/known.sha256"
if cmp -s "$out/known.sha256" "$out/built.sha256"; then
  echo "== your build of $tag matches $list: $(grep -vc '^#' "$out/built.sha256") files, code signatures left out"
  echo "   it is in $out/src/dist"
else
  echo "== your build of $tag does NOT match $list (< the list, > your build):" >&2
  diff "$out/known.sha256" "$out/built.sha256" >&2 || true
  exit 1
fi
