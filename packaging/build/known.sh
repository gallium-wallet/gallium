#!/bin/sh
# Compares what goes into a package or disk image, or a build folder, with the known checksums
# of the release (checksums/, release-sums.sh); before it is packed.
#
#   known.sh find                  on the host: the list for this checkout
#                                  and this kind of build machine, or why
#                                  there is none, to target/known/list
#   known.sh compare PART MANIFEST (host or container): prints each file of
#                                  a manifest (repro.pl) and whether it is
#                                  as in PART of that list. Fails if one is
#                                  not, unless ANYWAY=1
#
#   known.sh folders PART...       (container) the same for build folders in
#                                  dist/, already made: one that is not as
#                                  known is removed
#
# A release's tag holds its lists: the commit before them was built, then
# they were added and that was tagged (version.sh tag).
# First line of target/known/list: "## …" of a list, "#? <why>" if there is
# nothing to compare with, "#! <why>" if that itself is wrong.
set -eu
known=${KNOWN_LIST:-target/known/list}

find_list() {
  . "$(dirname "$0")/common.sh"
  mkdir -p target/known
  rm -f "$known"
  tag=v$VERSION
  head=$(git rev-parse -q --verify 'HEAD^{commit}' 2>/dev/null) \
    || { echo "#? this is not a git clone" >"$known"; return; }
  commit=$(git rev-parse -q --verify "refs/tags/$tag^{commit}") \
    || { echo "#? $VERSION is not released (no tag $tag here)" >"$known"; return; }
  [ "$(git rev-parse --is-shallow-repository)" = false ] \
    || { echo "#? this clone has no history, so the commit that was built is not known (git fetch --unshallow)" >"$known"; return; }
  [ "$head" = "$commit" ] \
    || { echo "#? this is not the release $VERSION but another commit; for the release: git checkout $tag" >"$known"; return; }
  builder
  # The container's processor, not the host's (release-sums.sh).
  machine=$(docker run --rm "$IMAGE" uname -m)
  case $machine in
  x86_64) kind=x86 ;;
  aarch64) kind=arm ;;
  *) echo "#? there are no lists for build machines of type $machine" >"$known"; return ;;
  esac
  list=checksums/$VERSION-$kind.sha256
  git show "HEAD:$list" >"$known" 2>/dev/null || { echo "#? $tag has no $list" >"$known"; return; }
  built=$(sh packaging/build/version.sh built)
  head -n 1 "$known" | grep -q "^## .* commit $built\$" \
    || echo "#! $list is for another commit than the one $tag was made from here ($built)" >"$known"
}

compare() {
  first=$(head -n 1 "$known" 2>/dev/null || true)
  why=
  case $first in
  '#! '*)
    echo "== $1: ${first#???}" >&2
    stop "$1"
    why="made anyway" ;;
  '#? '*) why=${first#???} ;;
  '## '*) grep -qx "# $1" "$known" || why="the list of this release has no part $1" ;;
  *) echo "known.sh: no list in $known (known.sh find)" >&2; exit 2 ;;
  esac
  if [ -n "$why" ]; then
    echo "== $1: NOT compared with known checksums: $why"
    sed 's/^.\{64\}  /  not compared     /' "$2"
    return
  fi
  echo "== $1, compared with: ${first#???}"
  if awk -v part="$1" '
    FNR == NR { if (/^# /) on = ($2 == part); else if (on && !/^#/) known[substr($0, 67)] = $1; next }
    { file = substr($0, 67)
      if (!(file in known)) { bad = 1; print "  NOT IN THE LIST  " file }
      else if (known[file] != $1) { bad = 1; print "  DIFFERS          " file; print "    known: " known[file]; print "    yours: " $1 }
      else print "  ok               " file
      delete known[file] }
    END { for (file in known) { bad = 1; print "  MISSING          " file }
      exit bad }' "$known" "$2"
  then
    echo "== $1: every file matches"
  else
    echo "== $1 does NOT match the known checksums of the release" >&2
    stop "$1"
  fi
}

stop() {
  if [ -n "${ANYWAY:-}" ]; then
    echo "== going on anyway (ANYWAY=1)" >&2
  else
    echo "   Stopped. If you changed the source on purpose, add ANYWAY=1." >&2
    exit 1
  fi
}

folders() {
  bad=
  for part in "$@"; do
    perl packaging/build/repro.pl manifest "dist/$part" >"dist/$part.sha256"
    sh "$0" compare "$part" "dist/$part.sha256" && continue
    rm -rf "dist/$part"
    echo "   dist/$part removed" >&2
    bad=1
  done
  [ -z "$bad" ] || exit 1
}

case ${1:-} in
folders) shift; folders "$@" ;;
find) find_list ;;
compare) compare "$2" "$3" ;;
*) echo "usage: known.sh find | compare PART MANIFEST | folders PART..." >&2; exit 2 ;;
esac
