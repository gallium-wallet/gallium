#!/bin/sh
# Tests known.sh's comparison: what matches passes, all else stops unless
# ANYWAY=1, and without a list it says so and goes on.
set -eu
here=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export KNOWN_LIST=$tmp/list
a=$(printf '%064d' 1) b=$(printf '%064d' 2)

# case NAME EXPECTED-EXIT EXPECTED-LINE [ANYWAY]
case_() {
  got=0
  ANYWAY=${4:-} sh "$here/known.sh" compare part "$tmp/mine" >"$tmp/out" 2>&1 || got=$?
  [ "$got" = "$2" ] && grep -q "$3" "$tmp/out" || { echo "known.sh, $1: exit $got, wanted $2 and \"$3\":" >&2; cat "$tmp/out" >&2; exit 1; }
}
list() { printf '## Gallium 9.9.9 built on x86, commit c\n# other\n%s  usr/x\n# part\n%s  usr/a b\n%s  usr/c\n# last\n%s  usr/y\n' $b $a $b $b >"$tmp/list"; }

list
printf '%s  usr/a b\n%s  usr/c\n' $a $b >"$tmp/mine"
case_ "all as known" 0 "every file matches"
case_ "a line per file" 0 "ok  *usr/a b"
printf '%s  usr/a b\n%s  usr/c\n' $a $a >"$tmp/mine"
case_ "a changed file" 1 "DIFFERS  *usr/c"
case_ "a changed file, anyway" 0 "going on anyway" 1
printf '%s  usr/a b\n%s  usr/c\n%s  usr/x\n' $a $b $b >"$tmp/mine"
case_ "a file more, known from another part" 1 "NOT IN THE LIST  *usr/x"
printf '%s  usr/a b\n' $a >"$tmp/mine"
case_ "a file less" 1 "MISSING  *usr/c"
echo '#! moved tag' >"$tmp/list"
case_ "a list for another commit" 1 "moved tag"
case_ "a list for another commit, anyway" 0 "not compared  *usr/a b" 1
echo '#? no list yet' >"$tmp/list"
case_ "no list" 0 "NOT compared .*no list yet"
printf '## Gallium 9.9.9 built on x86, commit c\n# other\n%s  usr/x\n' $b >"$tmp/list"
case_ "a list without this part" 0 "has no part part"
rm "$tmp/list"
case_ "find not run" 2 "no list in"
echo "known.sh: ok"
