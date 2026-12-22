#!/bin/sh
# verify.sh PATH [AGAINST]: is PATH the same build as AGAINST? (make verify)
# PATH: a Gallium.app, a Gallium-*.dmg (macOS: mounted read-only), or a
# Linux or Windows build folder. AGAINST: your own build of the same
# commit, by default dist/Gallium.app for an app or a .dmg, and
# dist/<the same folder name> for a folder. Code signatures are left out
# of the comparison (repro.pl manifest), so a signed or notarized app
# compares with your unsigned or ad hoc one. Needs only perl.
set -eu
cd "$(dirname "$0")/../.."
[ -n "${1:-}" ] || { echo "usage: make verify BUILD=<Gallium.app | .dmg | build folder> [AGAINST=…]" >&2; exit 2; }
path=$1
against=${2:-}
tmp=$(mktemp -d)
mnt=
cleanup() {
  [ -z "$mnt" ] || hdiutil detach -quiet "$mnt" || true
  rm -rf "$tmp"
}
trap cleanup EXIT
case $path in
*.dmg)
  mnt=$tmp/mnt
  mkdir "$mnt"
  hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mnt" "$path"
  path=$mnt/Gallium.app
  ;;
esac
[ -e "$path" ] || { echo "$path: not found" >&2; exit 2; }
path=${path%/}
if [ -z "$against" ]; then
  case $path in
  *.app) against=dist/Gallium.app ;;
  *) against=dist/$(basename "$path") ;;
  esac
fi
[ -e "$against" ] || { echo "$against: not found; build this commit first (make), or give AGAINST=…" >&2; exit 2; }
perl packaging/build/repro.pl manifest "$path" >"$tmp/theirs"
perl packaging/build/repro.pl manifest "$against" >"$tmp/ours"
if cmp -s "$tmp/theirs" "$tmp/ours"; then
  echo "== the same build: every file matches ($(wc -l <"$tmp/ours" | tr -d ' ') files, signatures left out)"
  cat "$tmp/ours"
else
  echo "== NOT the same build ($path against $against):" >&2
  diff "$tmp/theirs" "$tmp/ours" >&2 || true
  exit 1
fi
