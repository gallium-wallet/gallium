#!/bin/sh
# Tests review.sh in a small repository of its own: what was removed,
# changed, added, and logged and removed in between, and the tests.
set -eu
script=$(cd "$(dirname "$0")" && pwd)/review.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t
cd "$tmp"
git init -q .
mkdir docs
save() { git add -A; git commit -q -m x; }
issue() { printf '### %s — %s\n- text\n\n' "$1" "$2"; }
test_fn() { printf '#[test]\nfn %s() {\n    %s;\n}\n\n' "$1" "$2"; }

echo target >.gitignore
{ issue C1 one; issue C2 two; issue C10 ten; } >docs/CODE.md
{ test_fn kept 1; test_fn altered 1; test_fn gone 1; } >lib.rs
save
git tag v1
{ issue C1 one; issue C2 two; issue C10 ten; issue C3 brief; } >docs/CODE.md
save
{ issue C2 "two, reworded"; issue C10 ten; issue C4 new; } >docs/CODE.md
{ test_fn kept 1; test_fn altered 2; test_fn fresh 1; } >lib.rs
save

has() { grep -qF -- "$2" "target/review/$1" || { echo "review.sh, $1: wanted \"$2\":" >&2; cat "target/review/$1" >&2; exit 1; }; }
sh "$script" >/dev/null
has packet.md "(v1)"
has packet.md "C1 — one (CODE.md: removed in "
has packet.md "C3 — brief (CODE.md: logged and removed in "
has packet.md "C2 — two, reworded (CODE.md: changed)"
has packet.md "C4 — new (CODE.md: added, open)"
has packet.md '`lib.rs` +'
has verify.md "## C1 — one"
if grep -q "C10 " target/review/verify.md; then echo "review.sh: an unchanged issue listed" >&2; exit 1; fi
for want in "added:lib.rs::fresh" "modified:lib.rs::altered" "removed:lib.rs::gone"; do
  got=$(awk -v head="## Rust tests ${want%%:*}" '$0 == head { on = 1; next } /^## / { on = 0 } on && NF' target/review/packet.md)
  [ "$got" = "- \`${want#*:}\`" ] || { echo "review.sh, tests ${want%%:*}: $got" >&2; exit 1; }
done
if sh "$script" nowhere >/dev/null 2>&1; then echo "review.sh: took an unknown baseline" >&2; exit 1; fi
