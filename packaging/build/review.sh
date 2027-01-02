#!/bin/sh
# Writes the packet for checking what changed since a baseline, on the host
# (make review): target/review/packet.md (the commits, the changed files,
# the issues removed, changed and added, the tests) and verify.md, a blank
# report with one entry per issue. Commits only: nothing uncommitted.
# Usage: review.sh [BASE [REV]]   (the last tag, and HEAD)
set -eu
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"
rev=$(git rev-parse --verify --quiet "${2:-HEAD}^{commit}") || { echo "review: no commit ${2:-}" >&2; exit 1; }
name=${1:-$(git describe --tags --match 'v[0-9]*' --abbrev=0 "$rev" 2>/dev/null || true)}
[ -n "$name" ] || { echo "review: no tag to start from: give BASE=<commit>" >&2; exit 1; }
base=$(git rev-parse --verify --quiet "$name^{commit}") || { echo "review: no commit $name" >&2; exit 1; }
git merge-base --is-ancestor "$base" "$rev" || { echo "review: $name is not before $rev" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
out=target/review
mkdir -p "$out"

# The text of issue $3 in file $2 at commit $1; nothing where there is none.
section() {
  git show "$1:$2" 2>/dev/null | awk -v head="### $3 " '
    index($0, head) == 1 { on = 1; print; next }
    on && (/^##?#? / || /^---$/) { exit }
    on { print }'
}
ids_at() { git show "$1:$2" 2>/dev/null | sed -n 's/^### \([SCB][0-9][0-9]*\) .*/\1/p'; }

: >"$tmp/issues"
: >"$tmp/text"
for f in docs/SECURITY.md docs/CODE.md docs/BITCOIN.md; do
  # Also those logged and removed again in between.
  ids=$({
    ids_at "$base" "$f"
    ids_at "$rev" "$f"
    git log -p --format= "$base..$rev" -- "$f" | sed -n 's/^+### \([SCB][0-9][0-9]*\) .*/\1/p'
  } | sort -u | sort -k1.1,1.1 -k1.2n)
  for id in $ids; do
    before=$(section "$base" "$f" "$id")
    after=$(section "$rev" "$f" "$id")
    last=$(git log -n1 --format=%h -S"### $id " "$base..$rev" -- "$f")
    if [ -n "$after" ]; then
      [ "$before" != "$after" ] || continue
      text=$after
      if [ -n "$before" ]; then what=changed; else what="added, open"; fi
    else
      [ -n "$last" ] || continue
      text=$(section "$last^" "$f" "$id")
      what="removed in $last"
      [ -n "$before" ] || what="logged and removed in $last"
    fi
    title=$(printf '%s\n' "$text" | sed -n '1s/^### //p')
    printf '%s (%s: %s)\n' "$title" "${f#docs/}" "$what" >>"$tmp/issues"
    printf '\n#### %s\n\n%s: %s.\n\n' "$title" "$f" "$what" >>"$tmp/text"
    printf '%s\n' "$text" | sed 1d >>"$tmp/text"
  done
done

# Each Rust test function changed files have at commit $1, a file each.
tests_at() {
  mkdir -p "$2"
  git diff --no-renames --name-only "$base" "$rev" -- '*.rs' | while IFS= read -r f; do
    git show "$1:$f" 2>/dev/null | awk -v dir="$2" -v file="$(printf %s "$f" | sed 's|/|%|g')" '
      /^[ \t]*#\[test\]/ { seen = 1; next }
      seen && /^[ \t]*(pub )?(async )?fn / {
        match($0, /^[ \t]*/); end = substr($0, 1, RLENGTH) "}"
        n = $0; sub(/^.*fn /, "", n); sub(/[^A-Za-z0-9_].*/, "", n)
        to = dir "/" file "::" n; seen = 0; on = 1
      }
      on { print >to; if ($0 == end) { close(to); on = 0 } }'
  done
}
tests_at "$base" "$tmp/old"
tests_at "$rev" "$tmp/new"
# $1: added, modified or removed.
tests() {
  { ls "$tmp/old"; ls "$tmp/new"; } | sort -u | while IFS= read -r t; do
    if [ ! -f "$tmp/old/$t" ]; then is=added
    elif [ ! -f "$tmp/new/$t" ]; then is=removed
    elif cmp -s "$tmp/old/$t" "$tmp/new/$t"; then continue
    else is=modified; fi
    [ "$is" != "$1" ] || printf -- '- `%s`\n' "$t" | sed 's|%|/|g'
  done
}
list() { if [ -n "$1" ]; then printf '%s\n' "$1"; else echo "None."; fi; }

{
  echo "# Review packet"
  echo
  echo "- Baseline: \`$base\` ($name)"
  echo "- Current: \`$rev\`"
  if [ "$rev" = "$(git rev-parse HEAD)" ] && [ -n "$(git status --porcelain)" ]; then
    echo "- The working tree has uncommitted changes: they are not in here."
  fi
  echo
  echo "## Changed source files (lines added, removed)"
  echo
  list "$(git diff --no-renames --numstat "$base" "$rev" -- . ':(exclude)docs' ':(exclude)*.md' |
    awk -F'\t' '{ printf "- `%s` +%s -%s\n", $3, $1, $2 }')"
  for is in added modified removed; do
    echo
    echo "## Rust tests $is"
    echo
    list "$(tests $is)"
  done
  echo
  echo "## Other test files changed"
  echo
  list "$(git diff --no-renames --name-only "$base" "$rev" -- |
    grep -E '(^|/)(test[-_][^/]*\.(sh|py)|test\.js)$|^fuzz/fuzz_targets/' | sed 's/.*/- `&`/' || true)"
  echo
  echo "## Issues removed, changed or added"
  echo
  list "$(sed 's/^/- /' "$tmp/issues")"
  cat "$tmp/text"
} >"$out/packet.md"

{
  echo "# Verification of \`$(git rev-parse --short "$base")..$(git rev-parse --short "$rev")\`"
  echo
  echo "Checker: "
  while IFS= read -r issue; do
    printf '\n## %s\n\n- Verdict: \n- Evidence (test run, or the lines read): \n' "$issue"
  done <"$tmp/issues"
} >"$out/verify.md"

echo "$out/packet.md and $out/verify.md: $(wc -l <"$tmp/issues" | tr -d ' ') issues, since $name"
