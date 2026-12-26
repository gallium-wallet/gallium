#!/bin/sh
# The app's version lives in Cargo.toml ([workspace.package] version); the
# bundles, the Electrum client name and the signer all take it from there.
#   version.sh             prints it
#   version.sh set X.Y.Z   sets it (Cargo.toml and both Cargo.lock files)
#   version.sh prepare     before a release build (`make dmg` with
#                          SIGN_IDENTITY and NOTARY_PROFILE; otherwise does
#                          nothing): refuses uncommitted changes, and if
#                          vX.Y.Z is already tagged moves to the next patch
#                          version. An untagged version (a failed release, or
#                          one set by hand for a minor or major step) is used
#                          as it is.
#   version.sh tag         after the release: marks docs/site.json's items
#                          "since": "next" as this version, commits that and
#                          the version change, and tags vX.Y.Z (local only;
#                          push it yourself)
set -eu
cd "$(dirname "$0")/../.."

current() {
  sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml
}

set_version() {
  echo "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "not a version (X.Y.Z): $1" >&2; exit 2; }
  tmp=$(mktemp)
  sed '/^\[workspace.package\]/,/^\[/s/^version = ".*"/version = "'"$1"'"/' Cargo.toml >"$tmp"
  cat "$tmp" >Cargo.toml
  # Our own crates in the lock files, so `cargo --locked` still builds
  # (not gallium-fuzz: it keeps version 0.0.0, fuzz/Cargo.toml).
  for lock in Cargo.lock fuzz/Cargo.lock; do
    [ -f "$lock" ] || continue
    awk -v v="$1" '
      /^name = "gallium-fuzz"$/ { print; next }
      /^name = "gallium-/ { ours = 1; print; next }
      ours && /^version = / { print "version = \"" v "\""; ours = 0; next }
      { ours = 0; print }' "$lock" >"$tmp"
    cat "$tmp" >"$lock"
  done
  rm -f "$tmp"
}

releasing() {
  [ -n "${SIGN_IDENTITY:-}" ] && [ -n "${NOTARY_PROFILE:-}" ]
}

FILES="Cargo.toml Cargo.lock fuzz/Cargo.lock"

case "${1:-}" in
"") current ;;
set) set_version "${2:?version.sh set X.Y.Z}"; echo "version $(current)" ;;
prepare)
  releasing || exit 0
  if [ -n "$(git status --porcelain --untracked-files=no -- . $(for f in $FILES; do printf " :!%s" "$f"; done))" ]; then
    echo "uncommitted changes: commit them first, so the release is exactly a commit" >&2
    git status --short --untracked-files=no >&2
    exit 1
  fi
  v=$(current)
  if git rev-parse -q --verify "refs/tags/v$v" >/dev/null; then
    old=$v
    v=$(echo "$v" | awk -F. '{ print $1 "." $2 "." $3 + 1 }')
    set_version "$v"
    echo "== v$old is already released: building $v"
  else
    echo "== building $v"
  fi
  ;;
tag)
  releasing || exit 0
  v=$(current)
  # The website's items built since the last release are in this one.
  tmp=$(mktemp)
  sed 's/"since": "next"/"since": "'"$v"'"/g' docs/site.json >"$tmp"
  cat "$tmp" >docs/site.json
  rm -f "$tmp"
  if [ -n "$(git status --porcelain -- $FILES docs/site.json)" ]; then
    git commit -q -m "Gallium $v" -- $FILES docs/site.json
  fi
  git tag -a "v$v" -m "Gallium $v"
  echo "== released $v: tagged v$v"
  echo "   its checksums: make release-sums on an ARM and on an x86-64 machine, then commit checksums/"
  ;;
*) echo "usage: version.sh [set X.Y.Z | prepare | tag]" >&2; exit 2 ;;
esac
