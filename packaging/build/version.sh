#!/bin/sh
# The app's version lives in Cargo.toml ([workspace.package] version); the
# bundles, the Electrum client name and the signer all take it from there.
#   version.sh             prints it
#   version.sh set X.Y.Z   sets it (Cargo.toml and both Cargo.lock files) and
#                          marks docs/site.json's items "since": "next" as
#                          this version; commits nothing
#   version.sh clean       before a build to publish (`make macos-dmg` with
#                          SIGN_IDENTITY and NOTARY_PROFILE; otherwise does
#                          nothing): refuses uncommitted changes
#   version.sh built [REF] the commit that is built for REF (default HEAD):
#                          the last one that changed anything but checksums/
#   version.sh tag         tags vX.Y.Z (local only; push it yourself). The
#                          release was built before, on a machine of each
#                          kind (make release-sums), and its two lists are
#                          committed: refuses if they are not there, or if
#                          anything but checksums/ changed since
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

built() {
  git log -1 --format=%H "${1:-HEAD}" -- . ':!checksums'
}

refuse() {
  echo "not tagged: $1" >&2
  exit 1
}

case "${1:-}" in
"") current ;;
set)
  set_version "${2:?version.sh set X.Y.Z}"
  # The website's items built since the last release are in this one.
  tmp=$(mktemp)
  sed 's/"since": "next"/"since": "'"$2"'"/g' docs/site.json >"$tmp"
  cat "$tmp" >docs/site.json
  rm -f "$tmp"
  echo "version $(current)"
  ;;
clean)
  releasing || exit 0
  if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "uncommitted changes: commit them first, so what is published is exactly a commit" >&2
    git status --short --untracked-files=no >&2
    exit 1
  fi
  ;;
built) built "${2:-HEAD}" ;;
tag)
  v=$(current)
  ! git rev-parse -q --verify "refs/tags/v$v" >/dev/null || refuse "v$v is already a tag"
  [ -z "$(git status --porcelain)" ] || refuse "there are uncommitted changes or new files (git status)"
  ! grep -q '"since": "next"' docs/site.json || refuse "docs/site.json still has items \"since\": \"next\""
  grep -qx "git checkout v$v" README.md || refuse "README.md does not name v$v (make site)"
  commit=$(built)
  for kind in x86 arm; do
    list=checksums/$v-$kind.sha256
    [ -f "$list" ] || refuse "no $list (make release-sums on such a machine)"
    [ "$(head -n 1 "$list")" = "## Gallium $v built on $kind, commit $commit" ] \
      || refuse "$list is not of $commit, the last commit that changed anything else: build it again"
  done
  git tag -a "v$v" -m "Gallium $v"
  echo "== tagged v$v: $commit as built, and its checksums"
  ;;
*) echo "usage: version.sh [set X.Y.Z | clean | built [REF] | tag]" >&2; exit 2 ;;
esac
