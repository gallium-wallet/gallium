#!/bin/sh
# Tests version.sh in a small repository of its own: a tag is made only of
# a commit that was built, with both its lists; no build changes a version.
set -eu
script=$(cd "$(dirname "$0")" && pwd)/version.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t
cd "$tmp"
git init -q .
mkdir -p packaging/build docs checksums
cp "$script" packaging/build/
save() { git add -A; git commit -q -m x; }
lists() { for k in x86 arm; do echo "## Gallium 9.9.9 built on $k, commit $1" >"checksums/9.9.9-$k.sha256"; done; }
# refused NAME REASON
refused() {
  if sh packaging/build/version.sh tag >out.log 2>&1; then echo "version.sh tag, $1: tagged" >&2; exit 1; fi
  grep -q "$2" out.log || { echo "version.sh tag, $1: wanted \"$2\":" >&2; cat out.log >&2; exit 1; }
  [ -z "$(git tag)" ] || { echo "version.sh tag, $1: left a tag" >&2; exit 1; }
}

echo out.log >.gitignore
printf '[workspace.package]\nversion = "9.9.9"\n' >Cargo.toml
echo 'git checkout v9.9.8' >README.md
echo '"since": "next"' >docs/site.json
save
refused "items not marked" "still has items"
echo '"since": "9.9.9"' >docs/site.json; save
refused "an old README" "README.md does not name"
echo 'git checkout v9.9.9' >README.md; save
refused "no lists" "no checksums/9.9.9-x86"
first=$(git rev-parse HEAD)
lists "$first"
refused "lists not committed" "uncommitted"
/bin/rm checksums/9.9.9-arm.sha256; save
refused "one list" "no checksums/9.9.9-arm"
lists "$first"; save
[ "$(sh packaging/build/version.sh built)" = "$first" ] || { echo "version.sh built: not the commit before the lists" >&2; exit 1; }
echo change >source; save
refused "a change after the build" "build it again"
second=$(git rev-parse HEAD)
lists "$second"; save
sh packaging/build/version.sh tag >out.log 2>&1 || { cat out.log >&2; exit 1; }
[ "$(git rev-parse 'v9.9.9^{commit}')" = "$(git rev-parse HEAD)" ] || { echo "version.sh tag: not at the commit with the lists" >&2; exit 1; }
[ "$(sh packaging/build/version.sh built v9.9.9)" = "$second" ] || { echo "version.sh built v9.9.9: not the commit that was built" >&2; exit 1; }
if sh packaging/build/version.sh tag >out.log 2>&1; then echo "version.sh tag: tagged twice" >&2; exit 1; fi
# A notarized build of a tagged version leaves it as it is.
clean() { SIGN_IDENTITY=x NOTARY_PROFILE=x sh packaging/build/version.sh clean >out.log 2>&1; }
before=$(git rev-parse HEAD)
clean || { echo "version.sh clean: refused a clean tree" >&2; cat out.log >&2; exit 1; }
[ "$(git rev-parse HEAD)" = "$before" ] && [ -z "$(git status --porcelain)" ] \
  || { echo "version.sh clean: changed something" >&2; exit 1; }
echo '"since": "next"' >docs/site.json; save
sh packaging/build/version.sh set 9.10.0 >out.log
[ "$(sh packaging/build/version.sh)" = 9.10.0 ] && [ "$(cat docs/site.json)" = '"since": "9.10.0"' ] \
  || { echo "version.sh set: not in Cargo.toml and docs/site.json" >&2; exit 1; }
if clean; then echo "version.sh clean: took uncommitted changes" >&2; exit 1; fi
sh packaging/build/version.sh clean || { echo "version.sh clean: refused a build that is not published" >&2; exit 1; }
echo "version.sh: ok"
