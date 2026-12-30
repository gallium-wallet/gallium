#!/bin/sh
# Runs signer-test from the folder it is in, with a new pretend settings
# folder each time and a disk image as the drive. `signer-run.sh change`, in
# a virtual machine only: also what would change the Mac, and all of it a
# second time with everything allowed, to see that it would work otherwise.
set -eu
cd "$(dirname "$0")"
drive=/Volumes/GALLIUMSIGN
[ -f signer.dmg ] || hdiutil create -quiet -size 40m -fs "MS-DOS FAT32" -volname GALLIUMSIGN signer.dmg
[ ! -e "$drive" ] || { echo "$drive is in the way" >&2; exit 1; }
hdiutil attach -quiet -nobrowse signer.dmg
trap 'hdiutil detach -quiet "$drive"' EXIT
cache=$(cd "$(getconf DARWIN_USER_CACHE_DIR)" && pwd -P)

try() { # profile, more words for signer-test
  dir=$PWD/signer-$(date +%s)-$1/Gallium
  mkdir -p "$dir/wallets" "$dir/keys" "$dir/signer" "$drive/Gallium Keys"
  echo '{}' >"$dir/settings.json"
  echo x >"$drive/a.txt"
  echo x >"$drive/Gallium Keys/k.gkey"
  /bin/rm -f "$drive/x.command"
  sed "s|@DIR@|$dir|g; s|@CACHE@|$cache|g" "$1.sb" >now.sb
  ./signer-test now.sb "$dir" "$drive" ${2:-}
}

if [ "${1:-}" = change ]; then
  echo "== everything allowed (WRONG is what the sandbox has to refuse)"
  try free change || true
  echo
fi
echo "== the signer's sandbox"
try signer ${1:-}
