#!/bin/sh
# On a Mac: tries the app's sandbox (APP_PROFILE in
# crates/harden/src/macos.rs) with a small program, a pretend settings
# folder with a wallet in it and a disk image as the drive, all in
# dist/wall-test. First with everything allowed, to see that what must be
# refused would work otherwise; then with the profile. Connects to one of
# Gallium's default servers and sends nothing.
set -eu
cd "$(dirname "$0")/../.."
here=$PWD
work=$here/dist/wall-test
dir=$work/config/Gallium
drive=/Volumes/GALLIUMTEST
mkdir -p "$dir/wallets" "$dir/intelligence"
[ ! -e "$drive" ] || { echo "$drive is in the way" >&2; exit 1; }
clang -fobjc-arc -framework Cocoa -framework CoreServices -framework CoreText \
  packaging/macos/wall-test/wall-test.m -o "$work/wall-test"

python3 - "$dir" "$work/wall-test" >"$work/wall.sb" <<'EOF'
# As app_sandbox() fills the profile in.
import os, re, subprocess, sys
rust = open("crates/harden/src/macos.rs").read()
text = re.search(r'const APP_PROFILE: &str = r##"(.*?)"##;', rust, re.S).group(1)
cache = subprocess.check_output(["getconf", "DARWIN_USER_CACHE_DIR"], text=True).strip()
folder, own = sys.argv[1:]
cache = os.path.realpath(cache)
above = ""
for path in (folder, cache):
    parts = path.split("/")[1:]
    above += "".join('(literal "/%s")' % "/".join(parts[: i + 1]) for i in range(len(parts)))
for key, value in {
    "@ABOVE@": above,
    "@DIR@": folder,
    "@HOME@": os.path.realpath(os.path.expanduser("~")),
    "@CACHE@": cache,
    "@OWN@": own,
    "@ID@": re.search(r'const APP_ID: &str = "(.*?)"', rust).group(1),
}.items():
    text = text.replace(key, value)
print(text)
EOF
echo '(version 1)(allow default)' >"$work/free.sb"

[ -f "$work/drive.dmg" ] || hdiutil create -quiet -size 20m -fs APFS -volname GALLIUMTEST "$work/drive.dmg"
hdiutil attach -quiet -nobrowse "$work/drive.dmg"
trap 'hdiutil detach -quiet "$drive"' EXIT

prepare() {
  for f in "$dir/settings.json.tmp" "$dir/other" "$dir/wallets/n.gallium" "$dir/intelligence/n.db" \
    "$drive/l.txt" "$drive/s.txt" "$drive/x.command" "$drive/gallium-1.psbt" \
    "$drive/My multisig 2.txt" /tmp/gallium-probe; do
    /bin/rm -f "$f"
  done
  mkdir -p "$drive/Gallium Keys"
  echo '{}' >"$dir/settings.json"
  echo secret >"$dir/wallets/w.gallium"
  echo x >"$dir/intelligence/l.db"
  ln -sf "$dir/wallets/w.gallium" "$dir/intelligence/w.db"
  for f in a.TXT b.psbt c.json d.pdf "Gallium Keys/k.gkey"; do echo x >"$drive/$f"; done
  ln -sf "$dir/wallets/w.gallium" "$drive/link.txt"
}

echo "== everything allowed (WRONG is what the sandbox has to refuse)"
prepare
"$work/wall-test" "$work/free.sb" "$dir" "$drive" free || true
echo
echo "== the app's sandbox"
prepare
"$work/wall-test" "$work/wall.sb" "$dir" "$drive"
