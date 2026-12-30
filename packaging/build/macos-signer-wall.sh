#!/bin/sh
# On a Mac: tries the signer's sandbox (SIGNER_PROFILE, SIGNER_SERVICES and SIGNER_WRITES in
# crates/harden/src/macos.rs) with a small program, in dist/signer-wall-test.
# More of it in a virtual machine: copy that folder there and run
# `sh signer-run.sh change`.
set -eu
cd "$(dirname "$0")/../.."
work=dist/signer-wall-test
mkdir -p "$work"
clang -fobjc-arc -framework Cocoa -framework CoreServices -framework ServiceManagement \
  -mmacosx-version-min=11.0 -Wno-deprecated-declarations \
  packaging/macos/wall-test/signer-test.m -o "$work/signer-test"
/bin/cp -f packaging/macos/wall-test/signer-run.sh "$work/"
echo '(version 1)(allow default)' >"$work/free.sb"
python3 - >"$work/signer.sb" <<'EOF'
# As sandbox() and signer_writes() put the profile together.
import re
rust = open("crates/harden/src/macos.rs").read()
base = re.search(r'const SIGNER_PROFILE: &str = "\\\n(.*?)";', rust, re.S).group(1).replace('\\"', '"')
services = re.search(r'const SIGNER_SERVICES: &str = r##"(.*?)"##;', rust, re.S).group(1)
writes = re.search(r'const SIGNER_WRITES: &str = r##"(.*?)"##;', rust, re.S).group(1)
own = ["@DIR@/" + d for d in ("wallets", "keys", "signer")]
for key, value in {
    "@FOLDERS@": "".join(f'(subpath "{d}")' for d in own),
    "@OWN@": "".join(f'(literal "{d}")' for d in own),
    "@ID@": re.search(r'const SIGNER_ID: &str = "(.*?)"', rust).group(1),
}.items():
    writes = writes.replace(key, value)
print(base + services + writes)
EOF
sh "$work/signer-run.sh"
