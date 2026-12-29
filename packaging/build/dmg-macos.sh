#!/bin/sh
# On the Mac, after sign-macos.sh: packs dist/Gallium.app into
# dist/Gallium-$VERSION.dmg (the app and an Applications link). With
# SIGN_IDENTITY the image is signed too, and with NOTARY_PROFILE notarized
# and stapled. That is what gets published: it opens on any Mac without a
# Gatekeeper warning, offline as well. Without them it is a local test image.
#
# Getting the certificate (once; only the team's Account Holder can make
# Developer ID certificates):
#   1. Xcode → Settings → Accounts → your Apple ID → Manage Certificates…
#      → + → "Developer ID Distribution" (Xcode's label for Developer ID
#      Application; not "Developer ID Installer", which is for .pkg).
#      Xcode makes the key and the certificate and puts both in the login
#      keychain. (Without Xcode: Keychain Access → Certificate Assistant → Request a Certificate…,
#      upload the CSR at developer.apple.com/account/resources/certificates
#      → + → Developer ID Application, then open the downloaded .cer.)
#   2. `security find-identity -v -p codesigning` lists it. You don't
#      choose its name; Apple sets it to
#        Developer ID Application: <your legal name> (<TEAM ID>)
#      SIGN_IDENTITY is that whole string, or its 40-character SHA-1 from
#      the same list (unambiguous if you ever have two).
#   3. Back up key and certificate: Keychain Access → My Certificates →
#      right-click → Export… (.p12, with a password). A lost key means
#      revoking and making a new certificate.
#
# The notary profile (once): make an app-specific password at
# account.apple.com → Sign-In and Security → App-Specific Passwords, then
#   xcrun notarytool store-credentials gallium --apple-id <Apple ID> --team-id <TEAM ID>
# which asks for the password and keeps it in the keychain under the name
# "gallium" (any name works; it is NOTARY_PROFILE).
#
#   make macos-dmg SIGN_IDENTITY="Developer ID Application: … (TEAMID)" NOTARY_PROFILE=gallium
# With both set, uncommitted changes are refused (version.sh clean). The
# version is the one checked out; nothing is changed or committed.
set -eu
cd "$(dirname "$0")/../.."
VERSION=$(sh packaging/build/version.sh)
dmg=dist/Gallium-$VERSION.dmg
id=${SIGN_IDENTITY:-}

# The app as it goes in, signatures left out, against the known checksums.
rm -f "$dmg"
perl packaging/build/repro.pl manifest dist/Gallium.app >dist/Gallium.app.sha256
sh packaging/build/known.sh compare Gallium.app dist/Gallium.app.sha256

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
ditto dist/Gallium.app "$stage/Gallium.app"
ln -s /Applications "$stage/Applications"
hdiutil create -quiet -volname Gallium -srcfolder "$stage" -fs APFS -format ULFO "$dmg"
# The app's manifest (macos.sh) beside it: what make verify compares.
cp dist/Gallium.app.sha256 "dist/Gallium-$VERSION.app.sha256"

if [ -z "$id" ]; then
  echo "warning: $dmg is not signed (no SIGN_IDENTITY): for this Mac only, see packaging/build/dmg-macos.sh" >&2
  exit 0
fi
codesign -f -s "$id" --timestamp "$dmg"
codesign --verify --strict "$dmg"
if [ -z "${NOTARY_PROFILE:-}" ]; then
  echo "warning: $dmg is signed but not notarized (no NOTARY_PROFILE): Gatekeeper will block it on other Macs" >&2
  exit 0
fi
xcrun notarytool submit "$dmg" --keychain-profile "$NOTARY_PROFILE" --wait
xcrun stapler staple "$dmg"
spctl -a -t open --context context:primary-signature -v "$dmg"
(cd dist && shasum -a 256 "$(basename "$dmg")" >"$(basename "$dmg").sha256")
echo "== $dmg"
