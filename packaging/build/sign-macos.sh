#!/bin/sh
# On the Mac: signs dist/Gallium.app inside out, all with the hardened
# runtime and no entitlements but the camera (packaging/macos/*.entitlements;
# macOS checks the outermost app's, the launcher's, and only the signer opens it): other
# programs cannot attach to, inject into or read the memory of any of the
# processes. The app and gallium-bluetooth have none (macOS asks the user, not the
# signature, whether it may use Bluetooth).
#   default             ad hoc: runs on this Mac only
#   SIGN_IDENTITY=…     a "Developer ID Application: …" identity from the
#                       keychain, with a secure timestamp: runs on any Mac
#   NOTARY_PROFILE=…    with SIGN_IDENTITY: also notarize (xcrun notarytool,
#                       a keychain profile made with `notarytool
#                       store-credentials`) and staple the ticket
set -eu
cd "$(dirname "$0")/../.."
if ! command -v codesign >/dev/null; then
  echo "codesign not found: dist/Gallium.app is unsigned and will not start on Apple Silicon" >&2
  exit 0
fi
id=${SIGN_IDENTITY:--}
set -- -f -o runtime -s "$id"
[ "$id" = - ] || set -- "$@" --timestamp
codesign "$@" --entitlements packaging/macos/signer.entitlements \
  "dist/Gallium.app/Contents/Helpers/Gallium Signer.app"
codesign "$@" "dist/Gallium.app/Contents/Helpers/Gallium Bluetooth.app"
codesign "$@" "dist/Gallium.app/Contents/Helpers/Gallium.app"
codesign "$@" --entitlements packaging/macos/launcher.entitlements dist/Gallium.app
codesign --verify --strict --deep dist/Gallium.app
if [ -n "${NOTARY_PROFILE:-}" ]; then
  [ "$id" != - ] || { echo "NOTARY_PROFILE needs SIGN_IDENTITY" >&2; exit 2; }
  rm -f dist/Gallium.zip
  ditto -c -k --keepParent dist/Gallium.app dist/Gallium.zip
  xcrun notarytool submit dist/Gallium.zip --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple dist/Gallium.app
  rm dist/Gallium.zip
fi
# They check the result themselves: files, network, programs, debugging.
"dist/Gallium.app/Contents/Helpers/Gallium.app/Contents/MacOS/gallium" --self-check
"dist/Gallium.app/Contents/Helpers/Gallium Bluetooth.app/Contents/MacOS/gallium-bluetooth" --self-check
"dist/Gallium.app/Contents/Helpers/Gallium Signer.app/Contents/MacOS/gallium-signer" --self-check
