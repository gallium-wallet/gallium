# In the build container: dist/Gallium.app (unsigned; sign-macos.sh signs
# it on the Mac).
# Demo mode and the Ledger emulator only with DEMO=1 (never for release).
features=${DEMO:+--features gallium-gui/demo,gallium-signer/demo}
echo "== build (macOS aarch64${DEMO:+, demo})"
cargo zigbuild --release --locked -p gallium-gui -p gallium-signer $features --target aarch64-apple-darwin
# On its own: its libraries' features must not end up in the other two.
cargo zigbuild --release --locked -p gallium-bluetooth --target aarch64-apple-darwin
app=dist/Gallium.app/Contents
rm -rf dist/Gallium.app
mkdir -p $app/MacOS $app/Resources
sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Info.plist >$app/Info.plist
cp /target/aarch64-apple-darwin/release/gallium $app/MacOS/
cp packaging/macos/AppIcon.icns $app/Resources/AppIcon.icns
# The signer: its own small app inside this one (own name, icon, process).
sig="$app/Helpers/Gallium Signer.app/Contents"
mkdir -p "$sig/MacOS" "$sig/Resources"
sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Signer-Info.plist >"$sig/Info.plist"
cp /target/aarch64-apple-darwin/release/gallium-signer "$sig/MacOS/"
cp packaging/macos/SignerIcon.icns "$sig/Resources/AppIcon.icns"
# The one program with Bluetooth: started when the signer needs it.
bt="$app/Helpers/Gallium Bluetooth.app/Contents"
mkdir -p "$bt/MacOS" "$bt/Resources"
sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Bluetooth-Info.plist >"$bt/Info.plist"
cp /target/aarch64-apple-darwin/release/gallium-bluetooth "$bt/MacOS/"
cp packaging/macos/BluetoothIcon.icns "$bt/Resources/AppIcon.icns"
# Reproducible: the build UUIDs set from the binaries' own content
# (repro.pl), then the app's manifest (its files' SHA-256s, signatures
# left out) for comparing it with other builds of this commit.
perl packaging/build/repro.pl fix $app/MacOS/gallium "$sig/MacOS/gallium-signer" "$bt/MacOS/gallium-bluetooth"
perl packaging/build/repro.pl manifest dist/Gallium.app >dist/Gallium.app.sha256
