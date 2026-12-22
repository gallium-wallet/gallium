# In the build container: dist/Gallium.app (unsigned; sign-macos.sh signs
# it on the Mac).
# Demo mode and the Ledger emulator only with DEMO=1 (never for release).
features=${DEMO:+--features gallium-gui/demo,gallium-signer/demo}
echo "== build (macOS aarch64${DEMO:+, demo})"
cargo zigbuild --release --locked -p gallium-gui -p gallium-signer $features --target aarch64-apple-darwin
# icon <svg> <out.icns>
icon() {
  tmp=$(mktemp -d)
  for px in 16 32 128 256 512; do rsvg-convert -w $px -h $px "$1" -o $tmp/$px.png; done
  png2icns "$2" $tmp/*.png >/dev/null
  rm -rf $tmp
}
app=dist/Gallium.app/Contents
rm -rf dist/Gallium.app
mkdir -p $app/MacOS $app/Resources
sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Info.plist >$app/Info.plist
cp /target/aarch64-apple-darwin/release/gallium $app/MacOS/
icon assets/icon.svg $app/Resources/AppIcon.icns
# The signer: its own small app inside this one (own name, icon, process).
sig="$app/Helpers/Gallium Signer.app/Contents"
mkdir -p "$sig/MacOS" "$sig/Resources"
sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUNDLE_ID@|$BUNDLE_ID|g" packaging/macos/Signer-Info.plist >"$sig/Info.plist"
cp /target/aarch64-apple-darwin/release/gallium-signer "$sig/MacOS/"
icon assets/signer-icon.svg "$sig/Resources/AppIcon.icns"
