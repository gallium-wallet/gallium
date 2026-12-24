# In the build container (make icons): the macOS icons, made from
# assets/*.svg and kept in packaging/macos/ so that release builds do not
# depend on the tools' versions (rsvg-convert, png2icns). Run it after
# changing an icon and commit the result.
# icon <svg> <out.icns>
icon() {
  tmp=$(mktemp -d)
  for px in 16 32 128 256 512; do rsvg-convert -w $px -h $px "$1" -o $tmp/$px.png; done
  png2icns "$2" $tmp/*.png >/dev/null
  rm -rf $tmp
  echo "wrote $2"
}
icon assets/icon.svg packaging/macos/AppIcon.icns
icon assets/signer-icon.svg packaging/macos/SignerIcon.icns
icon assets/bluetooth-icon.svg packaging/macos/BluetoothIcon.icns
