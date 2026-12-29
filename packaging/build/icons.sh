# In the build container (make icons): the macOS and Windows icons and the
# windows' own (Windows, Linux), made from assets/*.svg and kept in
# packaging/macos/, packaging/windows/ and assets/ so that release builds do not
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
# ico <svg> <out.ico>: PNG pictures in an .ico (Windows Vista and later).
ico() {
  tmp=$(mktemp -d)
  for px in 16 24 32 48 64 256; do rsvg-convert -w $px -h $px "$1" -o $tmp/$px.png; done
  python3 -c '
import struct, sys
sizes = [16, 24, 32, 48, 64, 256]
pngs = [open(f"{sys.argv[1]}/{n}.png", "rb").read() for n in sizes]
at = 6 + 16 * len(sizes)
head = struct.pack("<HHH", 0, 1, len(sizes))
for n, p in zip(sizes, pngs):
    head += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(p), at)
    at += len(p)
open(sys.argv[2], "wb").write(head + b"".join(pngs))
' $tmp "$2"
  rm -rf $tmp
  echo "wrote $2"
}
ico assets/icon.svg packaging/windows/gallium.ico
ico assets/signer-icon.svg packaging/windows/gallium-signer.ico
ico assets/bluetooth-icon.svg packaging/windows/gallium-bluetooth.ico
for i in icon signer-icon; do
  rsvg-convert -w 128 -h 128 assets/$i.svg -o assets/$i-window.png
  echo "wrote assets/$i-window.png"
done
