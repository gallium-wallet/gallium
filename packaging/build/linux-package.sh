# linux-package.sh deb|rpm: in the build container, after linux.sh: packs
# dist/linux-<arch>/ into dist/ as a package for both processors. The
# libraries it asks for are those the programs load at run time.
kind=$1
# Counts packagings of one version: 2 when only the package changes.
release=1
website=https://gallium-wallet.github.io
summary="Bitcoin wallet with a separate offline signer"
about="Gallium shows your history and prepares transactions; its signer, a separate
program without network access, holds the keys and signs."
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}

# tree ARCH DIR: the installed files.
tree() {
  from=dist/linux-$1
  install -d "$2/usr/share/applications" "$2/usr/share/icons/hicolor/scalable/apps"
  install -Dm755 -t "$2/usr/bin" $from/gallium $from/gallium-signer
  for f in $from/*.desktop; do
    # Without the notes on installing by hand.
    sed '/^#/d' "$f" >"$2/usr/share/applications/${f##*/}"
  done
  install -m644 -t "$2/usr/share/icons/hicolor/scalable/apps" $from/*.svg
  # For software centers: license, developer, website, pictures, date.
  install -d "$2/usr/share/metainfo"
  python3 packaging/build/release-notes.py "$VERSION" >"$tmp/notes"
  sed -e "s/@VERSION@/$VERSION/; s/@DATE@/$(date -u -d "@$SOURCE_DATE_EPOCH" +%F)/" -e "/@NOTES@/{r $tmp/notes" -e 'd;}' \
    packaging/linux/org.gallium.wallet.metainfo.xml >"$2/usr/share/metainfo/org.gallium.wallet.metainfo.xml"
  install -Dm644 -t "$2/usr/lib/udev/rules.d" packaging/linux/70-gallium.rules
  chmod -R u=rwX,go=rX "$2"
}

deb() {
  case $1 in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  root=$tmp/$1
  tree "$1" "$root"
  install -Dm644 packaging/linux/copyright "$root/usr/share/doc/gallium-wallet/copyright"
  install -d "$root/DEBIAN"
  cat >"$root/DEBIAN/control" <<EOF
Package: gallium-wallet
Version: $VERSION-$release
Architecture: $arch
Maintainer: Gallium
Homepage: $website
Section: utils
Priority: optional
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: libc6 (>= 2.17), libfontconfig1, libegl1, libgl1, libx11-6, libx11-xcb1, libxcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-egl1
Recommends: pcscd, libpcsclite1
Description: $summary
$(echo "$about" | sed 's/^/ /')
EOF
  { echo '#!/bin/sh'; cat packaging/linux/after-install.sh; } >"$root/DEBIAN/postinst"
  chmod 755 "$root/DEBIAN/postinst"
  dpkg-deb --root-owner-group -Zxz --build "$root" "dist/gallium-wallet_$VERSION-${release}_$arch.deb"
}

rpm() {
  root=$tmp/$1
  tree "$1" "$root"
  install -Dm644 LICENSE "$root/usr/share/licenses/gallium-wallet/LICENSE"
  cat >"$tmp/$1.spec" <<EOF
Name: gallium-wallet
Version: $VERSION
Release: $release
Summary: $summary
License: GPL-3.0-only
URL: $website
Vendor: Gallium
AutoReqProv: no
$(for l in libc.so.6 libfontconfig.so.1 libEGL.so.1 libGL.so.1 libX11.so.6 libX11-xcb.so.1 libxcb.so.1 \
    libXcursor.so.1 libXi.so.6 libxkbcommon.so.0 libxkbcommon-x11.so.0 libwayland-client.so.0 libwayland-egl.so.1; do
    echo "Requires: $l()(64bit)"
  done)
Recommends: pcsc-lite
Recommends: libpcsclite.so.1()(64bit)
%description
$about
%install
cp -a $root/. %{buildroot}/
%post
$(cat packaging/linux/after-install.sh)
%files
%license /usr/share/licenses/gallium-wallet/LICENSE
/usr/bin/gallium
/usr/bin/gallium-signer
/usr/share/applications/org.gallium.wallet.desktop
/usr/share/applications/org.gallium.wallet.signer.desktop
/usr/share/icons/hicolor/scalable/apps/org.gallium.wallet.svg
/usr/share/icons/hicolor/scalable/apps/org.gallium.wallet.signer.svg
/usr/share/metainfo/org.gallium.wallet.metainfo.xml
/usr/lib/udev/rules.d/70-gallium.rules
EOF
  # The programs stay as they were built: nothing stripped or rewritten.
  rpmbuild --quiet -bb --target "$1-linux" \
    --define "_topdir $tmp/rpm-$1" --define "_rpmdir $PWD/dist" --define "_rpmfilename %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm" \
    --define "_buildhost gallium" --define "use_source_date_epoch_as_buildtime 1" --define "build_mtime_policy clamp_to_source_date_epoch" \
    --define "__os_install_post %{nil}" --define "debug_package %{nil}" --define "_build_id_links none" \
    --define "_binary_payload w6.xzdio" "$tmp/$1.spec"
}

tmp=$(mktemp -d)
for a in x86_64 aarch64; do
  echo "== package ($kind, $a)"
  $kind $a
done
rm -rf "$tmp"
ls -l dist/gallium-wallet*.$kind
