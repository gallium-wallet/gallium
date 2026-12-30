# linux-package.sh deb|rpm: in the build container, after linux.sh: packs
# dist/linux-<arch>/ into dist/ as a package for both processors (or ARCHS). The
# libraries it asks for are those the programs load at run time.
# dist/linux-<kind>-<arch>.sha256 lists what goes in, the package's scripts
# too; it is compared with the release's known checksums (known.sh) before
# anything is packed. LIST_ONLY=1 only writes these lists (release-sums.sh).
kind=$1
# Counts packagings of one version: PKG=2 and on for tries between releases.
release=${PKG:-1}
archs=${ARCHS:-x86_64 aarch64}
website=https://gallium-wallet.github.io
summary="Bitcoin wallet with a separate offline signer"
about="Gallium shows your history and prepares transactions; its signer, a separate
program without network access, holds the keys and signs."
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
# What the packages run once installed, and before they are removed.
after="packaging/linux/after-install.sh packaging/linux/apparmor/load.sh packaging/linux/selinux/labels.sh packaging/linux/selinux/load.sh"
before="packaging/linux/apparmor/unload.sh packaging/linux/selinux/labels.sh packaging/linux/selinux/unload.sh"

# tree ARCH DIR: the installed files.
tree() {
  from=dist/linux-$1
  install -d "$2/usr/share/applications" "$2/usr/share/icons/hicolor/scalable/apps"
  install -Dm755 -t "$2/usr/bin" $from/gallium-launcher $from/gallium $from/gallium-signer $from/gallium-bluetooth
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
  # Used where the system runs AppArmor, else just files.
  install -Dm644 -t "$2/etc/apparmor.d" packaging/linux/apparmor/gallium-launcher packaging/linux/apparmor/gallium packaging/linux/apparmor/gallium-signer packaging/linux/apparmor/gallium-bluetooth
  # The same for SELinux.
  install -Dm644 -t "$2/usr/share/selinux/packages" packaging/linux/selinux/gallium.cil
  chmod -R u=rwX,go=rX "$2"
}

# Each kind: *_files ARCH lays out what goes in and lists it, *_pack ARCH packs it.
deb_files() {
  case $1 in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  root=$tmp/$1
  tree "$1" "$root"
  install -Dm644 packaging/linux/copyright "$root/usr/share/doc/gallium-wallet/copyright"
  install -d "$root/DEBIAN"
  # From the files, not from what they take on this disk.
  size=$(find "$root/usr" "$root/etc" -type f -printf '%s\n' | awk '{ k += int(($1 + 1023) / 1024) } END { print k }')
  cat >"$root/DEBIAN/control" <<EOF
Package: gallium-wallet
Version: $VERSION-$release
Architecture: $arch
Maintainer: Gallium
Homepage: $website
Section: utils
Priority: optional
Installed-Size: $size
Depends: libc6 (>= 2.17), libfontconfig1, libegl1, libgl1, libx11-6, libx11-xcb1, libxcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-egl1
Recommends: pcscd, libpcsclite1
Suggests: bluez
Description: $summary
$(echo "$about" | sed 's/^/ /')
EOF
  printf '%s\n' /etc/apparmor.d/gallium /etc/apparmor.d/gallium-bluetooth /etc/apparmor.d/gallium-launcher /etc/apparmor.d/gallium-signer >"$root/DEBIAN/conffiles"
  { echo '#!/bin/sh'; cat $after; } >"$root/DEBIAN/postinst"
  { echo '#!/bin/sh'; cat $before; } >"$root/DEBIAN/prerm"
  chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm"
  perl packaging/build/repro.pl manifest "$root"
}
deb_pack() {
  case $1 in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  dpkg-deb --root-owner-group -Zxz --build "$tmp/$1" "dist/gallium-wallet_$VERSION-${release}_$arch.deb"
}

rpm_files() {
  root=$tmp/$1
  tree "$1" "$root"
  install -Dm644 LICENSE "$root/usr/share/licenses/gallium-wallet/LICENSE"
  # What it needs and the scripts it runs: listed with the files.
  mkdir "$tmp/spec-$1"
  cat >"$tmp/spec-$1/gallium-wallet.spec" <<EOF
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
Suggests: bluez
# The SELinux policy is added with these, where they are.
OrderWithRequires: policycoreutils
OrderWithRequires: selinux-policy-targeted
%description
$about
%install
cp -a %{gallium_root}/. %{buildroot}/
%post
$(cat $after)
%preun
$(cat $before)
%files
%dir /etc/apparmor.d
%config(noreplace) /etc/apparmor.d/gallium
%config(noreplace) /etc/apparmor.d/gallium-bluetooth
%config(noreplace) /etc/apparmor.d/gallium-launcher
%config(noreplace) /etc/apparmor.d/gallium-signer
%license /usr/share/licenses/gallium-wallet/LICENSE
/usr/bin/gallium
/usr/bin/gallium-bluetooth
/usr/bin/gallium-launcher
/usr/bin/gallium-signer
/usr/share/applications/org.gallium.wallet.bluetooth.desktop
/usr/share/applications/org.gallium.wallet.desktop
/usr/share/applications/org.gallium.wallet.signer.desktop
/usr/share/icons/hicolor/scalable/apps/org.gallium.wallet.bluetooth.svg
/usr/share/icons/hicolor/scalable/apps/org.gallium.wallet.svg
/usr/share/icons/hicolor/scalable/apps/org.gallium.wallet.signer.svg
/usr/share/metainfo/org.gallium.wallet.metainfo.xml
/usr/lib/udev/rules.d/70-gallium.rules
/usr/share/selinux/packages/gallium.cil
EOF
  perl packaging/build/repro.pl manifest "$root"
  perl packaging/build/repro.pl manifest "$tmp/spec-$1"
}
rpm_pack() {
  # The programs stay as they were built: nothing stripped or rewritten.
  rpmbuild --quiet -bb --target "$1-linux" \
    --define "gallium_root $tmp/$1" --define "_topdir $tmp/rpm-$1" --define "_rpmdir $PWD/dist" --define "_rpmfilename %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm" \
    --define "_buildhost gallium" --define "use_source_date_epoch_as_buildtime 1" --define "build_mtime_policy clamp_to_source_date_epoch" \
    --define "__os_install_post %{nil}" --define "debug_package %{nil}" --define "_build_id_links none" \
    --define "_binary_payload w6.xzdio" "$tmp/spec-$1/gallium-wallet.spec"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rm -f dist/gallium-wallet[-_]"$VERSION-$release"[._]*.$kind
for a in $archs; do
  ${kind}_files $a >"dist/linux-$kind-$a.sha256"
done
[ -z "${LIST_ONLY:-}" ] || exit 0
# All of them before any is packed.
for a in $archs; do
  sh packaging/build/known.sh compare linux-$kind-$a "dist/linux-$kind-$a.sha256"
done
for a in $archs; do
  echo "== package ($kind, $a)"
  ${kind}_pack $a
done
ls -l dist/gallium-wallet*.$kind
