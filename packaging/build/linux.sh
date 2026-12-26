# In the build container: Linux x86_64 + aarch64 (glibc 2.17+).
# Demo mode and the Ledger emulator only with DEMO=1 (never for release).
features=${DEMO:+--features gallium-gui/demo,gallium-signer/demo}
for arch in x86_64 aarch64; do
  echo "== build (Linux $arch, glibc 2.17)"
  cargo zigbuild --release --locked -p gallium-gui -p gallium-signer $features --target $arch-unknown-linux-gnu.2.17
  mkdir -p dist/linux-$arch
  cp /target/$arch-unknown-linux-gnu/release/gallium /target/$arch-unknown-linux-gnu/release/gallium-signer dist/linux-$arch/
  # For the desktop's menu and icons (how: in the .desktop file).
  cp packaging/linux/*.desktop dist/linux-$arch/
  cp assets/icon.svg dist/linux-$arch/org.gallium.wallet.svg
  cp assets/signer-icon.svg dist/linux-$arch/org.gallium.wallet.signer.svg
  (cd dist/linux-$arch && sha256sum gallium gallium-signer *.desktop *.svg >SHA256SUMS)
done
