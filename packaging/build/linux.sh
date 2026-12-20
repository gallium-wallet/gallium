# In the build container: Linux x86_64 + aarch64 (glibc 2.17+).
for arch in x86_64 aarch64; do
  echo "== build (Linux $arch, glibc 2.17)"
  cargo zigbuild --release --locked -p gallium-gui -p gallium-signer --target $arch-unknown-linux-gnu.2.17
  mkdir -p dist/linux-$arch
  cp /target/$arch-unknown-linux-gnu/release/gallium /target/$arch-unknown-linux-gnu/release/gallium-signer dist/linux-$arch/
  (cd dist/linux-$arch && sha256sum gallium gallium-signer >SHA256SUMS)
done
