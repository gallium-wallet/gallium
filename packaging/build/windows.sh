# In the build container: Windows x86_64 + arm64.
for t in x86_64-pc-windows-gnu aarch64-pc-windows-gnullvm; do
  echo "== build ($t)"
  cargo zigbuild --release --locked -p gallium-gui -p gallium-signer --target $t
  out=dist/windows-${t%%-*}
  mkdir -p $out
  cp /target/$t/release/gallium.exe /target/$t/release/gallium-signer.exe $out/
  (cd $out && sha256sum gallium.exe gallium-signer.exe >SHA256SUMS)
done
