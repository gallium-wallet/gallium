# In the build container: Windows x86_64 + arm64.
# Demo mode and the Ledger emulator only with DEMO=1 (never for release).
features=${DEMO:+--features gallium-gui/demo,gallium-signer/demo,gallium-launcher/demo}
for t in x86_64-pc-windows-gnu aarch64-pc-windows-gnullvm; do
  echo "== build ($t)"
  cargo zigbuild --release --locked -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-bluetooth $features --target $t
  out=dist/windows-${t%%-*}
  mkdir -p $out
  cp /target/$t/release/gallium-launcher.exe /target/$t/release/gallium.exe /target/$t/release/gallium-signer.exe /target/$t/release/gallium-bluetooth.exe $out/
  # Reproducible: the link stamps set from the files' own content.
  perl packaging/build/repro.pl fix $out/gallium-launcher.exe $out/gallium.exe $out/gallium-signer.exe $out/gallium-bluetooth.exe
  (cd $out && sha256sum gallium-launcher.exe gallium.exe gallium-signer.exe gallium-bluetooth.exe >SHA256SUMS)
done
