# In the build container: every window rendered headlessly.
rm -rf dist/shots
GALLIUM_STYLE=${GALLIUM_STYLE:-cupertino} cargo run --release --locked -p gallium-gui --features screenshot -- --screenshot dist/shots
rm -rf dist/signer-shots
cargo run --release --locked -p gallium-signer --features screenshot -- --screenshot dist/signer-shots
