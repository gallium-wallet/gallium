# In the build container: rustfmt check, clippy (deny warnings), tests.
echo "== fmt";    cargo fmt --all --check
echo "== clippy"; cargo clippy --workspace --all-targets --locked -- -D warnings
                  GALLIUM_STYLE=cupertino cargo clippy -p gallium-gui --all-targets --features screenshot --locked -- -D warnings
                  cargo clippy -p gallium-signer --features screenshot --locked -- -D warnings
                  # Demo builds: demo mode, the Ledger emulator and its example.
                  cargo clippy -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-hw-ledger --all-targets --features gallium-launcher/demo,gallium-gui/demo,gallium-signer/demo,gallium-hw-ledger/emulator --locked -- -D warnings
                  # Coinkite's card emulator link and its example.
                  cargo clippy -p gallium-hw-cktap --all-targets --features emulator --locked -- -D warnings
                  # The same for the Keycard applet's simulator.
                  cargo clippy -p gallium-hw-keycard --all-targets --features emulator --locked -- -D warnings
                  # And for Coldcard's.
                  cargo clippy -p gallium-hw-coldcard --all-targets --features emulator --locked -- -D warnings
                  # Bluetooth, the camera, USB and NFC have macOS backends of their own.
                  cargo-zigbuild clippy -p gallium-camera -p gallium-usb -p gallium-nfc -p gallium-hw-cktap -p gallium-hw-keycard -p gallium-hw-coldcard -p gallium-hw-bitbox -p gallium-hw-trezor -p gallium-hw-ledger -p gallium-signer -p gallium-bluetooth -p gallium-gui -p gallium-launcher --target aarch64-apple-darwin --locked -- -D warnings
                  # What of the app, the signer, Bluetooth and the camera is Windows' own.
                  cargo-zigbuild clippy -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-bluetooth -p gallium-camera -p gallium-shape --target x86_64-pc-windows-gnu --locked -- -D warnings
echo "== test";   cargo test --workspace --locked
                  # macOS's widgets are sized otherwise: the windows' tests with them too,
                  # and the one that looks at pixels.
                  GALLIUM_STYLE=cupertino cargo test -p gallium-gui --features screenshot --locked
echo "== build scripts"; sh packaging/build/test-known.sh; sh packaging/build/test-version.sh; sh packaging/build/test-review.sh
