# In the build container: rustfmt check, clippy (deny warnings), tests.
echo "== fmt";    cargo fmt --all --check
echo "== clippy"; cargo clippy --workspace --all-targets --locked -- -D warnings
                  GALLIUM_STYLE=cupertino cargo clippy -p gallium-gui --features screenshot --locked -- -D warnings
                  cargo clippy -p gallium-signer --features screenshot --locked -- -D warnings
                  # Demo builds: demo mode, the Ledger emulator and its example.
                  cargo clippy -p gallium-gui -p gallium-signer -p gallium-hw-ledger --all-targets --features gallium-gui/demo,gallium-signer/demo,gallium-hw-ledger/emulator --locked -- -D warnings
                  # The camera only builds for macOS; USB has a macOS backend of its own.
                  cargo-zigbuild clippy -p gallium-camera -p gallium-usb -p gallium-hw-bitbox -p gallium-hw-trezor -p gallium-hw-ledger -p gallium-signer --target aarch64-apple-darwin --locked -- -D warnings
echo "== test";   cargo test --workspace --locked
