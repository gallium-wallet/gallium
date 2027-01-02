# Open source projects used in Gallium

Made by `packaging/build/third-party.sh` from `Cargo.lock` and the crates' own manifests:
do not edit. It lists what is built into the released programs, with the
license and address each project states; each license links
to its texts in `licenses/`, as the project ships them or, where it ships none,
from its repository. Not listed: what is used only to
build or test Gallium, the compiler's own runtime, and what the system
brings. Under "Not Rust packages" is also what Gallium's own code takes from
others: word lists, and Trezor's message definitions, of which it has a
hand-written subset. Of `tangem-sdk-android`, `status-keycard`,
`keycard-shell` and Coldcard's firmware no code is built in, only facts of their
protocols are used.

## Used directly (56)

| Project | Version | License | Built in on | Address |
|---|---|---|---|---|
| aes | 0.8.4 | [MIT OR Apache-2.0](licenses/aes.txt) | all | https://github.com/RustCrypto/block-ciphers |
| arboard | 3.7.0 | [MIT OR Apache-2.0](licenses/arboard.txt) | all | https://github.com/1Password/arboard |
| argon2 | 0.6.0 | [MIT OR Apache-2.0](licenses/argon2.txt) | all | https://github.com/RustCrypto/password-hashes |
| base64 | 0.22.1 | [MIT OR Apache-2.0](licenses/base64.txt) | all | https://github.com/marshallpierce/rust-base64 |
| bip39 | 2.2.2 | [CC0-1.0](licenses/bip39.txt) | all | https://github.com/rust-bitcoin/rust-bip39/ |
| bitbox-api | 0.13.0 | [Apache-2.0](licenses/bitbox-api.txt) | all | https://github.com/BitBoxSwiss/bitbox-api-rs/ |
| bitcoin | 0.32.103 | [CC0-1.0](licenses/bitcoin.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin/ |
| block2 | 0.6.2 | [MIT](licenses/block2.txt) | macOS | https://github.com/madsmtm/objc2 |
| btleplug | 0.13.7 | [MIT OR Apache-2.0 OR BSD-3-Clause](licenses/btleplug.txt) | macOS | https://github.com/deviceplug/btleplug |
| chacha20poly1305 | 0.11.0 | [Apache-2.0 OR MIT](licenses/chacha20poly1305.txt) | all | https://github.com/RustCrypto/AEADs |
| crypto-bigint | 0.6.1 | [Apache-2.0 OR MIT](licenses/crypto-bigint.txt) | all | https://github.com/RustCrypto/crypto-bigint |
| fontique | 0.12.0 | [Apache-2.0 OR MIT](licenses/fontique.txt) | all | https://github.com/linebender/parley |
| futures | 0.3.34 | [MIT OR Apache-2.0](licenses/futures.txt) | macOS, Linux | https://github.com/rust-lang/futures-rs |
| getrandom | 0.4.4 | [MIT OR Apache-2.0](licenses/getrandom.txt) | all | https://github.com/rust-random/getrandom |
| hidapi | 2.6.7 | [MIT](licenses/hidapi.txt) | all | https://github.com/ruabmbua/hidapi-rs |
| ledger_bitcoin_client | 0.8.0 | [Apache-2.0](licenses/ledger_bitcoin_client.txt) | all | https://github.com/LedgerHQ/app-bitcoin |
| libc | 0.2.191 | [MIT OR Apache-2.0](licenses/libc.txt) | all | https://github.com/rust-lang/libc |
| minicbor | 2.3.1 | [BlueOak-1.0.0](licenses/minicbor.txt) | all | https://github.com/twittner/minicbor |
| miniz_oxide | 0.8.9 | [MIT OR Zlib OR Apache-2.0](licenses/miniz_oxide.txt) | all | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| nusb | 0.2.9 | [Apache-2.0 OR MIT](licenses/nusb.txt) | all | https://github.com/kevinmehall/nusb |
| objc2 | 0.6.5 | [MIT](licenses/objc2.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-app-kit | 0.3.2 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-app-kit.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-foundation | 0.3.2 | [MIT](licenses/objc2-foundation.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-user-notifications | 0.3.2 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-user-notifications.txt) | macOS | https://github.com/madsmtm/objc2 |
| pollster | 0.4.0 | [Apache-2.0 OR MIT](licenses/pollster.txt) | all | https://github.com/zesterer/pollster |
| prost | 0.14.6 | [Apache-2.0](licenses/prost.txt) | all | https://github.com/tokio-rs/prost |
| qrcode | 0.14.1 | [MIT OR Apache-2.0](licenses/qrcode.txt) | all | https://github.com/kennytm/qrcode-rust |
| raw-window-handle | 0.6.2 | [MIT OR Apache-2.0 OR Zlib](licenses/raw-window-handle.txt) | all | https://github.com/rust-windowing/raw-window-handle |
| rusqlite | 0.44.0 | [MIT](licenses/rusqlite.txt) | all | https://github.com/rusqlite/rusqlite |
| rustls | 0.23.49 | [Apache-2.0 OR ISC OR MIT](licenses/rustls.txt) | all | https://github.com/rustls/rustls |
| rxing | 0.9.4 | [Apache-2.0](licenses/rxing.txt) | all | https://github.com/rxing-core/rxing |
| serde | 1.0.230 | [MIT OR Apache-2.0](licenses/serde.txt) | all | https://github.com/serde-rs/serde |
| serde_json | 1.0.157 | [MIT OR Apache-2.0](licenses/serde_json.txt) | all | https://github.com/serde-rs/json |
| sha2 | 0.10.9 | [MIT OR Apache-2.0](licenses/sha2.txt) | all | https://github.com/RustCrypto/hashes |
| slint | 1.19.1 | [GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0](licenses/slint.txt) | all | https://github.com/slint-ui/slint |
| subtle | 2.6.1 | [BSD-3-Clause](licenses/subtle.txt) | all | https://github.com/dalek-cryptography/subtle |
| thiserror | 2.0.21 | [MIT OR Apache-2.0](licenses/thiserror.txt) | all | https://github.com/dtolnay/thiserror |
| tokio | 1.54.2 | [MIT](licenses/tokio.txt) | all | https://github.com/tokio-rs/tokio |
| trezor-noise-rust-crypto | 0.6.3 | [Unlicense](licenses/trezor-noise-rust-crypto.txt) | all | https://github.com/trezor/noise-rust |
| trezor-thp | 0.1.1 | [MIT OR Apache-2.0](licenses/trezor-thp.txt) | all | https://github.com/trezor/trezor-firmware/tree/main/rust/trezor-thp |
| unicode-normalization | 0.1.26 | [(MIT OR Apache-2.0) AND Unicode-3.0](licenses/unicode-normalization.txt) | all | https://github.com/unicode-rs/unicode-normalization |
| ur | 0.5.2 | [MIT](licenses/ur.txt) | all | https://github.com/dspicher/ur-rs/ |
| uuid | 1.29.3 | [Apache-2.0 OR MIT](licenses/uuid.txt) | all | https://github.com/uuid-rs/uuid |
| wayland-backend | 0.3.17 | [MIT](licenses/wayland-backend.txt) | Linux | https://github.com/smithay/wayland-rs |
| wayland-client | 0.31.15 | [MIT](licenses/wayland-client.txt) | Linux | https://github.com/smithay/wayland-rs |
| wayland-protocols | 0.32.13 | [MIT](licenses/wayland-protocols.txt) | Linux | https://github.com/smithay/wayland-rs |
| webpki-roots | 1.0.12 | [CDLA-Permissive-2.0](licenses/webpki-roots.txt) | all | https://github.com/rustls/webpki-roots |
| windows | 0.62.2 | [MIT OR Apache-2.0](licenses/windows.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-future | 0.3.2 | [MIT OR Apache-2.0](licenses/windows-future.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-registry | 0.6.1 | [MIT OR Apache-2.0](licenses/windows-registry.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-sys | 0.61.2 | [MIT OR Apache-2.0](licenses/windows-sys.txt) | Windows | https://github.com/microsoft/windows-rs |
| x25519-dalek | 2.0.1 | [BSD-3-Clause](licenses/x25519-dalek.txt) | all | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek |
| x509-cert | 0.2.5 | [Apache-2.0 OR MIT](licenses/x509-cert.txt) | all | https://github.com/RustCrypto/formats/tree/master/x509-cert |
| zbus | 5.19.0 | [MIT](licenses/zbus.txt) | Linux | https://github.com/z-galaxy/zbus/ |
| zeroize | 1.9.2 | [Apache-2.0 OR MIT](licenses/zeroize.txt) | all | https://github.com/RustCrypto/utils |
| zune-jpeg | 0.5.17 | [MIT OR Apache-2.0 OR Zlib](licenses/zune-jpeg.txt) | all | https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg |

## Not Rust packages

| Project | Version | License | Built in on | Address |
|---|---|---|---|---|
| DejaVu Sans Mono (font) | 2.37 | [Bitstream Vera and Arev](crates/gui/ui/fonts/LICENSE-DejaVu.txt) | all | https://dejavu-fonts.github.io |
| tangem-sdk-android | 00fd1a0 | [MIT](licenses/tangem-sdk-android.txt) | all | https://github.com/tangem/tangem-sdk-android/tree/00fd1a0171fc0f16d505f8272e9910613299f9f6 |
| status-keycard | 4.0.1 | Apache-2.0 | all | https://github.com/keycard-tech/status-keycard/tree/37393a2cbe9a54352cc8d69e97fc7ea08a840625 |
| keycard-shell | b7c6f25 | MIT | all | https://github.com/keycard-tech/keycard-shell |
| Coldcard firmware | 8ba875b | MIT with the Commons Clause | all | https://github.com/Coldcard/firmware |
| trezor-firmware, `common` (message definitions) | not pinned | [LGPL-3.0](licenses/trezor-firmware-common.txt) | all | https://github.com/trezor/trezor-firmware/tree/main/common |
| python-shamir-mnemonic (SLIP-39 word list, test vectors) | not pinned | [MIT](licenses/python-shamir-mnemonic.txt) | all | https://github.com/trezor/python-shamir-mnemonic |
| Electrum (word list of its old seeds) | not pinned | [MIT](licenses/electrum.txt) | all | https://github.com/spesmilo/electrum |
| Rust's standard library | the compiler's | [MIT OR Apache-2.0](licenses/rust-standard-library.txt) | all | https://github.com/rust-lang/rust |

## Brought along by those (402)

| Project | Version | License | Built in on | Address |
|---|---|---|---|---|
| ab_glyph | 0.2.33 | [Apache-2.0](licenses/ab_glyph.txt) | Linux | https://github.com/alexheretic/ab-glyph |
| ab_glyph_rasterizer | 0.1.10 | [Apache-2.0](licenses/ab_glyph_rasterizer.txt) | Linux | https://github.com/alexheretic/ab-glyph |
| accesskit | 0.25.2 | [MIT OR Apache-2.0](licenses/accesskit.txt) | all | https://github.com/AccessKit/accesskit |
| accesskit_atspi_common | 0.21.2 | [MIT OR Apache-2.0](licenses/accesskit_atspi_common.txt) | Linux | https://github.com/AccessKit/accesskit |
| accesskit_consumer | 0.39.3 | [MIT OR Apache-2.0](licenses/accesskit_consumer.txt) | all | https://github.com/AccessKit/accesskit |
| accesskit_macos | 0.27.3 | [MIT OR Apache-2.0](licenses/accesskit_macos.txt) | macOS | https://github.com/AccessKit/accesskit |
| accesskit_unix | 0.24.2 | [MIT OR Apache-2.0](licenses/accesskit_unix.txt) | Linux | https://github.com/AccessKit/accesskit |
| accesskit_windows | 0.35.3 | [MIT OR Apache-2.0](licenses/accesskit_windows.txt) | Windows | https://github.com/AccessKit/accesskit |
| accesskit_winit | 0.34.3 | [Apache-2.0](licenses/accesskit_winit.txt) | all | https://github.com/AccessKit/accesskit |
| adler2 | 2.0.1 | [0BSD OR MIT OR Apache-2.0](licenses/adler2.txt) | all | https://github.com/oyvindln/adler2 |
| aead | 0.5.2 | [MIT OR Apache-2.0](licenses/aead.txt) | all | https://github.com/RustCrypto/traits |
| aead | 0.6.1 | [MIT OR Apache-2.0](licenses/aead.txt) | all | https://github.com/RustCrypto/traits |
| aes-gcm | 0.10.3 | [Apache-2.0 OR MIT](licenses/aes-gcm.txt) | all | https://github.com/RustCrypto/AEADs |
| ahash | 0.8.17 | [MIT OR Apache-2.0](licenses/ahash.txt) | Linux | https://github.com/tkaitchuck/ahash |
| aho-corasick | 1.1.5 | [Unlicense OR MIT](licenses/aho-corasick.txt) | all | https://github.com/BurntSushi/aho-corasick |
| allocator-api2 | 0.2.22 | [MIT OR Apache-2.0](licenses/allocator-api2.txt) | all | https://github.com/zakarumych/allocator-api2 |
| arrayref | 0.3.9 | [BSD-2-Clause](licenses/arrayref.txt) | all | https://github.com/droundy/arrayref |
| arrayvec | 0.7.9 | [MIT OR Apache-2.0](licenses/arrayvec.txt) | all | https://github.com/bluss/arrayvec |
| as-raw-xcb-connection | 1.0.1 | [MIT OR Apache-2.0](licenses/as-raw-xcb-connection.txt) | Linux | https://github.com/psychon/as-raw-xcb-connection |
| async-broadcast | 0.7.2 | [MIT OR Apache-2.0](licenses/async-broadcast.txt) | Linux | https://github.com/smol-rs/async-broadcast |
| async-channel | 2.5.0 | [Apache-2.0 OR MIT](licenses/async-channel.txt) | Linux | https://github.com/smol-rs/async-channel |
| async-executor | 1.14.1 | [Apache-2.0 OR MIT](licenses/async-executor.txt) | Linux | https://github.com/smol-rs/async-executor |
| async-io | 2.6.0 | [Apache-2.0 OR MIT](licenses/async-io.txt) | Linux | https://github.com/smol-rs/async-io |
| async-lock | 3.5.0 | [Apache-2.0 OR MIT](licenses/async-lock.txt) | Linux | https://github.com/smol-rs/async-lock |
| async-process | 2.6.0 | [Apache-2.0 OR MIT](licenses/async-process.txt) | Linux | https://github.com/smol-rs/async-process |
| async-signal | 0.2.15 | [Apache-2.0 OR MIT](licenses/async-signal.txt) | Linux | https://github.com/smol-rs/async-signal |
| async-task | 4.8.0 | [Apache-2.0 OR MIT](licenses/async-task.txt) | Linux | https://github.com/smol-rs/async-task |
| atomic-waker | 1.1.2 | [Apache-2.0 OR MIT](licenses/atomic-waker.txt) | Linux | https://github.com/smol-rs/atomic-waker |
| atspi | 0.29.0 | [Apache-2.0 OR MIT](licenses/atspi.txt) | Linux | https://github.com/odilia-app/atspi |
| atspi-common | 0.13.0 | [Apache-2.0 OR MIT](licenses/atspi-common.txt) | Linux | https://github.com/odilia-app/atspi |
| atspi-proxies | 0.13.0 | [Apache-2.0 OR MIT](licenses/atspi-proxies.txt) | Linux | https://github.com/odilia-app/atspi |
| base32 | 0.5.1 | [MIT OR Apache-2.0](licenses/base32.txt) | all | https://github.com/andreasots/base32 |
| base58ck | 0.1.101 | [CC0-1.0](licenses/base58ck.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin/ |
| base64 | 0.21.7 | [MIT OR Apache-2.0](licenses/base64.txt) | all | https://github.com/marshallpierce/rust-base64 |
| base64 | 0.23.1 | [MIT OR Apache-2.0](licenses/base64.txt) | all | https://github.com/marshallpierce/rust-base64 |
| base64ct | 1.8.3 | [Apache-2.0 OR MIT](licenses/base64ct.txt) | all | https://github.com/RustCrypto/formats |
| basic-udev | 0.1.3 | [MIT OR Apache-2.0](licenses/basic-udev.txt) | Linux | https://github.com/xobs/basic-udev |
| bech32 | 0.11.1 | [MIT](licenses/bech32.txt) | all | https://github.com/rust-bitcoin/rust-bech32 |
| bitcoin-consensus-encoding | 1.3.0 | [CC0-1.0](licenses/bitcoin-consensus-encoding.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin/ |
| bitcoin-internals | 0.6.0 | [CC0-1.0](licenses/bitcoin-internals.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin/ |
| bitcoin-internals | 0.7.0 | [CC0-1.0](licenses/bitcoin-internals.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin/ |
| bitcoin-io | 0.1.101 | [CC0-1.0](licenses/bitcoin-io.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin |
| bitcoin-units | 0.1.102 | [CC0-1.0](licenses/bitcoin-units.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin/ |
| bitcoin_hashes | 0.14.101 | [CC0-1.0](licenses/bitcoin_hashes.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin |
| bitcoin_hashes | 1.2.0 | [CC0-1.0](licenses/bitcoin_hashes.txt) | all | https://github.com/rust-bitcoin/rust-bitcoin |
| bitflags | 1.3.2 | [MIT OR Apache-2.0](licenses/bitflags.txt) | macOS | https://github.com/bitflags/bitflags |
| bitflags | 2.13.2 | [MIT OR Apache-2.0](licenses/bitflags.txt) | all | https://github.com/bitflags/bitflags |
| blake2 | 0.10.6 | [MIT OR Apache-2.0](licenses/blake2.txt) | all | https://github.com/RustCrypto/hashes |
| blake2 | 0.11.0 | [MIT OR Apache-2.0](licenses/blake2.txt) | all | https://github.com/RustCrypto/hashes |
| block-buffer | 0.10.4 | [MIT OR Apache-2.0](licenses/block-buffer.txt) | all | https://github.com/RustCrypto/utils |
| block-buffer | 0.12.2 | [MIT OR Apache-2.0](licenses/block-buffer.txt) | all | https://github.com/RustCrypto/utils |
| block2 | 0.5.1 | [MIT](licenses/block2.txt) | macOS | https://github.com/madsmtm/objc2 |
| blocking | 1.7.0 | [Apache-2.0 OR MIT](licenses/blocking.txt) | Linux | https://github.com/smol-rs/blocking |
| bytemuck | 1.25.2 | [Zlib OR Apache-2.0 OR MIT](licenses/bytemuck.txt) | all | https://github.com/Lokathor/bytemuck |
| byteorder | 1.5.1 | [Unlicense OR MIT](licenses/byteorder.txt) | all | https://github.com/BurntSushi/byteorder |
| byteorder-lite | 0.1.0 | [Unlicense OR MIT](licenses/byteorder-lite.txt) | all | https://github.com/image-rs/byteorder-lite |
| bytes | 1.12.2 | [MIT](licenses/bytes.txt) | all | https://github.com/tokio-rs/bytes |
| calloop | 0.13.0 | [MIT](licenses/calloop.txt) | Linux | https://github.com/Smithay/calloop |
| calloop | 0.14.5 | [MIT](licenses/calloop.txt) | Linux | https://github.com/Smithay/calloop |
| calloop-wayland-source | 0.3.0 | [MIT](licenses/calloop-wayland-source.txt) | Linux | https://github.com/smithay/calloop-wayland-source |
| calloop-wayland-source | 0.4.2 | [MIT](licenses/calloop-wayland-source.txt) | Linux | https://github.com/smithay/calloop-wayland-source |
| cfg-if | 1.0.5 | [MIT OR Apache-2.0](licenses/cfg-if.txt) | all | https://github.com/rust-lang/cfg-if |
| cgl | 0.3.2 | [MIT OR Apache-2.0](licenses/cgl.txt) | macOS | https://github.com/servo/cgl-rs |
| chacha20 | 0.10.2 | [MIT OR Apache-2.0](licenses/chacha20.txt) | all | https://github.com/RustCrypto/stream-ciphers |
| chacha20 | 0.9.1 | [Apache-2.0 OR MIT](licenses/chacha20.txt) | all | https://github.com/RustCrypto/stream-ciphers |
| chacha20poly1305 | 0.10.1 | [Apache-2.0 OR MIT](licenses/chacha20poly1305.txt) | all | https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305 |
| chrono | 0.4.46 | [MIT OR Apache-2.0](licenses/chrono.txt) | all | https://github.com/chronotope/chrono |
| cipher | 0.4.4 | [MIT OR Apache-2.0](licenses/cipher.txt) | all | https://github.com/RustCrypto/traits |
| cipher | 0.5.2 | [MIT OR Apache-2.0](licenses/cipher.txt) | all | https://github.com/RustCrypto/traits |
| clipboard-win | 5.5.0 | [BSL-1.0](licenses/clipboard-win.txt) | Windows | https://github.com/DoumanAsh/clipboard-win |
| clru | 0.6.3 | [MIT](licenses/clru.txt) | all | https://github.com/marmeladema/clru-rs |
| cmov | 0.5.4 | [Apache-2.0 OR MIT](licenses/cmov.txt) | all | https://github.com/RustCrypto/utils |
| codepage-437 | 0.1.0 | [MIT](licenses/codepage-437.txt) | all | https://github.com/nabijaczleweli/codepage-437 |
| color_quant | 1.1.0 | [MIT](licenses/color_quant.txt) | all | https://github.com/image-rs/color_quant.git |
| concurrent-queue | 2.5.0 | [Apache-2.0 OR MIT](licenses/concurrent-queue.txt) | Linux | https://github.com/smol-rs/concurrent-queue |
| const-field-offset | 0.2.1 | [MIT OR Apache-2.0](licenses/const-field-offset.txt) | all | https://github.com/slint-ui/slint |
| const-oid | 0.9.6 | [Apache-2.0 OR MIT](licenses/const-oid.txt) | all | https://github.com/RustCrypto/formats/tree/master/const-oid |
| core-foundation | 0.10.1 | [MIT OR Apache-2.0](licenses/core-foundation.txt) | macOS | https://github.com/servo/core-foundation-rs |
| core-foundation | 0.9.4 | [MIT OR Apache-2.0](licenses/core-foundation.txt) | macOS | https://github.com/servo/core-foundation-rs |
| core-foundation-sys | 0.8.7 | [MIT OR Apache-2.0](licenses/core-foundation-sys.txt) | macOS | https://github.com/servo/core-foundation-rs |
| core-graphics | 0.23.2 | [MIT OR Apache-2.0](licenses/core-graphics.txt) | macOS | https://github.com/servo/core-foundation-rs |
| core-graphics-types | 0.1.3 | [MIT OR Apache-2.0](licenses/core-graphics-types.txt) | macOS | https://github.com/servo/core-foundation-rs |
| core_detect | 1.0.0 | [MIT OR Apache-2.0](licenses/core_detect.txt) | Linux, Windows | https://github.com/thomcc/core_detect |
| cpufeatures | 0.2.17 | [MIT OR Apache-2.0](licenses/cpufeatures.txt) | all | https://github.com/RustCrypto/utils |
| cpufeatures | 0.3.2 | [MIT OR Apache-2.0](licenses/cpufeatures.txt) | Linux, Windows | https://github.com/RustCrypto/utils |
| crc | 3.4.0 | [MIT OR Apache-2.0](licenses/crc.txt) | all | https://github.com/mrhooray/crc-rs.git |
| crc-catalog | 2.5.0 | [MIT OR Apache-2.0](licenses/crc-catalog.txt) | all | https://github.com/akhilles/crc-catalog.git |
| crc32fast | 1.5.6 | [MIT OR Apache-2.0](licenses/crc32fast.txt) | all | https://github.com/srijs/rust-crc32fast |
| critical-section | 1.2.0 | [MIT OR Apache-2.0](licenses/critical-section.txt) | all | https://github.com/rust-embedded/critical-section |
| crossbeam-channel | 0.5.17 | [MIT OR Apache-2.0](licenses/crossbeam-channel.txt) | macOS, Windows | https://github.com/crossbeam-rs/crossbeam |
| crossbeam-utils | 0.8.23 | [MIT OR Apache-2.0](licenses/crossbeam-utils.txt) | all | https://github.com/crossbeam-rs/crossbeam |
| crypto-common | 0.1.7 | [MIT OR Apache-2.0](licenses/crypto-common.txt) | all | https://github.com/RustCrypto/traits |
| crypto-common | 0.2.2 | [MIT OR Apache-2.0](licenses/crypto-common.txt) | all | https://github.com/RustCrypto/traits |
| ctr | 0.9.2 | [MIT OR Apache-2.0](licenses/ctr.txt) | all | https://github.com/RustCrypto/block-modes |
| ctutils | 0.4.9 | [Apache-2.0 OR MIT](licenses/ctutils.txt) | all | https://github.com/RustCrypto/utils |
| cursor-icon | 1.2.0 | [MIT OR Apache-2.0 OR Zlib](licenses/cursor-icon.txt) | all | https://github.com/rust-windowing/cursor-icon |
| curve25519-dalek | 4.1.3 | [BSD-3-Clause](licenses/curve25519-dalek.txt) | all | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| curve25519-dalek | 5.1.0 | [BSD-3-Clause](licenses/curve25519-dalek.txt) | all | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| dashmap | 6.2.1 | [MIT](licenses/dashmap.txt) | macOS | https://github.com/xacrimon/dashmap |
| data-url | 0.3.2 | [MIT OR Apache-2.0](licenses/data-url.txt) | all | https://github.com/servo/rust-url |
| der | 0.7.10 | [Apache-2.0 OR MIT](licenses/der.txt) | all | https://github.com/RustCrypto/formats/tree/master/der |
| derive_more | 2.1.1 | [MIT](licenses/derive_more.txt) | all | https://github.com/JelteF/derive_more |
| digest | 0.10.7 | [MIT OR Apache-2.0](licenses/digest.txt) | all | https://github.com/RustCrypto/traits |
| digest | 0.11.3 | [MIT OR Apache-2.0](licenses/digest.txt) | all | https://github.com/RustCrypto/traits |
| dispatch | 0.2.0 | [MIT](licenses/dispatch.txt) | macOS | http://github.com/SSheldon/rust-dispatch |
| dispatch2 | 0.3.1 | [Zlib OR Apache-2.0 OR MIT](licenses/dispatch2.txt) | macOS | https://github.com/madsmtm/objc2 |
| dlib | 0.5.3 | [MIT](licenses/dlib.txt) | Linux | https://github.com/elinorbgr/dlib |
| downcast-rs | 1.2.1 | [MIT OR Apache-2.0](licenses/downcast-rs.txt) | Linux | https://github.com/marcianx/downcast-rs |
| dpi | 0.1.2 | [Apache-2.0 AND MIT](licenses/dpi.txt) | all | https://github.com/rust-windowing/winit |
| either | 1.19.0 | [MIT OR Apache-2.0](licenses/either.txt) | all | https://github.com/rayon-rs/either |
| encoding_rs | 0.8.44 | [(Apache-2.0 OR MIT) AND BSD-3-Clause](licenses/encoding_rs.txt) | all | https://github.com/hsivonen/encoding_rs |
| endi | 1.1.1 | [MIT](licenses/endi.txt) | Linux | https://github.com/zeenix/endi |
| enumflags2 | 0.7.12 | [MIT OR Apache-2.0](licenses/enumflags2.txt) | Linux | https://github.com/meithecatte/enumflags2 |
| equivalent | 1.0.3 | [Apache-2.0 OR MIT](licenses/equivalent.txt) | all | https://github.com/indexmap-rs/equivalent |
| errno | 0.3.15 | [MIT OR Apache-2.0](licenses/errno.txt) | Linux | https://github.com/lambda-fairy/rust-errno |
| error-code | 3.4.0 | [BSL-1.0](licenses/error-code.txt) | Windows | https://github.com/DoumanAsh/error-code |
| euclid | 0.22.14 | [MIT OR Apache-2.0](licenses/euclid.txt) | all | https://github.com/servo/euclid |
| event-listener | 5.4.2 | [Apache-2.0 OR MIT](licenses/event-listener.txt) | Linux | https://github.com/smol-rs/event-listener |
| event-listener-strategy | 0.5.4 | [Apache-2.0 OR MIT](licenses/event-listener-strategy.txt) | Linux | https://github.com/smol-rs/event-listener-strategy |
| fallible-iterator | 0.3.0 | [MIT OR Apache-2.0](licenses/fallible-iterator.txt) | all | https://github.com/sfackler/rust-fallible-iterator |
| fallible-streaming-iterator | 0.1.9 | [MIT OR Apache-2.0](licenses/fallible-streaming-iterator.txt) | all | https://github.com/sfackler/fallible-streaming-iterator |
| fastrand | 2.5.0 | [Apache-2.0 OR MIT](licenses/fastrand.txt) | Linux | https://github.com/smol-rs/fastrand |
| fdeflate | 0.3.7 | [MIT OR Apache-2.0](licenses/fdeflate.txt) | all | https://github.com/image-rs/fdeflate |
| femtovg | 0.28.0 | [MIT OR Apache-2.0](licenses/femtovg.txt) | all | https://github.com/femtovg/femtovg |
| field-offset | 0.3.6 | [MIT OR Apache-2.0](licenses/field-offset.txt) | all | https://github.com/Diggsey/rust-field-offset |
| fixed_decimal | 0.7.3 | [Unicode-3.0](licenses/fixed_decimal.txt) | all | https://github.com/unicode-org/icu4x |
| flagset | 0.4.7 | [Apache-2.0](licenses/flagset.txt) | all | https://github.com/enarx/flagset |
| flate2 | 1.1.11 | [MIT OR Apache-2.0](licenses/flate2.txt) | all | https://github.com/rust-lang/flate2-rs |
| float-cmp | 0.9.0 | [MIT](licenses/float-cmp.txt) | all | https://github.com/mikedilger/float-cmp |
| fnv | 1.0.7 | [Apache-2.0 OR MIT](licenses/fnv.txt) | all | https://github.com/servo/rust-fnv |
| foldhash | 0.2.0 | [Zlib](licenses/foldhash.txt) | all | https://github.com/orlp/foldhash |
| font-types | 0.12.7 | [MIT OR Apache-2.0](licenses/font-types.txt) | all | https://github.com/googlefonts/fontations |
| fontdb | 0.24.0 | [MIT](licenses/fontdb.txt) | all | https://github.com/RazrFalcon/fontdb |
| foreign-types | 0.5.0 | [MIT OR Apache-2.0](licenses/foreign-types.txt) | macOS | https://github.com/sfackler/foreign-types |
| foreign-types-shared | 0.3.1 | [MIT OR Apache-2.0](licenses/foreign-types-shared.txt) | macOS | https://github.com/sfackler/foreign-types |
| form_urlencoded | 1.2.3 | [MIT OR Apache-2.0](licenses/form_urlencoded.txt) | all | https://github.com/servo/rust-url |
| futures-channel | 0.3.34 | [MIT OR Apache-2.0](licenses/futures-channel.txt) | macOS, Linux | https://github.com/rust-lang/futures-rs |
| futures-core | 0.3.34 | [MIT OR Apache-2.0](licenses/futures-core.txt) | all | https://github.com/rust-lang/futures-rs |
| futures-executor | 0.3.34 | [MIT OR Apache-2.0](licenses/futures-executor.txt) | macOS, Linux | https://github.com/rust-lang/futures-rs |
| futures-io | 0.3.34 | [MIT OR Apache-2.0](licenses/futures-io.txt) | macOS, Linux | https://github.com/rust-lang/futures-rs |
| futures-lite | 2.7.0 | [Apache-2.0 OR MIT](licenses/futures-lite.txt) | Linux | https://github.com/smol-rs/futures-lite |
| futures-sink | 0.3.34 | [MIT OR Apache-2.0](licenses/futures-sink.txt) | macOS, Linux | https://github.com/rust-lang/futures-rs |
| futures-task | 0.3.34 | [MIT OR Apache-2.0](licenses/futures-task.txt) | all | https://github.com/rust-lang/futures-rs |
| futures-util | 0.3.34 | [MIT OR Apache-2.0](licenses/futures-util.txt) | all | https://github.com/rust-lang/futures-rs |
| generic-array | 0.14.7 | [MIT](licenses/generic-array.txt) | all | https://github.com/fizyk20/generic-array.git |
| gethostname | 1.1.0 | [Apache-2.0](licenses/gethostname.txt) | Linux | https://codeberg.org/swsnr/gethostname.rs.git |
| getrandom | 0.2.17 | [MIT OR Apache-2.0](licenses/getrandom.txt) | all | https://github.com/rust-random/getrandom |
| ghash | 0.5.1 | [Apache-2.0 OR MIT](licenses/ghash.txt) | all | https://github.com/RustCrypto/universal-hashes |
| gif | 0.14.2 | [MIT OR Apache-2.0](licenses/gif.txt) | all | https://github.com/image-rs/image-gif |
| glow | 0.18.0 | [MIT OR Apache-2.0 OR Zlib](licenses/glow.txt) | all | https://github.com/grovesNL/glow |
| glutin | 0.32.3 | [Apache-2.0](licenses/glutin.txt) | all | https://github.com/rust-windowing/glutin |
| glutin-winit | 0.5.0 | [MIT](licenses/glutin-winit.txt) | all | https://github.com/rust-windowing/glutin |
| glutin_egl_sys | 0.7.1 | [Apache-2.0](licenses/glutin_egl_sys.txt) | Linux, Windows | https://github.com/rust-windowing/glutin |
| glutin_glx_sys | 0.6.1 | [Apache-2.0](licenses/glutin_glx_sys.txt) | Linux | https://github.com/rust-windowing/glutin |
| glutin_wgl_sys | 0.6.1 | [Apache-2.0](licenses/glutin_wgl_sys.txt) | Windows | https://github.com/rust-windowing/glutin |
| harfrust | 0.12.0 | [MIT](licenses/harfrust.txt) | all | https://github.com/harfbuzz/harfrust |
| hash32 | 0.3.1 | [MIT OR Apache-2.0](licenses/hash32.txt) | all | https://github.com/japaric/hash32 |
| hashbrown | 0.14.5 | [MIT OR Apache-2.0](licenses/hashbrown.txt) | macOS | https://github.com/rust-lang/hashbrown |
| hashbrown | 0.16.1 | [MIT OR Apache-2.0](licenses/hashbrown.txt) | all | https://github.com/rust-lang/hashbrown |
| hashbrown | 0.17.2 | [MIT OR Apache-2.0](licenses/hashbrown.txt) | all | https://github.com/rust-lang/hashbrown |
| heapless | 0.9.4 | [MIT OR Apache-2.0](licenses/heapless.txt) | all | https://github.com/rust-embedded/heapless |
| hex | 0.4.3 | [MIT OR Apache-2.0](licenses/hex.txt) | all | https://github.com/KokaKiwi/rust-hex |
| hex-conservative | 0.2.3 | [CC0-1.0](licenses/hex-conservative.txt) | all | https://github.com/rust-bitcoin/hex-conservative |
| hex_lit | 0.1.1 | [MITNFA](licenses/hex_lit.txt) | all | https://github.com/Kixunil/hex_lit |
| htmlparser | 0.2.1 | [MIT OR Apache-2.0](licenses/htmlparser.txt) | all | https://github.com/jdrouet/htmlparser.git |
| hybrid-array | 0.4.16 | [MIT OR Apache-2.0](licenses/hybrid-array.txt) | all | https://github.com/RustCrypto/hybrid-array |
| i-slint-backend-selector | 1.19.1 | [GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0](licenses/i-slint-backend-selector.txt) | all | https://github.com/slint-ui/slint |
| i-slint-backend-winit | 1.19.1 | [GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0](licenses/i-slint-backend-winit.txt) | all | https://github.com/slint-ui/slint |
| i-slint-common | 1.19.1 | [GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0](licenses/i-slint-common.txt) | all | https://github.com/slint-ui/slint |
| i-slint-core | 1.19.1 | [GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0](licenses/i-slint-core.txt) | all | https://github.com/slint-ui/slint |
| i-slint-renderer-femtovg | 1.19.1 | [GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0](licenses/i-slint-renderer-femtovg.txt) | all | https://github.com/slint-ui/slint |
| iana-time-zone | 0.1.65 | [MIT OR Apache-2.0](licenses/iana-time-zone.txt) | macOS, Linux | https://github.com/strawlab/iana-time-zone |
| icu_collections | 2.4.0 | [Unicode-3.0](licenses/icu_collections.txt) | all | https://github.com/unicode-org/icu4x |
| icu_decimal | 2.4.0 | [Unicode-3.0](licenses/icu_decimal.txt) | all | https://github.com/unicode-org/icu4x |
| icu_decimal_data | 2.4.0 | [Unicode-3.0](licenses/icu_decimal_data.txt) | all | https://github.com/unicode-org/icu4x |
| icu_locale_core | 2.4.0 | [Unicode-3.0](licenses/icu_locale_core.txt) | all | https://github.com/unicode-org/icu4x |
| icu_locale_fallback | 2.4.0 | [Unicode-3.0](licenses/icu_locale_fallback.txt) | all | https://github.com/unicode-org/icu4x |
| icu_locale_fallback_data | 2.4.0 | [Unicode-3.0](licenses/icu_locale_fallback_data.txt) | all | https://github.com/unicode-org/icu4x |
| icu_normalizer | 2.4.0 | [Unicode-3.0](licenses/icu_normalizer.txt) | all | https://github.com/unicode-org/icu4x |
| icu_normalizer_data | 2.4.0 | [Unicode-3.0](licenses/icu_normalizer_data.txt) | all | https://github.com/unicode-org/icu4x |
| icu_properties | 2.4.0 | [Unicode-3.0](licenses/icu_properties.txt) | all | https://github.com/unicode-org/icu4x |
| icu_properties_data | 2.4.0 | [Unicode-3.0](licenses/icu_properties_data.txt) | all | https://github.com/unicode-org/icu4x |
| icu_provider | 2.4.0 | [Unicode-3.0](licenses/icu_provider.txt) | all | https://github.com/unicode-org/icu4x |
| icu_segmenter | 2.4.0 | [Unicode-3.0](licenses/icu_segmenter.txt) | all | https://github.com/unicode-org/icu4x |
| icu_segmenter_data | 2.4.0 | [Unicode-3.0](licenses/icu_segmenter_data.txt) | all | https://github.com/unicode-org/icu4x |
| idna | 1.1.0 | [MIT OR Apache-2.0](licenses/idna.txt) | all | https://github.com/servo/rust-url/ |
| idna_adapter | 1.2.2 | [Apache-2.0 OR MIT](licenses/idna_adapter.txt) | all | https://github.com/hsivonen/idna_adapter |
| image | 0.25.10 | [MIT OR Apache-2.0](licenses/image.txt) | all | https://github.com/image-rs/image |
| image-webp | 0.2.5 | [MIT OR Apache-2.0](licenses/image-webp.txt) | all | https://github.com/image-rs/image-webp |
| imagesize | 0.15.0 | [MIT](licenses/imagesize.txt) | all | https://github.com/Roughsketch/imagesize |
| imgref | 1.12.3 | [CC0-1.0 OR Apache-2.0](licenses/imgref.txt) | all | https://github.com/kornelski/imgref |
| inout | 0.1.4 | [MIT OR Apache-2.0](licenses/inout.txt) | all | https://github.com/RustCrypto/utils |
| inout | 0.2.6 | [MIT OR Apache-2.0](licenses/inout.txt) | all | https://github.com/RustCrypto/utils |
| io-kit-sys | 0.5.0 | [MIT OR Apache-2.0](licenses/io-kit-sys.txt) | macOS | https://github.com/jtakakura/io-kit-rs |
| itertools | 0.15.0 | [MIT OR Apache-2.0](licenses/itertools.txt) | all | https://github.com/rust-itertools/itertools |
| itoa | 1.0.19 | [MIT OR Apache-2.0](licenses/itoa.txt) | all | https://github.com/dtolnay/itoa |
| keyboard-types | 0.8.3 | [MIT OR Apache-2.0](licenses/keyboard-types.txt) | macOS, Windows | https://github.com/rust-windowing/keyboard-types |
| kurbo | 0.13.1 | [Apache-2.0 OR MIT](licenses/kurbo.txt) | all | https://github.com/linebender/kurbo |
| libloading | 0.8.9 | [ISC](licenses/libloading.txt) | all | https://github.com/nagisa/rust_libloading/ |
| libm | 0.2.16 | [MIT](licenses/libm.txt) | all | https://github.com/rust-lang/compiler-builtins |
| libsqlite3-sys | 0.41.0 | [MIT](licenses/libsqlite3-sys.txt) | all | https://github.com/rusqlite/rusqlite |
| linebender_resource_handle | 0.1.1 | [Apache-2.0 OR MIT](licenses/linebender_resource_handle.txt) | all | https://github.com/linebender/raw_resource_handle |
| linux-raw-sys | 0.12.1 | [Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT](licenses/linux-raw-sys.txt) | Linux | https://github.com/sunfishcode/linux-raw-sys |
| linux-raw-sys | 0.4.15 | [Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT](licenses/linux-raw-sys.txt) | Linux | https://github.com/sunfishcode/linux-raw-sys |
| litemap | 0.8.3 | [Unicode-3.0](licenses/litemap.txt) | all | https://github.com/unicode-org/icu4x |
| lock_api | 0.4.14 | [MIT OR Apache-2.0](licenses/lock_api.txt) | macOS, Linux | https://github.com/Amanieu/parking_lot |
| log | 0.4.35 | [MIT OR Apache-2.0](licenses/log.txt) | all | https://github.com/rust-lang/log |
| lyon_algorithms | 1.0.22 | [MIT OR Apache-2.0](licenses/lyon_algorithms.txt) | all | https://github.com/nical/lyon |
| lyon_extra | 1.1.0 | [MIT OR Apache-2.0](licenses/lyon_extra.txt) | all | https://github.com/nical/lyon |
| lyon_geom | 1.0.20 | [MIT OR Apache-2.0](licenses/lyon_geom.txt) | all | https://github.com/nical/lyon |
| lyon_path | 1.0.19 | [MIT OR Apache-2.0](licenses/lyon_path.txt) | all | https://github.com/nical/lyon |
| mach2 | 0.5.0 | [BSD-2-Clause OR MIT OR Apache-2.0](licenses/mach2.txt) | macOS | https://github.com/JohnTitor/mach2 |
| memchr | 2.8.4 | [Unlicense OR MIT](licenses/memchr.txt) | all | https://github.com/BurntSushi/memchr |
| memmap2 | 0.9.12 | [MIT OR Apache-2.0](licenses/memmap2.txt) | all | https://github.com/RazrFalcon/memmap2-rs |
| memoffset | 0.9.1 | [MIT](licenses/memoffset.txt) | all | https://github.com/Gilnaa/memoffset |
| miniscript | 12.3.8 | [CC0-1.0](licenses/miniscript.txt) | all | https://github.com/rust-bitcoin/rust-miniscript/ |
| miniz_oxide | 0.9.1 | [MIT OR Zlib OR Apache-2.0](licenses/miniz_oxide.txt) | all | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| moxcms | 0.8.2 | [BSD-3-Clause OR Apache-2.0](licenses/moxcms.txt) | all | https://github.com/awxkee/moxcms.git |
| muda | 0.21.2 | [Apache-2.0 OR MIT](licenses/muda.txt) | macOS, Windows | https://github.com/tauri-apps/muda |
| nix | 0.30.1 | [MIT](licenses/nix.txt) | Linux | https://github.com/nix-rust/nix |
| noise-protocol | 0.2.1 | [Unlicense](licenses/noise-protocol.txt) | all | https://github.com/sopium/noise-rust |
| noise-rust-crypto | 0.6.2 | [Unlicense](licenses/noise-rust-crypto.txt) | all | https://github.com/sopium/noise-rust |
| num | 0.4.3 | [MIT OR Apache-2.0](licenses/num.txt) | all | https://github.com/rust-num/num |
| num-bigint | 0.4.8 | [MIT OR Apache-2.0](licenses/num-bigint.txt) | all | https://github.com/rust-num/num-bigint |
| num-complex | 0.4.6 | [MIT OR Apache-2.0](licenses/num-complex.txt) | all | https://github.com/rust-num/num-complex |
| num-integer | 0.1.47 | [MIT OR Apache-2.0](licenses/num-integer.txt) | all | https://github.com/rust-num/num-integer |
| num-iter | 0.1.46 | [MIT OR Apache-2.0](licenses/num-iter.txt) | all | https://github.com/rust-num/num-iter |
| num-rational | 0.4.2 | [MIT OR Apache-2.0](licenses/num-rational.txt) | all | https://github.com/rust-num/num-rational |
| num-traits | 0.2.19 | [MIT OR Apache-2.0](licenses/num-traits.txt) | all | https://github.com/rust-num/num-traits |
| objc-sys | 0.3.5 | [MIT](licenses/objc-sys.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2 | 0.5.3 | [MIT](licenses/objc2.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-app-kit | 0.2.2 | [MIT](licenses/objc2-app-kit.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-core-bluetooth | 0.3.2 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-core-bluetooth.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-core-foundation | 0.3.2 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-core-foundation.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-core-graphics | 0.3.2 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-core-graphics.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-core-text | 0.3.2 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-core-text.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-encode | 4.1.0 | [MIT](licenses/objc2-encode.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-exception-helper | 0.1.1 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-exception-helper.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-foundation | 0.2.2 | [MIT](licenses/objc2-foundation.txt) | macOS | https://github.com/madsmtm/objc2 |
| objc2-quartz-core | 0.3.2 | [Zlib OR Apache-2.0 OR MIT](licenses/objc2-quartz-core.txt) | macOS | https://github.com/madsmtm/objc2 |
| once_cell | 1.21.4 | [MIT OR Apache-2.0](licenses/once_cell.txt) | all | https://github.com/matklad/once_cell |
| opaque-debug | 0.3.1 | [MIT OR Apache-2.0](licenses/opaque-debug.txt) | all | https://github.com/RustCrypto/utils |
| ordered-stream | 0.2.0 | [MIT OR Apache-2.0](licenses/ordered-stream.txt) | Linux | https://github.com/danieldg/ordered-stream |
| owned_ttf_parser | 0.25.3 | [Apache-2.0](licenses/owned_ttf_parser.txt) | Linux | https://github.com/alexheretic/owned-ttf-parser |
| parking | 2.2.1 | [Apache-2.0 OR MIT](licenses/parking.txt) | Linux | https://github.com/smol-rs/parking |
| parking_lot | 0.12.5 | [MIT OR Apache-2.0](licenses/parking_lot.txt) | Linux | https://github.com/Amanieu/parking_lot |
| parking_lot_core | 0.9.12 | [MIT OR Apache-2.0](licenses/parking_lot_core.txt) | macOS, Linux | https://github.com/Amanieu/parking_lot |
| parlance | 0.1.2 | [Apache-2.0 OR MIT](licenses/parlance.txt) | all | https://github.com/linebender/parley |
| parley | 0.12.0 | [Apache-2.0 OR MIT](licenses/parley.txt) | all | https://github.com/linebender/parley |
| parley_data | 0.12.0 | [Apache-2.0 OR MIT](licenses/parley_data.txt) | all | https://github.com/linebender/parley |
| parley_emoji | 0.12.0 | [MIT](licenses/parley_emoji.txt) | all | https://github.com/linebender/parley |
| parley_engine | 0.12.0 | [Apache-2.0 OR MIT](licenses/parley_engine.txt) | all | https://github.com/linebender/parley |
| password-hash | 0.6.1 | [MIT OR Apache-2.0](licenses/password-hash.txt) | all | https://github.com/RustCrypto/traits |
| percent-encoding | 2.3.2 | [MIT OR Apache-2.0](licenses/percent-encoding.txt) | all | https://github.com/servo/rust-url/ |
| phc | 0.6.1 | [Apache-2.0 OR MIT](licenses/phc.txt) | all | https://github.com/RustCrypto/formats |
| phf | 0.14.0 | [MIT](licenses/phf.txt) | Linux | https://github.com/rust-phf/rust-phf |
| phf_shared | 0.14.0 | [MIT](licenses/phf_shared.txt) | Linux | https://github.com/rust-phf/rust-phf |
| pico-args | 0.5.0 | [MIT](licenses/pico-args.txt) | all | https://github.com/RazrFalcon/pico-args |
| pin-project | 1.2.0 | [Apache-2.0 OR MIT](licenses/pin-project.txt) | all | https://github.com/taiki-e/pin-project |
| pin-project-lite | 0.2.19 | [Apache-2.0 OR MIT](licenses/pin-project-lite.txt) | all | https://github.com/taiki-e/pin-project-lite |
| pin-weak | 1.1.0 | [MIT](licenses/pin-weak.txt) | all | https://github.com/sixtyfpsui/pin-weak |
| piper | 0.2.5 | [MIT OR Apache-2.0](licenses/piper.txt) | Linux | https://github.com/smol-rs/piper |
| png | 0.18.1 | [MIT OR Apache-2.0](licenses/png.txt) | all | https://github.com/image-rs/image-png |
| polling | 3.12.0 | [Apache-2.0 OR MIT](licenses/polling.txt) | Linux | https://github.com/smol-rs/polling |
| poly1305 | 0.8.0 | [Apache-2.0 OR MIT](licenses/poly1305.txt) | all | https://github.com/RustCrypto/universal-hashes |
| poly1305 | 0.9.1 | [Apache-2.0 OR MIT](licenses/poly1305.txt) | all | https://github.com/RustCrypto/universal-hashes |
| polycool | 0.4.0 | [MIT OR Apache-2.0](licenses/polycool.txt) | all | https://github.com/linebender/kurbo |
| polyval | 0.6.2 | [Apache-2.0 OR MIT](licenses/polyval.txt) | all | https://github.com/RustCrypto/universal-hashes |
| portable-atomic | 1.15.0 | [Apache-2.0 OR MIT](licenses/portable-atomic.txt) | all | https://github.com/taiki-e/portable-atomic |
| potential_utf | 0.1.6 | [Unicode-3.0](licenses/potential_utf.txt) | all | https://github.com/unicode-org/icu4x |
| ppv-lite86 | 0.2.21 | [MIT OR Apache-2.0](licenses/ppv-lite86.txt) | all | https://github.com/cryptocorrosion/cryptocorrosion |
| proc-macro2 | 1.0.107 | [MIT OR Apache-2.0](licenses/proc-macro2.txt) | Linux | https://github.com/dtolnay/proc-macro2 |
| pulldown-cmark | 0.13.6 | [MIT](licenses/pulldown-cmark.txt) | all | https://github.com/raphlinus/pulldown-cmark |
| pxfm | 0.2.2 | [BSD-3-Clause OR Apache-2.0](licenses/pxfm.txt) | all | https://github.com/awxkee/pxfm |
| quick-error | 2.0.1 | [MIT OR Apache-2.0](licenses/quick-error.txt) | all | http://github.com/tailhook/quick-error |
| quote | 1.0.47 | [MIT OR Apache-2.0](licenses/quote.txt) | Linux | https://github.com/dtolnay/quote |
| rand | 0.8.8 | [MIT OR Apache-2.0](licenses/rand.txt) | all | https://github.com/rust-random/rand |
| rand_chacha | 0.3.1 | [MIT OR Apache-2.0](licenses/rand_chacha.txt) | all | https://github.com/rust-random/rand |
| rand_core | 0.10.1 | [MIT OR Apache-2.0](licenses/rand_core.txt) | all | https://github.com/rust-random/rand_core |
| rand_core | 0.6.4 | [MIT OR Apache-2.0](licenses/rand_core.txt) | all | https://github.com/rust-random/rand |
| rand_xoshiro | 0.8.2 | [MIT OR Apache-2.0](licenses/rand_xoshiro.txt) | all | https://github.com/rust-random/rngs |
| read-fonts | 0.41.0 | [MIT OR Apache-2.0](licenses/read-fonts.txt) | all | https://github.com/googlefonts/fontations |
| read-fonts | 0.47.0 | [MIT OR Apache-2.0](licenses/read-fonts.txt) | all | https://github.com/googlefonts/fontations |
| regex | 1.13.2 | [MIT OR Apache-2.0](licenses/regex.txt) | all | https://github.com/rust-lang/regex |
| regex-automata | 0.4.19 | [MIT OR Apache-2.0](licenses/regex-automata.txt) | all | https://github.com/rust-lang/regex |
| regex-syntax | 0.8.12 | [MIT OR Apache-2.0](licenses/regex-syntax.txt) | all | https://github.com/rust-lang/regex |
| resvg | 0.49.0 | [Apache-2.0 OR MIT](licenses/resvg.txt) | all | https://github.com/linebender/resvg |
| rgb | 0.8.53 | [MIT](licenses/rgb.txt) | all | https://github.com/kornelski/rust-rgb |
| ring | 0.17.14 | [Apache-2.0 AND ISC](licenses/ring.txt) | all | https://github.com/briansmith/ring |
| roxmltree | 0.21.3 | [MIT OR Apache-2.0](licenses/roxmltree.txt) | all | https://github.com/RazrFalcon/roxmltree |
| rustix | 0.38.44 | [Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT](licenses/rustix.txt) | Linux | https://github.com/bytecodealliance/rustix |
| rustix | 1.1.6 | [Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT](licenses/rustix.txt) | Linux | https://github.com/bytecodealliance/rustix |
| rustls-pki-types | 1.16.0 | [MIT OR Apache-2.0](licenses/rustls-pki-types.txt) | all | https://github.com/rustls/pki-types |
| rustls-webpki | 0.103.17 | [ISC](licenses/rustls-webpki.txt) | all | https://github.com/rustls/webpki |
| scoped-tls | 1.0.1 | [MIT OR Apache-2.0](licenses/scoped-tls.txt) | Linux | https://github.com/alexcrichton/scoped-tls |
| scoped-tls-hkt | 0.1.5 | [MIT OR Apache-2.0](licenses/scoped-tls-hkt.txt) | all | https://github.com/Diggsey/scoped-tls-hkt |
| scopeguard | 1.2.0 | [MIT OR Apache-2.0](licenses/scopeguard.txt) | all | https://github.com/bluss/scopeguard |
| sctk-adwaita | 0.10.1 | [MIT](licenses/sctk-adwaita.txt) | Linux | https://github.com/PolyMeilex/sctk-adwaita |
| secp256k1 | 0.29.100 | [CC0-1.0](licenses/secp256k1.txt) | all | https://github.com/rust-bitcoin/rust-secp256k1/ |
| secp256k1-sys | 0.10.1 | [CC0-1.0](licenses/secp256k1-sys.txt) | all | https://github.com/rust-bitcoin/rust-secp256k1/ |
| semver | 1.0.28 | [MIT OR Apache-2.0](licenses/semver.txt) | all | https://github.com/dtolnay/semver |
| serde_core | 1.0.230 | [MIT OR Apache-2.0](licenses/serde_core.txt) | all | https://github.com/serde-rs/serde |
| signal-hook-registry | 1.4.9 | [MIT OR Apache-2.0](licenses/signal-hook-registry.txt) | Linux | https://github.com/vorner/signal-hook |
| simd-adler32 | 0.3.10 | [MIT](licenses/simd-adler32.txt) | all | https://github.com/mcountryman/simd-adler32 |
| simdutf8 | 0.1.5 | [MIT OR Apache-2.0](licenses/simdutf8.txt) | all | https://github.com/rusticstuff/simdutf8 |
| simplecss | 0.2.2 | [Apache-2.0 OR MIT](licenses/simplecss.txt) | all | https://github.com/linebender/simplecss |
| siphasher | 1.0.5 | [MIT OR Apache-2.0](licenses/siphasher.txt) | all | https://github.com/jedisct1/rust-siphash |
| skrifa | 0.44.0 | [MIT OR Apache-2.0](licenses/skrifa.txt) | all | https://github.com/googlefonts/fontations |
| skrifa | 0.50.0 | [MIT OR Apache-2.0](licenses/skrifa.txt) | all | https://github.com/googlefonts/fontations |
| slab | 0.4.12 | [MIT](licenses/slab.txt) | all | https://github.com/tokio-rs/slab |
| slotmap | 1.1.1 | [Zlib](licenses/slotmap.txt) | all | https://github.com/orlp/slotmap |
| smallvec | 1.16.6 | [MIT OR Apache-2.0](licenses/smallvec.txt) | all | https://github.com/smallvec/smallvec |
| smithay-client-toolkit | 0.19.2 | [MIT](licenses/smithay-client-toolkit.txt) | Linux | https://github.com/smithay/client-toolkit |
| smithay-client-toolkit | 0.20.0 | [MIT](licenses/smithay-client-toolkit.txt) | Linux | https://github.com/smithay/client-toolkit |
| smithay-clipboard | 0.7.3 | [MIT](licenses/smithay-clipboard.txt) | Linux | https://github.com/smithay/smithay-clipboard |
| smol_str | 0.2.2 | [MIT OR Apache-2.0](licenses/smol_str.txt) | all | https://github.com/rust-analyzer/smol_str |
| spki | 0.7.3 | [Apache-2.0 OR MIT](licenses/spki.txt) | all | https://github.com/RustCrypto/formats/tree/master/spki |
| stable_deref_trait | 1.2.1 | [MIT OR Apache-2.0](licenses/stable_deref_trait.txt) | all | https://github.com/storyyeller/stable_deref_trait |
| static_assertions | 1.1.0 | [MIT OR Apache-2.0](licenses/static_assertions.txt) | all | https://github.com/nvzqz/static-assertions-rs |
| strict-num | 0.1.1 | [MIT](licenses/strict-num.txt) | all | https://github.com/RazrFalcon/strict-num |
| strum | 0.28.0 | [MIT](licenses/strum.txt) | all | https://github.com/Peternator7/strum |
| svgtypes | 0.16.2 | [Apache-2.0 OR MIT](licenses/svgtypes.txt) | all | https://github.com/linebender/svgtypes |
| swash | 0.2.11 | [Apache-2.0 OR MIT](licenses/swash.txt) | all | https://github.com/dfrg/swash |
| syn | 3.0.10 | [MIT OR Apache-2.0](licenses/syn.txt) | Linux | https://github.com/dtolnay/syn |
| sys-locale | 0.3.2 | [MIT OR Apache-2.0](licenses/sys-locale.txt) | all | https://github.com/1Password/sys-locale |
| taffy | 0.15.1 | [MIT](licenses/taffy.txt) | all | https://github.com/DioxusLabs/taffy |
| thiserror | 1.0.69 | [MIT OR Apache-2.0](licenses/thiserror.txt) | Linux | https://github.com/dtolnay/thiserror |
| tiny-skia | 0.11.4 | [BSD-3-Clause](licenses/tiny-skia.txt) | Linux | https://github.com/RazrFalcon/tiny-skia |
| tiny-skia | 0.12.0 | [BSD-3-Clause](licenses/tiny-skia.txt) | all | https://github.com/linebender/tiny-skia |
| tiny-skia-path | 0.11.4 | [BSD-3-Clause](licenses/tiny-skia-path.txt) | Linux | https://github.com/RazrFalcon/tiny-skia/tree/master/path |
| tiny-skia-path | 0.12.0 | [BSD-3-Clause](licenses/tiny-skia-path.txt) | all | https://github.com/linebender/tiny-skia/tree/master/path |
| tinystr | 0.8.5 | [Unicode-3.0](licenses/tinystr.txt) | all | https://github.com/unicode-org/icu4x |
| tinyvec | 1.13.3 | [Zlib OR Apache-2.0 OR MIT](licenses/tinyvec.txt) | all | https://github.com/Lokathor/tinyvec |
| tokio-stream | 0.1.19 | [MIT](licenses/tokio-stream.txt) | macOS | https://github.com/tokio-rs/tokio |
| tokio-util | 0.7.20 | [MIT](licenses/tokio-util.txt) | macOS | https://github.com/tokio-rs/tokio |
| tracing | 0.1.45 | [MIT](licenses/tracing.txt) | all | https://github.com/tokio-rs/tracing |
| tracing-core | 0.1.37 | [MIT](licenses/tracing-core.txt) | all | https://github.com/tokio-rs/tracing |
| trezor-noise-protocol | 0.2.1 | [Unlicense](licenses/trezor-noise-protocol.txt) | all | https://github.com/trezor/noise-rust |
| ttf-parser | 0.25.1 | [MIT OR Apache-2.0](licenses/ttf-parser.txt) | Linux | https://github.com/harfbuzz/ttf-parser |
| typenum | 1.20.1 | [MIT OR Apache-2.0](licenses/typenum.txt) | all | https://github.com/paholg/typenum |
| unicase | 2.10.0 | [MIT OR Apache-2.0](licenses/unicase.txt) | all | https://github.com/seanmonstar/unicase |
| unicode-bidi | 0.3.18 | [MIT OR Apache-2.0](licenses/unicode-bidi.txt) | all | https://github.com/servo/unicode-bidi |
| unicode-ident | 1.0.27 | [(MIT OR Apache-2.0) AND Unicode-3.0](licenses/unicode-ident.txt) | Linux | https://github.com/dtolnay/unicode-ident |
| unicode-linebreak | 0.1.5 | [Apache-2.0](licenses/unicode-linebreak.txt) | all | https://github.com/axelf4/unicode-linebreak |
| unicode-script | 0.5.9 | [MIT OR Apache-2.0](licenses/unicode-script.txt) | all | https://github.com/unicode-rs/unicode-script |
| unicode-segmentation | 1.14.0 | [MIT OR Apache-2.0](licenses/unicode-segmentation.txt) | all | https://github.com/unicode-rs/unicode-segmentation |
| unicode-vo | 0.1.0 | [MIT OR Apache-2.0](licenses/unicode-vo.txt) | all | https://github.com/RazrFalcon/unicode-vo |
| universal-hash | 0.5.1 | [MIT OR Apache-2.0](licenses/universal-hash.txt) | all | https://github.com/RustCrypto/traits |
| universal-hash | 0.6.1 | [MIT OR Apache-2.0](licenses/universal-hash.txt) | all | https://github.com/RustCrypto/traits |
| untrusted | 0.9.0 | [ISC](licenses/untrusted.txt) | all | https://github.com/briansmith/untrusted |
| url | 2.5.9 | [MIT OR Apache-2.0](licenses/url.txt) | all | https://github.com/servo/rust-url |
| usvg | 0.49.0 | [Apache-2.0 OR MIT](licenses/usvg.txt) | all | https://github.com/linebender/resvg |
| utf8_iter | 1.1.0 | [Apache-2.0 OR MIT](licenses/utf8_iter.txt) | all | https://github.com/hsivonen/utf8_iter |
| utf_types | 1.0.0 | [Apache-2.0 OR MIT](licenses/utf_types.txt) | all | https://github.com/hsivonen/utf_types |
| vtable | 0.5.1 | [MIT OR Apache-2.0](licenses/vtable.txt) | all | https://github.com/slint-ui/slint |
| wayland-csd-frame | 0.3.0 | [MIT](licenses/wayland-csd-frame.txt) | Linux | https://github.com/rust-windowing/wayland-csd-frame |
| wayland-cursor | 0.31.14 | [MIT](licenses/wayland-cursor.txt) | Linux | https://github.com/smithay/wayland-rs |
| wayland-protocols-experimental | 20250721.0.1 | [MIT](licenses/wayland-protocols-experimental.txt) | Linux | https://github.com/smithay/wayland-rs |
| wayland-protocols-misc | 0.3.12 | [MIT](licenses/wayland-protocols-misc.txt) | Linux | https://github.com/smithay/wayland-rs |
| wayland-protocols-plasma | 0.3.12 | [MIT](licenses/wayland-protocols-plasma.txt) | Linux | https://github.com/smithay/wayland-rs |
| wayland-protocols-wlr | 0.3.12 | [MIT](licenses/wayland-protocols-wlr.txt) | Linux | https://github.com/smithay/wayland-rs |
| wayland-sys | 0.31.11 | [MIT](licenses/wayland-sys.txt) | Linux | https://github.com/smithay/wayland-rs |
| webbrowser | 1.2.8 | [MIT OR Apache-2.0](licenses/webbrowser.txt) | all | https://github.com/amodm/webbrowser-rs |
| weezl | 0.1.12 | [MIT OR Apache-2.0](licenses/weezl.txt) | all | https://github.com/image-rs/weezl |
| windows-collections | 0.3.2 | [MIT OR Apache-2.0](licenses/windows-collections.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-core | 0.62.2 | [MIT OR Apache-2.0](licenses/windows-core.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-link | 0.2.1 | [MIT OR Apache-2.0](licenses/windows-link.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-numerics | 0.3.1 | [MIT OR Apache-2.0](licenses/windows-numerics.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-result | 0.4.1 | [MIT OR Apache-2.0](licenses/windows-result.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-strings | 0.5.1 | [MIT OR Apache-2.0](licenses/windows-strings.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-sys | 0.52.0 | [MIT OR Apache-2.0](licenses/windows-sys.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-targets | 0.52.6 | [MIT OR Apache-2.0](licenses/windows-targets.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows-threading | 0.2.1 | [MIT OR Apache-2.0](licenses/windows-threading.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows_aarch64_gnullvm | 0.52.6 | [MIT OR Apache-2.0](licenses/windows_aarch64_gnullvm.txt) | Windows | https://github.com/microsoft/windows-rs |
| windows_x86_64_gnu | 0.52.6 | [MIT OR Apache-2.0](licenses/windows_x86_64_gnu.txt) | Windows | https://github.com/microsoft/windows-rs |
| winit | 0.30.13 | [Apache-2.0](licenses/winit.txt) | all | https://github.com/rust-windowing/winit |
| winnow | 1.0.5 | [MIT](licenses/winnow.txt) | Linux | https://github.com/winnow-rs/winnow |
| writeable | 0.6.4 | [Unicode-3.0](licenses/writeable.txt) | all | https://github.com/unicode-org/icu4x |
| x11-dl | 2.21.0 | [MIT](licenses/x11-dl.txt) | Linux | https://github.com/AltF02/x11-rs.git |
| x11rb | 0.13.2 | [MIT OR Apache-2.0](licenses/x11rb.txt) | Linux | https://github.com/psychon/x11rb |
| x11rb-protocol | 0.13.2 | [MIT OR Apache-2.0](licenses/x11rb-protocol.txt) | Linux | https://github.com/psychon/x11rb |
| x25519-dalek | 3.0.0 | [BSD-3-Clause](licenses/x25519-dalek.txt) | all | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek |
| xcursor | 0.3.12 | [MIT](licenses/xcursor.txt) | Linux | https://github.com/esposm03/xcursor-rs |
| xkbcommon-dl | 0.4.2 | [MIT](licenses/xkbcommon-dl.txt) | Linux | https://github.com/rust-windowing/xkbcommon-dl |
| xkeysym | 0.2.1 | [MIT OR Apache-2.0 OR Zlib](licenses/xkeysym.txt) | Linux | https://github.com/notgull/xkeysym |
| xmlwriter | 0.1.0 | [MIT](licenses/xmlwriter.txt) | all | https://github.com/RazrFalcon/xmlwriter |
| yazi | 0.2.2 | [Apache-2.0 OR MIT](licenses/yazi.txt) | all | https://github.com/dfrg/yazi |
| yeslogic-fontconfig-sys | 6.0.2 | [MIT](licenses/yeslogic-fontconfig-sys.txt) | Linux | https://github.com/yeslogic/fontconfig-rs |
| yoke | 0.8.4 | [Unicode-3.0](licenses/yoke.txt) | all | https://github.com/unicode-org/icu4x |
| zbus-lockstep | 0.5.2 | [MIT](licenses/zbus-lockstep.txt) | Linux | https://github.com/luukvanderduim/zbus-lockstep |
| zbus_names | 4.3.5 | [MIT](licenses/zbus_names.txt) | Linux | https://github.com/z-galaxy/zbus/ |
| zbus_xml | 5.2.1 | [MIT](licenses/zbus_xml.txt) | Linux | https://github.com/z-galaxy/zbus/ |
| zcheapstr | 1.4.0 | [MIT](licenses/zcheapstr.txt) | Linux | https://github.com/z-galaxy/zcheapstr/ |
| zeno | 0.3.3 | [Apache-2.0 OR MIT](licenses/zeno.txt) | all | https://github.com/dfrg/zeno |
| zerocopy | 0.8.66 | [BSD-2-Clause OR Apache-2.0 OR MIT](licenses/zerocopy.txt) | all | https://github.com/google/zerocopy |
| zerofrom | 0.1.8 | [Unicode-3.0](licenses/zerofrom.txt) | all | https://github.com/unicode-org/icu4x |
| zerotrie | 0.2.5 | [Unicode-3.0](licenses/zerotrie.txt) | all | https://github.com/unicode-org/icu4x |
| zerovec | 0.11.9 | [Unicode-3.0](licenses/zerovec.txt) | all | https://github.com/unicode-org/icu4x |
| zmij | 1.0.23 | [MIT](licenses/zmij.txt) | all | https://github.com/dtolnay/zmij |
| zune-core | 0.5.5 | [MIT OR Apache-2.0 OR Zlib](licenses/zune-core.txt) | all | https://github.com/etemesi254/zune-image |
| zvariant | 5.15.1 | [MIT](licenses/zvariant.txt) | Linux | https://github.com/z-galaxy/zbus/ |
| zvariant_utils | 4.2.0 | [MIT](licenses/zvariant_utils.txt) | Linux | https://github.com/z-galaxy/zbus/ |

## Licenses of the Rust packages

| License | Packages |
|---|---|
| MIT OR Apache-2.0 | 192 |
| MIT | 81 |
| Apache-2.0 OR MIT | 63 |
| Unicode-3.0 | 22 |
| Apache-2.0 | 16 |
| CC0-1.0 | 14 |
| Zlib OR Apache-2.0 OR MIT | 11 |
| BSD-3-Clause | 9 |
| GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0 | 6 |
| MIT OR Apache-2.0 OR Zlib | 6 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 4 |
| Unlicense | 4 |
| Unlicense OR MIT | 4 |
| ISC | 3 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 2 |
| BSD-3-Clause OR Apache-2.0 | 2 |
| BSL-1.0 | 2 |
| MIT OR Zlib OR Apache-2.0 | 2 |
| Zlib | 2 |
| (Apache-2.0 OR MIT) AND BSD-3-Clause | 1 |
| 0BSD OR MIT OR Apache-2.0 | 1 |
| Apache-2.0 AND ISC | 1 |
| Apache-2.0 AND MIT | 1 |
| Apache-2.0 OR ISC OR MIT | 1 |
| BSD-2-Clause | 1 |
| BSD-2-Clause OR Apache-2.0 OR MIT | 1 |
| BSD-2-Clause OR MIT OR Apache-2.0 | 1 |
| BlueOak-1.0.0 | 1 |
| CC0-1.0 OR Apache-2.0 | 1 |
| CDLA-Permissive-2.0 | 1 |
| MIT OR Apache-2.0 OR BSD-3-Clause | 1 |
| MITNFA | 1 |
