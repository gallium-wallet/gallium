# trezor-thp (vendored)

Trezor Host Protocol (THP) building blocks by SatoshiLabs: packet framing,
CRC, the alternating-bit sync, the Noise XX handshake and the blocking host
loop. Used by `gallium-hw-trezor` for the Trezor Safe 7, which speaks only
THP.

- Source: https://github.com/trezor/trezor-firmware/tree/92bae0259d4722ef27a976dcfd8ff632a9cb8569/rust/trezor-thp
- License: MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE)
- `src/` is copied unchanged. To update: copy `rust/trezor-thp/src` from a
  newer commit, update the commit in Cargo.toml and here, and run
  `./build.sh trezor-sim`.
- Why vendored: crates.io has 0.1.1, which lacks `channel::blocking` and
  about a year of fixes; a git dependency would fetch the whole firmware
  repository.
