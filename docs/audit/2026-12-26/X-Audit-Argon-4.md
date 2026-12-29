# Gallium Backdoor & Supply-Chain Security Audit

- **Date:** 2026-12-26
- **Model:** Gemini 4 Argon (`google/gemini-4-argon`)
- **Scope:** Full source-level audit of all Rust crates (`crates/*`), vendored crates (`vendor/trezor-thp`), Slint UI definitions (`crates/*/ui/*.slint`), website and demo scripts (`site/*`), fuzz targets (`fuzz/*`), build and packaging scripts (`Makefile`, `Dockerfile`, `packaging/*`), and dependency manifests (`Cargo.toml`, `Cargo.lock`).
- **Objective:** Identify any deliberate backdoors, covert key/seed exfiltration, RNG or nonce manipulation, hidden remote-control or command-execution paths, or build-time supply-chain trojans capable of stealing funds or taking control of the program or machine.

---

## Verdict

**No deliberate backdoors were found** in the Gallium source code, vendored dependencies, or build and packaging scripts.

---

## Detailed Audit by Subsystem

### 1. Seed Generation, Cryptography, and Key Derivation (`crates/signer`, `crates/core`, `crates/store`)

* **Seed Entropy (`crates/signer/src/entropy.rs`):**
  * Seed generation requires at least 120 user mouse/key events (`NEED = 120`), where each event mixes the timestamp, coordinates/key, and step counter via SHA-256 into a running 32-byte pool (`Pool::sample`).
  * Final entropy (`Pool::finish`) draws 32 fresh bytes from the OS CSPRNG (`getrandom::fill(&mut os)`) and hashes `SHA-256("gallium/seed-entropy/v1" || os || user_pool)`, truncating to 16 bytes (128 bits, 12 words) or 32 bytes (256 bits, 24 words). Even if user input were completely static, the output remains cryptographically unpredictable due to the 256-bit OS CSPRNG input.
* **SLIP-39 & BIP-39 (`crates/core/src/slip39.rs`, `crates/core/src/seed.rs`, `crates/core/src/electrum_seed.rs`):**
  * SLIP-39 share splitting generates both the random 4-byte identifier (`getrandom::fill(&mut id)`) and random split shares (`getrandom::fill(&mut s)`) from the OS CSPRNG.
  * BIP-39 and Electrum seed derivations use standard PBKDF2-HMAC-SHA512 (`bip39` crate and `bitcoin::hashes`) with no hardcoded seeds, weak salts, or hidden deterministic overrides.
* **Transaction Signing & Nonces (`crates/core/src/signing.rs`):**
  * All ECDSA (Legacy, Nested SegWit, Native SegWit v0) and Schnorr (Taproot Key-spend and Script-spend) signatures are produced via `bitcoin::secp256k1::Secp256k1::new()`, using deterministic RFC 6979 nonces for ECDSA and standard BIP-340 signing for Schnorr. There is no custom nonce generation (`NonceFp`) or kleptographic nonce bias.
  * Before signing any input, `verify_prevout()` verifies that the input's UTXO `scriptPubKey` matches a script derived from the wallet's own descriptors (`own_script_map`), and for non-Taproot inputs with a `non_witness_utxo`, confirms `tx.compute_txid() == outpoint.txid`.
* **Encrypted Storage (`crates/store/src/lib.rs`, `vault.rs`, `keyfile.rs`):**
  * Wallet files (`GALLIUM\x02`) and Signer vaults (`GALSIGN\x01`) are encrypted with `XChaCha20Poly1305` using keys derived via `Argon2id` (`m_cost = 65536` KiB, `t_cost = 3`, `p_cost = 4`), with fresh 16-byte salts and 24-byte nonces from `getrandom::fill`.
  * Keyfiles (`GALKEY01`) require 32 random bytes from `getrandom::fill` and enforce `0600` permissions on Unix (`check_mode`) before use.

### 2. Process Isolation, IPC Boundary, and Sandboxing (`crates/harden`, `crates/pipe`, `crates/signer`, `crates/gui/src/signer.rs`)

* **Strict Secret Isolation (`crates/pipe/src/lib.rs`, `crates/signer/src/main.rs`):**
  * The IPC protocol (`pipe::Req` and `pipe::Resp`) has **no message type capable of exporting seeds, mnemonics, private keys, or raw entropy** from `gallium-signer` to `gallium` (the GUI app). The signer only returns public descriptors (`AccountKeys` containing `xpub`s), signatures (`Signed` PSBT), or signed messages.
  * Seed backup creation, mnemonic display, and password prompts happen exclusively inside `gallium-signer`'s own OS window (`crates/signer/ui/signer.slint`), never crossing the pipe to `gallium`.
  * Every sensitive action (creating a wallet, unlocking, viewing a seed backup, adding an account, signing a transaction or message, pairing a device) requires holding a button in the Signer UI for 1.2 seconds (`HOLD_NS = 1_200_000_000`) via `SessionGate` (`crates/pipe/src/lib.rs`), where mouse press/release timestamps are tracked inside the Signer process (`crates/signer/src/main.rs`).
* **OS Sandbox (`crates/harden/src/lib.rs`, `linux.rs`, `macos.rs`, `windows.rs`):**
  * `gallium-signer` calls `harden::init("gallium-signer", ...)` on startup (`crates/signer/src/main.rs:85`), which disables core dumps (`RLIMIT_CORE = 0`), marks the process non-dumpable (`PR_SET_DUMPABLE = 0`, `PT_DENY_ATTACH`), and applies an OS sandbox (`seccomp` + Landlock on Linux, Seatbelt `sandbox_init` with `(deny network*)` on macOS, and Win32 restricted tokens/job objects on Windows) that blocks all outbound and inbound network sockets (`socket`, `connect`, `bind`, `listen`, `accept`, `sendto`, etc.).
* **Subprocess Spawning (`crates/gui/src/signer.rs`):**
  * `locate()` resolves `gallium-signer` and `gallium-bluetooth` strictly next to `std::env::current_exe()`.
  * Environment variable overrides (`GALLIUM_SIGNER`, `GALLIUM_BLUETOOTH`) are gated behind `if cfg!(debug_assertions)` (`crates/gui/src/signer.rs:413`), so release builds ignore them completely.

### 3. Network Layer and Update Check (`crates/chain`, `crates/gui/src/lookup.rs`, `crates/gui/src/settings.rs`)

* **No Covert Exfiltration:**
  * All network activity lives in `crates/chain` and `crates/gui/src/lookup.rs`:
    1. Electrum protocol connections (`crates/chain/src/electrum.rs`, `conn.rs`, `spv.rs`) send only standard Electrum JSON-RPC methods (`server.version`, `blockchain.headers.subscribe`, `blockchain.scripthash.*`, `blockchain.transaction.*`, `mempool.get_fee_histogram`, `blockchain.estimatefee`).
    2. Optional HTTPS lookups (`crates/gui/src/lookup.rs`): OpenAlias DNS-over-HTTPS (`dns.quad9.net` or user-configured resolver), Mempool fee estimates (`mempool.space/api/v1/fees/recommended`), spot price (`api.coinbase.com/v2/prices/BTC-{CUR}/spot`), and version checks (`gallium.kr/version.txt`).
  * The version check (`lookup::check_update`) performs a plain `GET` of a static text file (`version.txt`), validates that the version string contains only ASCII digits and dots, and **merely displays a status bar notice** (`"Gallium v{latest} is available"`). There is no auto-updater, binary downloader, or remote code execution mechanism.
* **TLS & Pinning (`crates/chain/src/tls.rs`):**
  * Public HTTPS endpoints validate against `webpki-roots`.
  * Electrum TLS servers use strict Trust-On-First-Use (TOFU) SHA-256 certificate pinning (`CertMemory`), pausing to ask the user whenever an unknown or changed certificate is encountered.
* **Default Servers (`crates/gui/src/settings.rs`):**
  * Mainnet has no pre-configured default Electrum servers (`default_servers(Network::Bitcoin)` returns an empty list), requiring the user to explicitly configure their own server.

### 4. Hardware Wallet Drivers (`crates/hw-*`, `vendor/trezor-thp`)

* **Genuine Device Attestation & Root Keys:**
  * Factory root public keys in `crates/hw-bitbox/src/noise.rs`, `crates/hw-cktap/src/certs.rs`, `crates/hw-ledger/src/genuine.rs`, and `crates/hw-trezor/src/thp.rs` are hardcoded constant byte arrays used exclusively for *verifying* ECDSA/Ed25519 signatures from hardware devices.
* **Ephemeral Handshake Keys & Nonces:**
  * All Noise XX handshakes (`hw-bitbox`, `vendor/trezor-thp`), secp256k1 ECDH session keys (`hw-cktap`, `hw-tangem`), and attestation challenges draw fresh randomness from `getrandom::fill` (except in `#[cfg(test)]` unit tests).
* **Host-Side Signature Verification:**
  * Every hardware wallet driver (`hw-bitbox/src/pb.rs`, `hw-cktap/src/lib.rs`, `hw-ledger/src/lib.rs`, `hw-qr/src/lib.rs`, `hw-tangem/src/lib.rs`, `hw-trezor/src/lib.rs`) independently recomputes the Bitcoin transaction sighash (`sighash_ecdsa`, `sighash_taproot_key`, or `sighash_taproot_script`) and verifies the returned hardware signature against the expected public key via `secp256k1` before inserting it into the PSBT.

### 5. Build, Packaging, and Dependencies (`Dockerfile`, `Makefile`, `packaging/*`, `Cargo.lock`)

* **No Malicious `build.rs` or Proc-Macros:**
  * Only three `build.rs` files exist in the repository (`crates/gui/build.rs`, `crates/signer/build.rs`, `crates/bluetooth/build.rs`), and each consists of a single call to `slint_build::compile(...)` (plus `winresource` icon embedding on Windows).
* **Dependency Integrity (`Cargo.toml`, `Cargo.lock`):**
  * Workspace lints enforce `unsafe_code = "forbid"` by default. `unsafe` is only permitted in `crates/harden` (OS sandbox syscalls), `crates/camera` (Linux V4L2 `mmap` / macOS AVFoundation Objective-C FFI), `crates/nfc` (Windows WinRT COM FFI), and the three UI binary crates (`gui`, `signer`, `bluetooth`) solely because `slint::include_modules!()` expands macro code requiring it.
  * Every external package in `Cargo.lock` and `fuzz/Cargo.lock` resolves to `registry+https://github.com/rust-lang/crates.io-index` with pinned SHA-256 checksums; there are no external git or custom registry dependencies.
  * The single vendored crate (`vendor/trezor-thp`) is clean, contains `#![forbid(unsafe_code)]`, and implements only the Trezor Host Protocol v2 framing and Noise handshake.
* **Reproducible Build & Packaging Scripts (`Dockerfile`, `packaging/build/*`):**
  * All base Docker images in `Dockerfile` and `packaging/build/*.sh` (`debian:trixie-slim`, `debian:bookworm-slim`, `ubuntu:24.04`), the Rust toolchain installer (`rustup-init`), `cargo-zigbuild`, `zig`, and hardware wallet emulator commits are pinned by cryptographic SHA-256 digests.
  * `packaging/build/linux.sh`, `macos.sh`, and `windows.sh` pass `--locked --offline` to `cargo` inside a network-isolated Docker container (`--network none` in `packaging/build/in-docker.sh`).

*Edited by Gallium: mentions of code since removed are left out.*
