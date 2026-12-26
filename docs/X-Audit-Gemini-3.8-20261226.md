# Source Code Backdoor Audit Report

**Date:** 2026-12-26  
**Auditor:** Gemini 3.8 Flash  
**Scope:** Source code, manifests (`Cargo.toml`, `Cargo.lock`), and build scripts (`Makefile`, `Dockerfile`, `packaging/build/*`, `build.rs`).  
**Objective:** Independent static analysis to identify any planted backdoors, unauthorized fund-theft vectors, covert exfiltration channels, or process hijacking mechanisms.

---

### Executive Summary

An exhaustive review of the Gallium codebase, dependency definitions, and build orchestration scripts identified **no planted backdoors, malicious logic, exfiltration channels, or unauthorized fund-transfer mechanisms**.

The project implements structural, cryptographic, and operating-system-level barriers specifically designed to ensure that even if the network-facing app process is compromised, the signing process and user funds remain protected.

---

### Detailed Findings

#### 1. Build Pipeline & Build Scripts
- **Build Scripts (`build.rs`):** Present only in `crates/gui`, `crates/signer`, and `crates/bluetooth`. Each script strictly configures Slint UI compilation (`slint_build::compile_with_config`). No network requests, file downloads, external script executions, or compiler flag tampering occur during build time.
- **Reproducible Build Script (`packaging/build/repro.pl`):** Modifies only volatile linker outputs (zeroing out Mach-O `LC_UUID` and PE `TimeDateStamp`) and replaces them with deterministic hashes of the binary's contents (RFC 9562 v8).
- **Container Build Environment (`Dockerfile`):** Uses pinned base images by SHA-256 digest (`cargo-zigbuild@sha256:ea4ead60...`). Simulator binaries in `packaging/build/` are downloaded only on demand for simulation targets, and their SHA-256 checksums are verified via `fetch()`.
- **Dependency Integrity:** `Cargo.lock` references no git dependencies. No `[patch]` sections override core crates or cryptographic dependencies with third-party forks.

#### 2. Entropy & Key Generation
- **Entropy Pooling (`crates/signer/src/entropy.rs`):** Seed generation mixes OS randomness (`getrandom`) with a high-resolution user event pool (mouse movement deltas and keystrokes timestamped to the nanosecond):
  $$\text{SHA-256}(\text{"gallium/seed-entropy/v1"} \mathbin{\Vert} \text{32 bytes from OS} \mathbin{\Vert} \text{user event pool})$$
  Neither source can degrade the other; a compromised or backdoored OS RNG is protected by user-generated entropy.
- **Memory & Stack Scrubbing (`crates/core/src/secrets.rs`):**
  - All process allocations use `gallium_harden::Wiping` (`#[global_allocator]`), which zeroes memory upon deallocation.
  - Secret derivations invoke `scrub_stack()`, which writes zeros across 4096 `u64` stack slots (32 KiB) using `std::hint::black_box` to prevent compiler dead-code elimination.

#### 3. Transaction Building & Signing
- **Change Address Protection (`crates/core/src/builder.rs`, `crates/core/src/sign.rs`):**
  - Change outputs are created exclusively from internal keychains derived by the wallet.
  - Prior to signing, `Wallet::check_change()` re-derives the script pubkey from the internal keychain and verifies that it matches the transaction's change outputs.
- **Device & Hardware Review (`crates/core/src/device.rs`):**
  - The signer reviews PSBT outputs independently of the main app. Outputs are recognized as change only if derivation paths in the PSBT derive to the exact script using the signer's own keys. Outputs outside known keychains are classified as leaving the wallet.
  - Non-Taproot inputs must be accompanied by full parent transactions, and txids are verified against previous outpoints to prevent fee-siphoning via fraudulent input amounts.
  - Sighash checking (`check_sighash`) rejects transactions requesting any signature hash type other than `SIGHASH_ALL` (or Taproot `Default`/`All`).
- **Cryptographic Signatures:** Deterministic RFC 6979 ECDSA and BIP340 Schnorr signatures are generated directly through `rust-secp256k1`. No custom nonce manipulation or signature biasing exists.

#### 4. Process Boundaries & Sandboxing
- **Network Isolation of the Signer (`crates/harden`, `crates/signer`):**
  - The signer binary (`gallium-signer`) contains no network sockets or network runtime dependencies.
  - Early in `main()`, `gallium_harden::lock_down(Role::Signer)` applies OS-enforced sandboxing:
    - **macOS:** Seatbelt profile denying network access (`deny network*`) and process execution (`deny process-exec* process-fork`).
    - **Linux:** Seccomp filters restricting socket creation to `AF_UNIX` (display server communication) and blocking `execve`/`execveat`.
- **IPC Pipe Isolation (`crates/pipe`):**
  - Communication between the main application and the signer is strictly over standard input/output streams using length-prefixed JSON frames.
  - Calls are strictly sequenced by `Gate`; framing errors or violations immediately terminate the session.
  - Every signing operation (`Step::Pages`) is blocked on manual user approval through the Slint UI event loop. No programmatic confirmation paths exist over IPC.

#### 5. Network Traffic & Telemetry
- **Electrum RPCs (`crates/chain/src/electrum.rs`):**
  - Network requests are limited to standard Electrum protocol queries (`blockchain.scripthash.*`, `blockchain.headers.subscribe`, `blockchain.transaction.broadcast`).
  - No master fingerprints, extended public keys (xpubs), or seed words are sent over network interfaces.
  - Mainnet contains no hardcoded default Electrum servers (`crates/gui/src/settings.rs:71-73`), preventing traffic concentration on preconfigured nodes.
- **HTTPS Client (`crates/chain/src/https.rs`):**
  - Only a single HTTPS endpoint is accessed: `api.tangem.org/card`. This occurs solely during optional Tangem card authenticity checks, sending only `card_id` and `card_public_key` headers (supporting Tor SOCKS5 proxying).

#### 6. Unsafe Code
- The workspace enforces `#![forbid(unsafe_code)]` in `Cargo.toml`.
- Hand-written `unsafe` blocks are restricted to OS-level system bindings:
  - `crates/harden`: platform sandbox invocation and the zeroing memory allocator.
  - `crates/camera`: AVFoundation and Vision framework C-FFI on macOS.
  - `crates/nfc`: PC/SC smart card API bindings.
- `crates/gui` and `crates/signer` set `unsafe_code = "deny"` solely to accommodate Slint's macro expansions, with no hand-written `unsafe` in their source files.
