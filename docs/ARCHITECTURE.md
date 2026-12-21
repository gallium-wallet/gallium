# Gallium — System Architecture

**Rule for this file: it states only facts found in the source code, Cargo manifests, the Makefile, and build scripts.** No aspirations, no test results, no intentions. Check every claim against the code before writing it. When architecture, process boundaries, or IPC protocols change, update this file in the same commit.

---

## 1. High-Level Dual-Process Architecture

Gallium separates network-facing chain interaction from private key management across two distinct OS processes communicating exclusively over anonymous pipes:

```
┌────────────────────────────────────────────────────────┐
│                   gallium (GUI Process)                │
│                                                        │
│  - Slint UI (tabs, balance chart, send flow, history)  │
│  - Electrum client (TLS, SOCKS5/Tor proxy)             │
│  - SPV verification (checkpoints, Merkle proofs)       │
│  - Transaction builder, coin selection, compartments   │
│  - NO access to private keys or master seeds           │
└───────────────────────────┬────────────────────────────┘
                            │ stdin / stdout anonymous pipes
                            │ (Length-prefixed JSON frames)
┌───────────────────────────▼────────────────────────────┐
│              gallium-signer (Signer Process)           │
│                                                        │
│  - Slint UI (hardware preview, touch/approval screens) │
│  - Holds master seeds & private keys (Zeroizing)       │
│  - Vault & keyfile storage (Argon2id + XChaCha20)      │
│  - Hardware signers (USB: BitBox02, Trezor, Ledger)    │
│  - Air-gapped QR scanner (macOS AVFoundation camera)   │
│  - Sandboxed at boot: NO network sockets, NO exec/fork │
└────────────────────────────────────────────────────────┘
```

### Process Lifecycle
1. **Spawn**: `gallium` launches `gallium-signer` with the argument `--pipe` via `gallium_harden::spawn::Process::spawn_own`. The child process redirects its `stdin` and `stdout` to anonymous OS pipes while sharing `stderr` with the parent for diagnostics.
2. **Handshake**: The GUI client immediately writes a `Hello` frame containing the protocol `VERSION` (currently 14) and client name. The signer's `Gate` validates the version and initializes a new session.
3. **Termination**: When the GUI terminates, closes the signer's `stdin`, or drops `SignerProcess`, `SignerProcess::drop` closes the pipe, waits up to 3 seconds (`QUIT_GRACE`), and terminates the child process with `kill`. The signer exits automatically upon seeing `EOF` on `stdin`.

---

## 2. Workspace Crate Hierarchy

The workspace root enforces `#![forbid(unsafe_code)]`. Only two crates use `unsafe`: `crates/harden` (OS isolation APIs) and `crates/camera` (Apple AVFoundation / Vision FFI). `crates/gui` and `crates/signer` downgrade the lint to `deny` solely to allow Slint's generated code to compile.

```
crates/
├── core/            # Consensus types, PSBT builder, coin selection, policy enforcement
├── chain/           # Electrum protocol, SPV header chain, Merkle proofs, network proxies
├── pipe/            # IPC wire format, length-prefixed framing, Gate session validator
├── store/           # Encrypted vaults (Argon2id + XChaCha20-Poly1305), keyfiles, JSON files
├── harden/          # OS sandboxing (Seatbelt, seccomp), privilege drop, process spawning
├── hw/              # Common hardware signer abstractions, BIP-44/49/84/86 paths
├── hw-trezor/       # Trezor v1 wire protocol, v2 protobuf framing, CPACE PIN handshake
├── hw-bitbox/       # BitBox02 Noise protocol (X25519-AES-GCM), pairing, simulator bridge
├── hw-ledger/       # Ledger APDU transport over HID, Nano S Plus Speculos bridge
├── hw-qr/           # BC-UR 2.0 multi-part fountain codes (crypto-psbt, crypto-account)
├── usb/             # USB discovery and HID / nusb transport layer
├── camera/          # macOS AVFoundation video capture & Apple Vision QR detection
├── gui/             # Binary: `gallium` (GUI, chain sync, Slint window)
└── signer/          # Binary: `gallium-signer` (offline signer, approval UI, key holder)
```

### Dependency Segregation Rules
- `gallium-signer` **never** links `gallium-chain` or any networking crates (`reqwest`, `hyper`, `tokio`).
- `gallium-gui` **never** links `gallium-store` directly; it cannot open or decrypt vault files itself.
- `gallium-core` contains pure domain logic and depends only on cryptographic primitives (`bitcoin`, `secp256k1`, `bip39`, `zeroize`).

---

## 3. Platform Hardening & Sandboxing (`crates/harden`)

Both binaries call `gallium_harden::lock_down(Role)` as the first operation in `main`, before initializing windowing, worker threads, or files.

| Mechanism | macOS | Linux | Windows |
|---|---|---|---|
| **Signer: No Network** | `sandbox_init` with Seatbelt profile denying `network*` (except optional local port for `--ledger-emulator`) | Strict seccomp BPF filter allowing only `AF_UNIX` sockets (needed by X11/Wayland display) and denying `io_uring` | Not enforced by OS sandbox (reported as `Off` in self-check) |
| **Signer: No Programs** | Seatbelt denying `process-exec*` and `process-fork` | Seccomp filter denying `execve` and `execveat` | Not enforced |
| **Anti-Debugging** | Hardened runtime code signature + `PT_DENY_ATTACH` | `PR_SET_DUMPABLE = 0` (closes `/proc/<pid>/mem` and blocks `ptrace`) | Mitigation policies (disables low-integrity DLL injection) |
| **Core Dumps** | `setrlimit(RLIMIT_CORE, 0)` | `setrlimit(RLIMIT_CORE, 0)` | Default OS behavior |

`config_base()` resolves user storage paths directly from the OS account database (`getpwuid_r` on Unix, `SHGetKnownFolderPath` on Windows) rather than trusting environment variables (`HOME`, `APPDATA`) that a parent process could manipulate.

---

## 4. Inter-Process Communication Protocol (`crates/pipe`)

Communication runs through anonymous stream pipes using length-prefixed JSON frames:
- **Frame Header**: 4-byte big-endian unsigned integer representing payload byte length.
- **Maximum Frame Length**: 64 MiB (`MAX_FRAME`), sized to accommodate large wallet history snapshots (up to ~200,000 transactions).
- **Fail-Fast Teardown**: Any frame exceeding `MAX_FRAME`, unexpected EOF mid-frame, or JSON deserialization failure immediately aborts the stream and terminates the session.

### The Gate Handshake & Security State Machine
1. **Initial Call**: Must be `Request::Hello { version, app }`. If `version != VERSION` (14), the connection is refused.
2. **Monotonic IDs**: Every subsequent request must supply a strictly increasing integer call ID. Out-of-order or duplicate IDs terminate the session.
3. **Session Rejection**: The Gate refuses second `Hello` calls or replayed session IDs.
4. **State Machine**:
   - `Request::List`: Lists encrypted and plain wallet files in `<config>/Gallium/wallets/`.
   - `Request::Open`: Opens an existing wallet file, derives master keys (if password supplied), and returns public descriptor and history cache.
   - `Request::Review`: Dispatches a PSBT to the signer. The signer parses raw inputs/outputs, verifies change addresses against internal descriptors, presents the hold-to-sign approval screen, signs the PSBT, and returns the signed PSBT.

---

## 5. Storage & Cryptographic Hierarchy (`crates/store`, `crates/core`)

### Wallet File Layout (`<name>.gallium`)
Storage files exist either as plain JSON (unencrypted watch-only or passwordless wallets) or sealed encrypted envelopes:

```
┌────────────────────────────────────────────────────────┐
│                   Envelope JSON Header                 │
│  - format: "gallium-vault-v2"                          │
│  - kdf: Argon2id (m_kib: 262144, t: 3, p: 1)           │
│  - salt: 16 bytes random                               │
│  - cipher: XChaCha20-Poly1305                          │
│  - nonce: 24 bytes random                              │
│  - slots: [ { kind: "password", salt, nonce, tag }, … ]│
├────────────────────────────────────────────────────────┤
│                   Encrypted Payload                    │
│  - Authenticated ciphertext containing serialized      │
│    `WalletData` (keys, descriptors, policy, history)   │
└────────────────────────────────────────────────────────┘
```

### In-Memory Secret Zeroization
Master seeds, mnemonic strings, entropy buffers, and derived private keys are wrapped in `zeroize::Zeroizing<T>` or implement `ZeroizeOnDrop`, ensuring memory is overwritten with zeroes when dropped.

---

## 6. Chain Synchronization & Validation Pipeline (`crates/chain`)

The GUI process maintains network synchronization with Bitcoin nodes via the Electrum protocol:

1. **Transport Layer**:
   - Direct TLS connections via `rustls` with `webpki-roots`.
   - Optional SOCKS5 proxy routing (e.g. Tor daemon at `127.0.0.1:9050`).
   - Self-signed certificate TOFU (Trust On First Use) pinning stored in `<config>/Gallium/pinned-certs.json`.
2. **SPV Header Verification**:
   - Mainnet chain tracking anchored by a hardcoded checkpoint (`spv::mainnet_checkpoint()`).
   - Subsequent block headers must extend the chain according to consensus proof-of-work difficulty adjustment rules.
3. **Merkle Proof Verification**:
   - Transactions reported by Electrum servers as confirmed must supply a Merkle inclusion proof against a validated block header in the SPV chain.
   - If proof verification fails, the transaction is demoted to `TxStatus::Mempool` and not marked confirmed.
4. **Decoy Subscriptions**:
   - To mitigate address clustering leaks to Electrum servers, `chain::multi` can inject decoy addresses from past blocks into subscription queues.

---

## 7. Hardware Signer Subsystem (`crates/hw`, `crates/hw-*`, `crates/camera`)

Hardware signing is isolated inside the signer process:

- **Trezor (`crates/hw-trezor`)**:
  - Trezor v1: Raw HID transport with 64-byte wire frames.
  - Trezor v2 (Safe 3, Safe 5, Model T, Safe 7): Trezor Hardware Protocol (THP) over Noise encryption (Noise_XX_25519_ChaChaPoly_BLAKE2s).
  - PIN Entry: Authenticated off-device CPACE handshake using Elligator2 point mapping to prevent PIN snooping.
- **BitBox02 (`crates/hw-bitbox`)**:
  - Noise protocol handshake (Noise_XX) over USB HID.
  - Noise channel keys persisted in pairing files (`<config>/Gallium/bitbox02-pairing.json`).
- **Ledger (`crates/hw-ledger`)**:
  - APDU exchange protocol compliant with the Ledger Bitcoin Nano App v2.4.2+.
  - Merkleized PSBT inspection and registration of account descriptors on the device screen.
- **Air-Gapped QR (`crates/hw-qr`, `crates/camera`)**:
  - Inbound: Animated BC-UR 2.0 fountain codes parsed from camera frames using Apple Vision on macOS.
  - Outbound: Animated QR codes rendered to screen via `qrcode` crate.

---

## 8. Trust Boundaries & Security Limits

The system architecture enforces the following boundaries and acknowledges these limits:

1. **GUI vs. Signer**: The GUI cannot force the signer to sign transactions. The signer renders its own independent confirmation screen (or drives hardware wallet screens) requiring physical user approval ("hold-to-sign").
2. **Untrusted Network Inputs**: All inputs from Electrum servers (headers, transactions, Merkle branches) and camera frames (QR codes) are treated as untrusted and validated against consensus rules or strict parsers.
3. **Same-User Filesystem Constraint**: The GUI and Signer processes run as the same OS user. Sandboxing on macOS and Linux prevents the signer from opening network sockets or spawning programs, but does not prevent a compromised GUI process from accessing files in the user's home directory (as documented in `SECURITY.md` S1).
