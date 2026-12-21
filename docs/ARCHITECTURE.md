# Gallium — System Architecture

**Rule for this file: it states only facts found in the source code, Cargo manifests, the Makefile, and build scripts.** No aspirations, no test results, no intentions. Check every claim against the code before writing it. When architecture, process boundaries, or IPC protocols change, update this file in the same commit.

---

## 1. Two processes

Gallium is two programs, run as the same OS user, talking only over the signer's stdin and stdout:

```
┌────────────────────────────────────────────────────────┐
│                gallium (main app)                      │
│                                                        │
│  - Slint UI (tabs, balance chart, send, history)       │
│  - Electrum client (TLS, SOCKS5 proxy), SPV checks     │
│  - Transaction builder, coin selection, compartments   │
│  - Holds public wallet data only; no file sandbox      │
└───────────────────────────┬────────────────────────────┘
                            │ signer's stdin / stdout pipes
                            │ (4-byte length + JSON frames)
┌───────────────────────────▼────────────────────────────┐
│                gallium-signer                          │
│                                                        │
│  - Slint UI: its own review, approval, seed screens    │
│  - Wallet files, vaults and key files; secrets only    │
│    while an operation needs them (wiped, best effort)  │
│  - Hardware wallets over USB: BitBox02, Trezor, Ledger │
│  - QR devices through the camera (macOS)               │
│  - macOS, Linux: no internet sockets, no programs      │
└────────────────────────────────────────────────────────┘
```

### Process lifecycle (`crates/pipe`, `crates/harden/src/spawn.rs`)
1. **Start**: the app starts `gallium-signer --pipe` (plus `--ledger-emulator PORT` in demo mode) through `SignerProcess::spawn_with` → `gallium_harden::spawn::Process::spawn_own`. The child gets two pipes as stdin and stdout and the app's stderr. On macOS it is started with `posix_spawn`, `POSIX_SPAWN_CLOEXEC_DEFAULT` (only those three descriptors reach it) and responsibility disclaimed, so it asks for the camera in its own name; elsewhere with `std::process::Command`.
2. **Hello**: the app's first call is `Request::Hello { version, app }`; the signer's `Gate` checks it (§4).
3. **End**: the signer quits when its stdin closes. `SignerProcess`'s `Drop` closes it, waits up to `QUIT_GRACE` (3 s), then kills and reaps the child.

---

## 2. Crates

The workspace sets `unsafe_code = "forbid"`. `crates/harden` and `crates/camera` contain `unsafe` (OS calls; AVFoundation / CoreVideo / Vision); `crates/gui` and `crates/signer` set the lint to `deny` so Slint's generated code compiles, and contain no hand-written `unsafe`.

```
crates/
├── core/       # Wallet model, keys and secrets, PSBT building and review, coin selection, policy, persistence
├── chain/      # Electrum client, TLS and SOCKS5, SPV (checkpoints, headers, merkle), multi-server, demo chain
├── pipe/       # App–signer protocol: framing, messages, Gate, SignerProcess
├── store/      # Wallet files, vaults, key files (Argon2id, XChaCha20-Poly1305)
├── harden/     # lock_down, self_check, config_base, spawning the signer
├── hw/         # Common hardware-wallet driver interface and review
├── hw-trezor/  # Trezor: protocol v1, THP (Safe 7)
├── hw-bitbox/  # BitBox02 through bitbox-api
├── hw-ledger/  # Ledger through ledger_bitcoin_client (USB HID, or Speculos TCP)
├── hw-qr/      # UR codes (crypto-psbt, crypto-account), ColdCard-style JSON, Envoy exports
├── usb/        # USB HID (system HID library) and raw USB (nusb); the only crate that talks to USB
├── camera/     # macOS camera capture and Apple Vision QR detection
├── gui/        # Binary `gallium`
└── signer/     # Binary `gallium-signer`
```

### Who depends on what (Cargo manifests)
- `gallium-signer` does not depend on `gallium-chain`; `rustls` and `webpki-roots` are dependencies of `gallium-chain` only.
- `gallium-gui` does not depend on `gallium-store`, `gallium-camera` or any `gallium-hw*` crate: wallet files, keys, hardware wallets and the camera are handled in the signer. (The app can still read the files: it runs unsandboxed as the same user, `SECURITY.md` S1.)
- `gallium-core` depends on `bitcoin`, `bip39`, `base64`, `thiserror`, `serde` and `zeroize`.

---

## 3. Hardening (`crates/harden`)

`lock_down(role)` runs in each `main` after the command line is parsed, before the app or signer starts (the signer calls `allow_loopback_port` before it for `--ledger-emulator`).

| | macOS | Linux | Windows |
|---|---|---|---|
| **Signer: no network** | Seatbelt profile `SIGNER_PROFILE` (`deny network*`; loopback to one port with `--ledger-emulator`) | seccomp: `socket` only for `AF_UNIX`, other families `EACCES`; `io_uring_setup` refused | not enforced |
| **Signer: no programs** | Seatbelt `deny process-exec* process-fork` | seccomp: `execve`, `execveat` refused | not enforced |
| **Debugging** | signer: `PT_DENY_ATTACH`; hardened runtime from the code signature | both: `PR_SET_DUMPABLE` 0 | both: extension points off, no remote or low-label DLLs |
| **Core dumps** | both: `RLIMIT_CORE` 0 | both: `RLIMIT_CORE` 0 | – |

The seccomp filter kills the process on any other architecture and returns `ENOSYS` for x32 calls. The app gets no file or network sandbox. `config_base()` finds the per-user folder from the OS account (`getpwuid_r` on Unix, `SHGetKnownFolderPath` on Windows), not from environment variables. `self_check` tests at run time what holds, for the signer's self-check screen.

---

## 4. App–signer protocol (`crates/pipe`)

- **Frames**: a 4-byte big-endian length, then that many bytes of JSON. Above `MAX_FRAME` (64 MiB: a wallet's save or opening answer with its history cache, some 200k transactions) the frame is rejected. Memory grows only as bytes arrive. A frame must be one complete JSON value of the expected type, unknown fields refused. After any error the stream is abandoned, with no resynchronisation.
- **Gate** (signer side): the first call must be `Hello` with `version == VERSION` (14) and an app name (non-empty, at most `MAX_NAME`, no control characters); call ids must strictly increase; a second `Hello` is refused. A refused call ends the session.
- **Calls**: `Request` (e.g. `ListWallets`, `OpenWallet` with a file name from the list, never a path; `SignPsbt`, which the signer reviews from its own data and signs after hold-to-sign; `ShowAddress`, derived by the signer and refused if not the wallet's). Calls marked *device* wait for the user; the signer takes one at a time and answers others with `ErrorCode::Busy`.

---

## 5. Storage (`crates/store`, `crates/core`)

### Wallet file (`<name>.gallium`)
```
┌────────────────────────────────────────────────────────┐
│  Clear header                                          │
│  - format "gallium-wallet", version, name, network,    │
│    demo                                                │
│  - encryption (if any): kdf Argon2id, params (m_kib,   │
│    t, p; default 256 MiB, 3, 1), salt, cipher          │
│    XChaCha20-Poly1305, nonce                           │
├────────────────────────────────────────────────────────┤
│  Body: WalletData, plain JSON or sealed with the       │
│  header as associated data                             │
│  - inside it, the vault: the secrets sealed under a    │
│    random vault key (AAD "gallium-vault-v2" + a        │
│    context); each slot wraps that key (password:       │
│    Argon2id, own salt)                                 │
└────────────────────────────────────────────────────────┘
```

Files are written to a temporary file, synced and renamed; the previous version is kept as `<file>.bak`; on Unix they are owner-only. Key files (`.gallium-key`) hold a clear header and a vault.

### Secrets in memory (`crates/core/src/secrets.rs`)
An open wallet holds only public data. `Secrets` exist while an operation needs them and are wiped on drop (`Xpriv`s by `non_secure_erase` and a zeroed chain code; `SecretsData` strings zeroed); keys derived from the password are `Zeroizing`. The module says wiping is best effort: copies made by the allocator, the OS or the GUI toolkit are out of its control.

---

## 6. Chain (`crates/chain`, in the app)

1. **Transport**: TLS with `rustls` and `webpki-roots`; a certificate that fails the CA checks is pinned on first use (SHA-256 kept per server in `settings.json`); optional SOCKS5 proxy (e.g. Tor at `127.0.0.1:9050`).
2. **SPV**: `spv::checkpoint(chain)` gives mainnet a checkpoint (every 2016th block hash up to a height C, and the header at C); headers after C must extend it under the consensus rules (links, proof of work, difficulty), headers before C must link to a listed hash. Other networks have no checkpoint.
3. **Merkle proofs**: a confirmation counts when the transaction's merkle branch leads to the checked header's root; otherwise the transaction is reported as `TxStatus::Mempool`.
4. **Servers** (`chain::multi`): one server, *Split* (each address asked of one server) or *Compare*. Decoy addresses are built but the app sets `decoys_per_address: 0`.

---

## 7. Hardware wallets and QR (in the signer)

- **Trezor (`crates/hw-trezor`)**: Model One, Model T, Safe 3 and Safe 5 over protocol v1; the Safe 7 over THP only: Noise XX (X25519, AES-GCM, SHA-256) via `trezor-thp`, paired once with a 6-digit code typed on the signer and checked with CPace. The Model One's PIN goes through the signer's blank grid and its passphrase is typed on the signer; the others take both on the device. Pairing in `<config>/Gallium/signer/trezor.json`.
- **BitBox02 (`crates/hw-bitbox`)**: through `bitbox-api` over `gallium-usb`, Noise channel; pairing (channel key, paired devices) in `<config>/Gallium/signer/bitbox02.json`.
- **Ledger (`crates/hw-ledger`)**: Nano S Plus, Nano X, Stax, Flex, Bitcoin app 2.x, through `ledger_bitcoin_client`; single-key accounts use the app's default wallet policies (not registered); a PSBT is signed account by account and every signature is checked against it.
- **QR (`crates/hw-qr`, `crates/camera`)**: on macOS the signer reads animated UR codes from the camera with Apple Vision; QR codes are drawn with the `qrcode` crate.

---

## 8. Trust boundaries

1. **App vs. signer**: the signer reviews a PSBT from its own data and signs only after hold-to-sign on its own window (or the hardware wallet's screen). It derives addresses itself, opens wallets by name, never by path, and admits calls only through the `Gate`.
2. **Untrusted inputs**: server answers (headers, transactions, merkle branches), PSBTs, frames from the other process and camera codes are parsed as hostile (see §4, §6 and the fuzz targets in `TESTS.md`).
3. **Same user, no app sandbox**: both processes run as the same OS user and the app has no file sandbox, so a compromised app can reach the signer's files (`SECURITY.md` S1); the signer's sandbox does not limit its file access (S2), and Windows does not enforce it (S3). `SECURITY.md` "Limits of the design" lists what the trust model accepts.
