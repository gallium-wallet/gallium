# Gallium — System Architecture

**Rule for this file: the grand design and what sets Gallium apart, the system architecture, process boundaries, IPC protocol, crate hierarchy, security barriers, trust model and data flow, stated only as facts found in the source code, Cargo manifests, the Makefile, and build scripts.** No comparisons with named wallets, no aspirations, no test results, no intentions. Check every claim against the code before writing it. When architecture, process boundaries, or IPC protocols change, update this file in the same commit. What the user can do is in `FEATURES.md`, the tests in `TESTS.md`, the security issues in `SECURITY.md`.

---

## 0. The design

What the code is built around:

1. **Two processes, keys in one.** The network-facing app (`gallium`) holds public wallet data only; keys, passwords, wallet files and hardware wallets are handled by a separate signer (`gallium-signer`) with no networking crates and, on macOS and Linux, an OS sandbox denying internet sockets and programs (§1, §3). A third, small program is the only one with Bluetooth and has no keys, no network code and no wallet protocol (§1). The app is never sent a secret, but it can reach the signer's files (`SECURITY.md` S1).
2. **The signer trusts nothing the app says about a transaction.** It reviews every PSBT from its own wallet data (ownership and change by derivation, and only for addresses in its own copy of the wallet, `Review::only_known`; change far past the last address its own signed transactions used is warned of, `Review::mark_far`; amounts from full parents), refuses one asking for signatures that do not cover all of it (`check_sighash`), applies the wallet's policy, and signs only after hold-to-sign on its own window or the device's screen; it derives every address it shows (`core::device`, `core::policy`).
3. **Coins never mix by accident.** Every address and coin belongs to a compartment; the transaction builder refuses inputs from more than one compartment unless that is allowed for the transaction, and the signer's policy (`no_mixing`, on by default) refuses them even then, unless the rule is switched off in the signer's Settings.
4. **The server is never trusted.** Transactions are identified by txids computed locally, amounts come from parents that hash to their txids, unconfirmed spends of our coins must carry valid signatures, and on mainnet confirmations need a merkle proof against a header chain checked from a shipped checkpoint (§6). Amounts above 21 M BTC are refused.
5. **Everything spends through a PSBT**, single-key software signing included. Every keychain is a descriptor internally (`wpkh(xprv/84'/0'/0'/<0;1>/*)`; WIF → `pkh`, `sh(wpkh)`, `wpkh`, `tr`; multisig → `wsh(sortedmulti(…))` or `sh(wsh(sortedmulti(…)))`), parsed by our own code (`core::watch`, `core::multisig`), without `miniscript`. The one exception is an old Electrum seed's keychain (1.x, legacy, `KeychainKind::ElectrumOld`): not BIP32 and no descriptor, uncompressed P2PKH keys from its master public key in Electrum's old sequence (`core::electrum::OldMpk`); in a PSBT each key's origin is written as Electrum writes it, the master public key's fingerprint and `change/index`, and the signer derives the key for such an origin from the seed's stretched key (`core::device`).
6. **Large wallets stay responsive.** Per-transaction summaries are computed in memory when a wallet loads; tables are lazy list models that lay out only visible rows; sync runs on worker threads that report events, so the GUI does not block.
7. **One GUI, many backends.** The app talks to a `ChainSource` (`crates/chain`): the Electrum client or the simulated `DemoChain`; only the demo banner tells them apart.

---

## 1. Processes

Gallium is two programs, run as the same OS user, talking only over the signer's stdin and stdout, and a third for Bluetooth that the app starts when the signer asks for it:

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

**Bluetooth (`crates/bluetooth`, `gallium-bluetooth`)**: the only program that uses the radio (`btleplug`, macOS only; elsewhere it answers `Status::Unavailable`). The signer cannot reach it directly (it starts no programs), so its messages pass through the app: signer ⇄ app ⇄ `gallium-bluetooth`, each step over the child's stdin and stdout. It reports and connects to only the types of device in its table (`table.rs`: service and characteristic UUIDs, packet lengths, how to write; one entry, the Trezor Safe 7) and passes their packets on unread. On macOS it can show a small window (`window.rs`, Slint, in the signer's skin: `signer/src/skins.rs` is compiled into both) with the device connected, a light for every packet and an ✕; the window is told what goes on and decides nothing. The window has the main thread, the radio's work one of its own.

### Process lifecycle (`crates/pipe`, `crates/harden/src/spawn.rs`)
1. **Start**: the app starts `gallium-signer --pipe` (plus `--ledger-emulator PORT` in demo mode, demo builds only) through `SignerProcess::spawn_with` → `gallium_harden::spawn::Process::spawn_own`. The child gets two pipes as stdin and stdout and the app's stderr. On macOS it is started with `posix_spawn`, `POSIX_SPAWN_CLOEXEC_DEFAULT` (only those three descriptors reach it) and responsibility disclaimed, so it asks for the camera in its own name; elsewhere with `std::process::Command`.
2. **Hello**: the app's first call is `Request::Hello { version, app }`; the signer's `Gate` checks it (§4).
3. **End**: the signer quits when its stdin closes. `SignerProcess`'s `Drop` closes it, waits up to `QUIT_GRACE` (3 s), then kills and reaps the child.
4. **Bluetooth**: `radio::Relay` in the app starts `gallium-bluetooth --pipe`, with `--window SKIN` after `ToRadio::Window` said to (`radio::start`, the same `spawn_own`) at the signer's first `ToRadio::Scan`, and ends it at `ToRadio::Off`, when the session ends, or when it sends anything malformed; the signer is told (`FromRadio::Gone`) and its next scan starts a new one. The ✕ in its window (`ble::Kill`) sends `FromRadio::Closed`, disconnects and ends it, within a second and a half even if the system does not answer; the driver's call then fails instead of starting it again. It quits when its stdin closes. Without its sandbox (macOS, Linux) it does not run.

---

## 2. Crates

The workspace sets `unsafe_code = "forbid"`. `crates/harden`, `crates/camera` and `crates/nfc` contain `unsafe` (OS calls; AVFoundation / CoreVideo / Vision; PC/SC); `crates/gui` and `crates/signer` set the lint to `deny` so Slint's generated code compiles; the only hand-written `unsafe` in them is in `crates/gui/src/notify/macos.rs` (UserNotifications) and `crates/gui/src/activate.rs` (one Wayland call on winit's connection).

```
crates/
├── core/       # Wallet model, keys and secrets, PSBT building and review, coin selection, policy, persistence
├── chain/      # Electrum client, TLS and SOCKS5, SPV (checkpoints, headers, merkle), multi-server, demo chain, one-shot HTTPS GET
├── pipe/       # App–signer protocol: framing, messages, Gate, SignerProcess; the radio's messages, relay and signer end (`radio`)
├── store/      # Wallet files, vaults, key files (Argon2id, XChaCha20-Poly1305)
├── harden/     # lock_down, self_check, config_base, mounted drives, spawning the signer
├── hw/         # Common hardware-wallet driver interface and review
├── hw-trezor/  # Trezor: protocol v1, THP (Safe 7)
├── hw-bitbox/  # BitBox02 through bitbox-api
├── hw-ledger/  # Ledger through ledger_bitcoin_client (USB HID, or Speculos TCP)
├── hw-qr/      # UR codes (crypto-psbt, crypto-account, bytes), ColdCard-style JSON, Envoy and multisig key exports
├── hw-cktap/   # Coinkite's NFC cards (TAPSIGNER, SATSCHIP, SATSCARD): own Tap protocol code over nfc
├── hw-tangem/  # Tangem cards (firmware before COS 8): card protocol, session encryption, driver, genuineness check; own code over nfc
├── usb/        # USB HID (system HID library) and raw USB (nusb); the only crate that talks to USB
├── nfc/        # PC/SC (PCSC framework, WinSCard, pcsc-lite loaded at run time); the only crate that talks to card readers
├── camera/     # macOS camera capture and Apple Vision QR detection
├── bluetooth/  # Binary `gallium-bluetooth`; the only crate that talks to Bluetooth
├── gui/        # Binary `gallium`
└── signer/     # Binary `gallium-signer`
vendor/         # Third-party code kept as is (`trezor-thp`), see `vendor/trezor-thp/VENDORED.md`
fuzz/           # cargo-fuzz targets (`TESTS.md` §3)
```

### Stack

| Area | Choice |
|---|---|
| Language | Rust 2024 edition (toolchain pinned in `rust-toolchain.toml`) |
| Bitcoin | `bitcoin` (rust-bitcoin 0.32); descriptors by our own code (§0), no `miniscript` |
| Seeds | `bip39`; SLIP-39 own implementation (`signer/slip39.rs`); Electrum seeds own implementation (`core::electrum`, NFKD by `unicode-normalization`) |
| Storage | one JSON file per wallet (`crates/store`, §5); no database |
| Backend | Electrum protocol 1.4, pipelined JSON-RPC (`crates/chain`) |
| GUI | Slint: declarative `.slint` UI, real OS windows, native menubar on macOS, platform style (Cupertino on macOS, Fluent elsewhere), lazy list models |
| Build | Docker image based on `cargo-zigbuild` (zig + macOS SDK), pinned by digest; no host toolchain. Reproducible: each linker's random or time field set from the file's content (`packaging/build/repro.pl`), builds compared with code signatures left out (`FEATURES.md`, "Build and release") |

### Who depends on what (Cargo manifests)
- `gallium-signer` does not depend on `gallium-chain`; `rustls`, `webpki-roots` and `x509-cert` are dependencies of `gallium-chain` only.
- `gallium-gui` does not depend on `gallium-store`, `gallium-camera`, `gallium-nfc` or any `gallium-hw*` crate: wallet files, keys, hardware wallets, the camera and card readers are handled in the signer. (The app can still read the files: it runs unsandboxed as the same user, `SECURITY.md` S1.)
- `btleplug` is a dependency of `gallium-bluetooth` only, and only on macOS; of the Gallium crates it names only `gallium-pipe` (for the messages; `gallium-core` comes with it) and `gallium-harden`, and on macOS it uses Slint for its window.
- `gallium-core` depends on `bitcoin`, `bip39`, `unicode-normalization`, `base64`, `thiserror`, `serde` and `zeroize`.

---

## 3. Hardening (`crates/harden`)

`lock_down(role)` runs in each `main` after the command line is parsed, before the app or signer starts (in demo builds the signer calls `allow_loopback_port` before it for `--ledger-emulator`; release builds have neither, see below).

| | macOS | Linux | Windows |
|---|---|---|---|
| **Signer: no network** | Seatbelt profile `SIGNER_PROFILE` (`deny network*`; in demo builds, loopback to one port with `--ledger-emulator`) | seccomp: `socket` only for `AF_UNIX`, other families `EACCES`; `io_uring_setup` refused | not enforced |
| **Signer: no programs** | Seatbelt `deny process-exec* process-fork`; having macOS open one denied too: `lsopen` (LaunchServices, which checks it in the asking process), RunningBoard (which does the launching) and `appleevent-send` (asking another program) | seccomp: `execve`, `execveat` refused | not enforced |
| **`gallium-bluetooth`** | Seatbelt profile `BLUETOOTH_PROFILE`: all denied (network, programs, the user's files) but `system.sb`, the Bluetooth daemon and its preferences, and the privacy daemon; RunningBoard, which `system.sb` allows and which opens applications, denied again, and Apple Events. With its window (`Role::BluetoothWindow`, `WINDOW_RULES`) also the window server, the window manager, the graphics hardware, LaunchServices' registration of applications and reading its own app bundle; still no clipboard | the signer's seccomp filter | not enforced |
| **Debugging** | signer and `gallium-bluetooth`: `PT_DENY_ATTACH`; hardened runtime from the code signature | both: `PR_SET_DUMPABLE` 0 | both: extension points off, no remote or low-label DLLs |
| **Core dumps** | both: `RLIMIT_CORE` 0 | both: `RLIMIT_CORE` 0 | – |

**Demo builds** (cargo feature `demo` of `gallium-gui` and `gallium-signer`, which turns on `gallium-harden/emulator` and `gallium-hw-ledger/emulator`): only they have `--demo`, `--ledger-emulator`, the loopback exception and the Ledger emulator's TCP link. The release scripts (`packaging/build/macos.sh`, `linux.sh`, `windows.sh`) add the feature only with `DEMO=1`; `make dmg` refuses it.

The seccomp filter kills the process on any other architecture and returns `ENOSYS` for x32 calls. The app gets no file or network sandbox. `config_base()` finds the per-user folder from the OS account (`getpwuid_r` on Unix, `SHGetKnownFolderPath` on Windows), not from environment variables. `self_check` tests at run time what holds, for the signer's self-check screen.

---

## 4. App–signer protocol (`crates/pipe`)

- **Frames**: a 4-byte big-endian length, then that many bytes of JSON. Above `MAX_FRAME` (64 MiB: a wallet's save or opening answer with its history cache, some 200k transactions) the frame is rejected. Memory grows only as bytes arrive. A frame must be one complete JSON value of the expected type, unknown fields refused. After any error the stream is abandoned, with no resynchronisation.
- **Gate** (signer side): the first call must be `Hello` with `version == VERSION` (30) and an app name (non-empty, at most `MAX_NAME`, no control characters); call ids must strictly increase; a second `Hello` is refused. A refused call ends the session.
- **Calls**: `Request` (e.g. `ListWallets`, `OpenWallet` with a file name from the list, never a path; `SignPsbt`, which the signer reviews from its own data and signs after hold-to-sign; `ShowAddress`, derived by the signer and refused if not the wallet's). Calls marked *device* wait for the user; the signer takes one at a time and answers others with `ErrorCode::Busy`.
- **Versions** (what each added): 5 seed entry; 6 shares, keys, brain, multisig; 7 `ScanAccounts`; 8 `DeviceAccounts`; 9 `ShowAddress { on_device }`, `OpenWallet { quiet }`; 10 rename, delete; 11 hardware multisig (`DeviceKey`, `key` on sign and show address); 12 slots and key files; 13 `KeyFilePassword`; 14 `ExportKeys` / `KeysExported`; 15 `ShowSettings`; 16 `Switches`, `SetSwitch`; 17 `Event::SwitchesChanged`; 18 `ReadSatscard` / `Satscard`, `SatscardKeys`; 19 `TangemCard`, `TangemCheck` / `TangemChecked`; 20 `EnterSeed { electrum }`, `SeedReady { electrum }`; 21 `NewSeed { electrum }`; 22 `AccountKey { old_mpk }` (an old Electrum seed's master public key, looked up without an xpub); 23 `EnterSeed { hex }` (an old Electrum seed typed as hex digits); 24 `WalletSeed` (an open wallet's seed kept as a multisig key; `SignHeld` and `CreateFromSeed` refuse it, locking or closing the wallet forgets it); 25 `TestSigning` / `SigningTested`; 26 `Request::Radio`, `Reply::Radio`; 27 the radio's `window` and `closed`; 28 `DeviceAccounts { via }` (USB or Bluetooth, for a Trezor only); 29 `ReadAccounts` / `Accounts` (more standard accounts of a kept seed or device); 30 `SeedReady { asks_passphrase }`. App and signer must match.
- **The radio's messages** (`pipe::radio`): `ToRadio` (scan, connect, send, disconnect, off, window) from the signer as `Reply::Radio`, `FromRadio` (status, found, linked, packet, ended, closed, gone) to it as `Request::Radio`, numbered and gated like every call but never answered. They go from pipe thread to pipe thread (`Relay` in the app, `Radio::deliver` in the signer), not through either window's thread. Bounds: frames between app and `gallium-bluetooth` `MAX_RADIO_FRAME` (4 KiB), a packet 1 to `MAX_PACKET` (512) bytes, texts printable ASCII of at most `MAX_TEXT` (120), `MAX_FOUND` (32) devices, 1024 packets waiting for a driver (more end the connection). Scans and connections are numbered by the signer, and reports about any but the last scan and the current connection are dropped, as is everything while Bluetooth is off in Settings.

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

Argon2id parameters are read from the file before anything is authenticated, so files asking for more than `KdfParams::MAX` (2 GiB, 32 passes, 16 lanes) or vaults with more than `MAX_SLOTS` (16) slots are refused unopened (`StoreError::TooCostly`). Files are written to a temporary file, synced and renamed; the previous version is kept as `<file>.bak`, except after a wallet's password is set, changed or removed (`store::save_replacing`) and for key files, which remove it; on Unix they are owner-only. Key files (`.gallium-key`) hold a clear header and a vault.

In `WalletData` an old Electrum seed's keychain is kind `electrum_old`, its master public key (128 hex digits, a point on the curve or the file is refused) in `pubkey`; the signer counts it among a wallet's keys by that key, so a save from the app cannot add or change one. Its secrets in the vault are the words, the type `old` and the stretched key as an uncompressed WIF (`SecretsData::old`), refused unless the three go together and without a BIP32 master.

Restoring wallet data refuses a gap limit above `MAX_GAP_LIMIT` (1 000) or more than `MAX_DERIVED` (1 000 000) addresses on one chain of an account or multisig (`core::persist`), and `Wallet::derive_to` never derives past `MAX_DERIVED`, so a wallet does not save what it would refuse to open.

### Secrets in memory (`crates/core/src/secrets.rs`)
An open wallet holds only public data. Between uses its secrets, and those the wizard keeps (`HeldSeed`, `Sealed` in `crates/signer/src/wallets.rs`), are encrypted with a random key for the session (`gallium_store::SessionVault`), which is in the same memory. `Secrets` exist while an operation needs them and are wiped on drop (`Xpriv`s by `non_secure_erase` and a zeroized chain code, an old Electrum seed's stretched key by `non_secure_erase`; `SecretsData` strings zeroed); keys derived from the password are `Zeroizing`. Private keys are derived with `derive_key` (the result wiped when dropped) and masters made with `master_key`; both, and reading or writing the saved form (`from_data`, `to_data`), then clear the 32 KiB of stack below them (`scrub_stack`), where the libraries leave copies. `Secrets` hold their extended keys on the heap (`Box`), so returning them does not leave a copy on each caller's stack. Both processes allocate through `gallium_harden::Wiping` (`crates/harden/src/wipe.rs`), which zeroes every block when it is freed or moved, so copies that Rust libraries (base58, serde, the GUI toolkit's strings) leave on the heap end with their release. Not covered: memory of C code and the OS's own libraries, copies elsewhere on the stack, swap, and what is still in use.

---

## 6. Chain (`crates/chain`, in the app)

1. **Transport**: TLS with `rustls` and `webpki-roots`; optional SOCKS5 proxy (e.g. Tor at `127.0.0.1:9050`). A certificate that fails the CA check (`net::Verifier`) is read with `x509-cert` (`certs::CertInfo::read`: subject and issuer with control characters replaced and cut, validity dates, SHA-256) and judged by the one `CertStore` every `Target` of the app carries: accepted if the user trusted it (and it is in date, unless trusted while expired), refused if rejected, else kept in the store's `pending` list and the handshake fails (`ConnError::Undecided`). A client refused for its certificate does not reconnect until a decision changes (the store's `generation`). The app shows pending certificates and writes decisions to the store, lasting ones also to `settings.json` (`Settings::certs`, with the certificate's DER as hex). `certs::details` reads a whole certificate for the viewer with the same taming (control characters replaced; keys cut at 256, values at 1024 characters, lists at 64 items); `certs::pem` writes it as PEM; `CertInfo` keeps the DER only up to 64 KiB.
2. **SPV**: `spv::checkpoint(chain)` gives mainnet a checkpoint (every 2016th block hash up to a height C, and the header at C); headers after C must extend it under the consensus rules (links, proof of work, difficulty), headers before C must link to a listed hash. Other networks have no checkpoint.
3. **Merkle proofs**: a confirmation counts when the transaction's merkle branch leads to the checked header's root; otherwise the transaction is reported as `TxStatus::Mempool`. A branch that fails twice against the same checked header (once could be a reorg the headers have not caught up with) is sent once as `ChainEvent::BadProof`, which the wallet turns into a security alert naming the server; the server stays connected.
4. **Servers** (`chain::multi`): one server, *Split* (each address asked of one server) or *Compare*. Decoy addresses are built but the app sets `decoys_per_address: 0`.
5. **Other HTTPS** (`chain::https`): one `GET` (direct, or through the SOCKS5 proxy with its own isolation login), the certificate checked against `webpki-roots` only (no certificate the user trusted by hand), the reply at most 64 KiB and read strictly (status 100 to 599, `Content-Length`, chunks or to the end). Used only for the Tangem genuineness check, which the user starts: `GET https://api.tangem.org/card` (`gallium_pipe::TANGEM_HOST`, `TANGEM_PATH`) with the card's id and public key as headers. The app relays the reply to the signer unchecked; the signer checks it (`gallium_hw_tangem::genuine`).

---

## 7. Hardware wallets and QR (in the signer)

- **Trezor (`crates/hw-trezor`)**: Model One, Model T, Safe 3 and Safe 5 over protocol v1; the Safe 7 over THP only (USB, or on macOS Bluetooth through `gallium_hw::radio`, §1; `air::find` picks the way, and uses Bluetooth only once it is chosen, on the signer or in the app's wizard (`Ui::via`: then no other way is used), or for a Trezor it was used with before): Noise XX (X25519, AES-GCM, SHA-256) via `trezor-thp`, paired once with a 6-digit code typed on the signer and checked with CPace. The Model One's PIN goes through the signer's blank grid and its passphrase is typed on the signer; the others take both on the device. Each call names the wallet it is for (`Ui::wallet`, a master fingerprint); the driver keeps one session per wallet in memory (`client::Kept`) and checks that a new one opened that wallet. `Request::CloseWallet` has it forget those no open wallet uses (`Driver::forget`). Pairing in `<config>/Gallium/signer/trezor.json`.
- **BitBox02 (`crates/hw-bitbox`)**: through `bitbox-api` over `gallium-usb`, Noise channel; pairing (channel key, paired devices) in `<config>/Gallium/signer/bitbox02.json`.
- **Ledger (`crates/hw-ledger`)**: Nano S Plus, Nano X, Stax, Flex, Bitcoin app 2.x, through `ledger_bitcoin_client`; single-key accounts use the app's default wallet policies (not registered); a PSBT is signed account by account and every signature is checked against it.
- **TAPSIGNER and SATSCARD (`crates/hw-cktap`, `crates/nfc`)**: the Tap protocol from Coinkite's `protocol.md`, no vendor library. `crates/nfc` declares the PC/SC calls itself (`sys.rs`: 32-bit `DWORD`s and packed structs on macOS, `unsigned long` on pcsc-lite). On macOS it first checks whether the process is sandboxed (`sandbox_check`) and, if so, whether its signature grants `com.apple.security.smartcard` (`SecTaskCopyValueForEntitlement`); without it no PC/SC call is made, because the smart card service turns such a process away and Apple's PCSC framework then crashes it in its own XPC callback after some dozens of calls. One PC/SC context serves the whole run (`SHARED`), dropped only when the service goes away and made again at most every 2 s. A call polls the readers, connects each new card in a PC/SC transaction and keeps the first its driver selects. Card replies are read with limits (`cbor::Map`: one map, definite or indefinite length, at most 4 KiB, three levels, 64 items each, no duplicate keys; values of types never read, such as floats and tags, passed over) and checked before use: certificates to `FACTORY_ROOT`, signatures over our nonces, keys on the curve, a revealed private key against the slot's key. The code goes masked under a per-command ECDH session key and is held `Zeroizing`; revealed keys are `SecretKeyBytes` (zeroized). A TAPSIGNER is a `Driver`; a SATSCARD is read and unsealed through `Request::ReadSatscard` and `Request::SatscardKeys`, its keys held like typed private keys for one sweep.
- **Tangem (`crates/hw-tangem`, `crates/nfc`)**: Tangem's card protocol before COS 8 (firmware 4.0 to before 8.59) from its open-source SDK, no vendor library: TLV in extended-length APDUs (`tlv::Items`: whole reply read strictly, at most 64 KiB and 128 items; a tag may repeat). `card::Session` sends commands in the clear unless the card answers `NeedEncryption` (then a Fast and then a Strong legacy session) or `Session::encrypt` asks for Strong, which the driver and `--tangem` do before sending an owner's access code or passcode: ECDH on secp256k1 with a fresh key, session key SHA-256(secret ‖ PBKDF2-HMAC-SHA256(SHA-256(code), card uid, 50)), each command and reply AES-256-CBC (zero IV, PKCS#7) of length ‖ CRC-A ‖ TLV, a reply that does not decrypt or whose length or CRC is wrong refused (`crypto`). `READ` answers with any access code from firmware 4.33; the first other command checks it. Every reply naming a card id must name the card read; every key is parsed as a point; every signature is low-S and verified against the key it is for. The driver (`Tangem`, a `Driver`) uses the card's first secp256k1 wallet with a chain code, known by its master fingerprint (HASH160 of its key), so cards of one backup set are one wallet; keys are derived on the card, and the key it derives at an input's path must be the one the PSBT names before it signs. Codes are held `Zeroizing`. The genuineness check (`genuine`, `Request::TangemCard` / `TangemCheck`) is optional and run by the user: the signer reads the card, has it sign a fresh challenge with its key (`AttestCardKey`) and keeps what it read; the app fetches Tangem's two signatures; the signer verifies the issuer's key against Tangem's manufacturer key (compiled in, from Tangem's SDK; for firmware 6.21 on only if the card names its maker "TANGEM") and the card's key, as the card sent it, against the issuer's key (ECDSA over SHA-256 on secp256k1). It checks the card on the reader at that moment; the account read that follows is a session of its own.
- **Signing test (`crates/hw`, `proof.rs`)**: `Proof` builds a PSBT from a wallet's own data, spending a made-up coin (its parent spends an outpoint whose txid is the hash of a fixed text) at each account's first address back to its first change address. For devices it runs only on `Request::TestSigning` (`Device::test_signing`): `on_device` calls the `Driver`'s own `sign` or `sign_multisig`, so no driver has test code of its own; QR devices get the same PSBT as codes. `Proof::check` takes only signatures for exactly that transaction and requires one, valid, of the address's key (multisig: of the key tested). The signatures stay on the signer; the app gets `SigningTested` or an error. Keys the signer holds sign it when it makes their wallet (`test_here`).
- **Devices off** (`signer/src/hw.rs`: `is_off`, `check_on`, `set_on`): a device turned off in the signer's Settings gets no driver (`driver` returns none; `wallet_driver`, the wizard's and multisig's device steps and the transaction and message signing paths, QR ones included, refuse it); a driver's code is linked in but never called. The camera has a switch of its own (`hw::FEATURES`): `scan::Live::start`, the only place the signer opens it, refuses when it is off, and Settings does not list cameras then. NFC's switch turns off every NFC device (`hw::is_nfc`: the TAPSIGNER and Tangem) and SATSCARD reads (`hw::satscard`). Bluetooth's switch (shown on macOS) is `Radio::allow`: off ends the connection and `gallium-bluetooth`, and nothing is sent to it or taken from it. "Bluetooth window" (`hw::BLUETOOTH_WINDOW`, macOS) is kept with them but only says whether that window is shown (`Radio::window`), so the app turns it on without a ✓. The app reads the switches (`Request::Switches`) and sets them (`Request::SetSwitch`, ids checked against `hw::switches`): off applies at once; on is a *device* call, done only after the user's ✓ on the signer (`Device::set_switch`). A switch changed in the signer's own Settings sends `Event::SwitchesChanged`, and the app asks `Request::Switches` again. `Request::ShowSettings` opens the signer's Settings window.
- **QR (`crates/hw-qr`, `crates/camera`)**: on macOS the signer reads animated UR codes from the camera with Apple Vision; QR codes are drawn with the `qrcode` crate.

---

## 8. Trust boundaries

1. **App vs. signer**: the signer reviews a PSBT from its own data and signs only after hold-to-sign on its own window (or the hardware wallet's screen). It derives addresses itself, opens wallets by name, never by path, and admits calls only through the `Gate`.
2. **Untrusted inputs**: server answers (headers, transactions, merkle branches), PSBTs, frames from the other process, camera codes, NFC cards' replies and the radio's messages are parsed as hostile (see §4, §6 and the fuzz targets in `TESTS.md`).
3. **Same user, no app sandbox**: both processes run as the same OS user and the app has no file sandbox, so a compromised app can reach the signer's files (`SECURITY.md` S1); the signer's sandbox does not limit its file access (S2), and Windows does not enforce it (S3).

### What the trust model accepts

These hold until the design changes:

- **One server can hide transactions** (`chain::multi`): with one server, or in *Split* mode (each address asked of one server), that server can leave out its addresses' transactions. Only *Compare* with two or more servers prevents it.
- **Servers learn addresses**: every address is subscribed in the clear to some server; decoys are off (`crates/gui/src/app.rs`, `decoys_per_address: 0`). Tor hides the IP address, not the wallet.
- **Test networks have no SPV**: `spv::checkpoint` returns `None` off mainnet, so Testnet4/Signet confirmations are the server's word (the status line says so).
- **Unconfirmed payments are the server's word**: shown as unconfirmed, not spent by automatic selection unless Settings allows it.
- **Notifications leave Gallium** (`crates/gui/src/notify.rs`, off by default): the system shows them, on a locked screen too if set so, and may keep them in its own history (on Linux they pass over the session's D-Bus): that something came in or went out, when, and with "Show amounts" how much.
- **Protection is at rest only**: an unlocked wallet's secrets are in the signer's memory (session-encrypted, `crates/signer/src/vault.rs`); hardware wallets are the only keys never on this computer.
- **The app and `gallium-bluetooth` carry a Bluetooth device's packets**: they can see their timing and the names of devices nearby, and can stop or break a connection. What the packets say is protected only by the driver's own encryption with the device, so only device types that have it belong in the table (`crates/bluetooth/src/table.rs`). The app has no Bluetooth code, but nothing in its own process keeps it from using the radio (§3: it has no sandbox).
- **A TAPSIGNER or a Tangem card signs blind**: neither has a screen and each signs any digest it is given with the right code, so the signer's own review is the only check of what it signs, and its addresses cannot be compared on a device (`gallium_hw_cktap`, `gallium_hw_tangem`, `core::types::has_screen`).
- **A Tangem card is genuine on Tangem's word**: the check ends at Tangem's manufacturer key as compiled in (`genuine::TANGEM_KEY`, copied from Tangem's Android SDK), and it tells Tangem's server the card's id and public key (the app's address too, unless over Tor). Without the check, a Tangem card is used as read.
- **A SATSCARD's unsealed keys pass through this computer**: unsealing hands the slot's private key to the signer, which holds it for the sweep like a typed private key.
