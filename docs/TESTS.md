# Gallium — Test suites, coverage and gaps

**Rule for this file: it states only facts found in the source code, Cargo manifests, the Makefile, and build scripts.** No test results reported by people, no plans. When tests are added, modified, or removed, or when what is covered changes, update this file in the same commit.

Real-hardware runs reported by people are in `HARDWARE.md`.

---

## 1. Automated Unit & Integration Tests (`make check` / `cargo test`)

Total tests in the workspace: **159** (157 active, 2 ignored due to external network dependency).

| Crate | Tests | Pass | Ignored | Covered Invariants |
|---|---|---|---|---|
| `crates/core` | 47 | 47 | 0 | Spending & fee policy limits, 24h rate limiting, mixing prevention, sweep of compressed/uncompressed keys, setup files and BSMS roundtrip, address freezing, PSBT draft roundtrip, rejection of forged spends, echo validation for private keys, descriptors, compartment enforcement, hardware review roundtrips, server drop resilience, message signing, cancel payback, CPFP/RBF replacements, watched addresses, SLIP-132 prefixes, multisig partial signatures, snapshot serialization. |
| `crates/signer` | 27 | 27 | 0 | Settings amounts and dates, device review excluding own receive addresses from change, entropy collection from OS and user events, SLIP-39 wordlist and threshold reference vectors, approval order, seed entry completion and decoys, PSBT multi-part QR display, security phrase lifecycle, encrypted/watch-only/multisig wallet operations, seed immutability on update, vault v1 migration and resealing, keyfile unlock. |
| `crates/chain` | 21 | 21 | 0 | Electrum protocol script hashes, lookups and unspent tracking; decoy address generation and segregation; SPV checkpoints and header validation; Block 170 Merkle proof verification; SOCKS5 proxy parsing and TLS transport; TOFU pinning of self-signed TLS certificates; rejection of forged headers and demotion of unproven transactions; demo chain simulation and multi-wallet state consistency. |
| `crates/hw-trezor` | 19 | 19 | 0 | Bitcoin transaction inputs/outputs/paths, OP_RETURN payloads, txid byte ordering, SLIP-132 key conversion, device failure handling, CPACE 6-digit PIN handshake, Elligator2 curve point mapping, protobuf message packing/unpacking, v1 wire protocol framing and length limits. |
| `crates/pipe` | 15 | 15 | 0 | IPC gate handshake (`Hello`), protocol version and app name verification, rejection of re-handshakes and outdated session IDs, frame length validation, rejection of truncated or oversized messages, wire format stability, session teardown on garbage or rule-breaking calls, clean close handling. |
| `crates/gui` | 14 | 12 | 2 | Balance history step chart generation, bounded rendering of large transaction histories, address and account lookup, Slint list models selection, currency formatting, pasted transaction parsing. *Ignored:* `lookup::tests::real_server`, `settings::tests::default_servers_answer` (require live network). |
| `crates/store` | 6 | 6 | 0 | File name generation, plain and encrypted JSON roundtrips, corrupted ciphertext rejection, vault v1 compatibility, multi-slot vault unlocking, keyfile structure. |
| `crates/hw-qr` | 5 | 5 | 0 | BC-UR 2.0 multi-part encoding/decoding, PSBT roundtrip through UR parts, ColdCard-style JSON parsing, Envoy account exports, `crypto-account` format. |
| `crates/hw-ledger` | 4 | 4 | 0 | APDU framing roundtrip, status code splitting, out-of-order report rejection, standard account derivation. |
| `crates/hw` | 3 | 3 | 0 | Standard BIP-44/49/84/86 derivation paths, single-key hardware review, multisig signature verification. |
| `crates/hw-bitbox` | 2 | 2 | 0 | Supported script and address types, pairing key file serialization roundtrip. |
| `crates/harden` | 2 | 2 | 0 | Config directory resolution from OS account, self-check reporting when sandboxing is disabled. |
| `crates/camera` | 1 | 1 | 0 | macOS Apple Vision barcode detector reading a UR code. |
| `crates/usb` | 0 | 0 | 0 | None. |

---

## 2. Hardware Simulators & Emulators

Simulators run in Docker containers via packaging scripts:

| Target | Command | Simulator / Environment | What is verified |
|---|---|---|---|
| **BitBox02** | `make sim` (`packaging/build/bitbox-sim.sh`) | Official BitBox02 Linux simulator v9.29.0 (Docker `debian:bookworm-slim`, fixed test seed) | BitBox02 driver handshake, pairing, account derivation, address display, and transaction signing against official firmware. |
| **Trezor** | `make trezor-sim` (`packaging/build/trezor-sim.sh`) | Official Trezor emulators: T1B1 (v1.15.0), T2T1 (v2.13.2), T3B1, T3T1, T3W1, plus Tropic Square TVL secure element for Trezor Safe 7 | Trezor v1 protocol, v2 protobuf framing, CPACE pairing, passphrases, account derivation, address verification, and transaction signing. |
| **Ledger** | `make ledger-sim` (`packaging/build/ledger.sh sim`) | Ledger Speculos emulator running Bitcoin App v2.4.2 (Nano S Plus) built from source tag | Ledger APDU protocol framing, link transport, Merkleized PSBT inspection, account registration, and signature generation. |
| **Ledger Demo** | `make ledger-emulator` (`packaging/build/ledger.sh emulator`) | Speculos APDU bridge on port 9999 with web visualizer at `http://127.0.0.1:5000` | End-to-end demo interaction between Gallium GUI and emulated Ledger hardware. |

---

## 3. Continuous Fuzzing (`make fuzz` / `fuzz/`)

Configured via `cargo-fuzz` under `fuzz/`:

| Fuzz Target | Source | Tested Invariant / Input Space |
|---|---|---|
| `pipe_signer` | `fuzz/fuzz_targets/pipe_signer.rs` | Malformed, oversized, or out-of-sequence IPC frames sent to the sandboxed signer. |
| `pipe_app` | `fuzz/fuzz_targets/pipe_app.rs` | Arbitrary frames sent from the signer process back to the GUI app. |
| `psbt` | `fuzz/fuzz_targets/psbt.rs` | Arbitrary byte streams parsed as PSBTs across single-key and 2-of-3 multisig wallets (review, sign, finalize, combine). |
| `ur` | `fuzz/fuzz_targets/ur.rs` | Corrupted BC-UR 2.0 payloads, malformed fountain parts, truncated UR headers. |
| `spv` | `fuzz/fuzz_targets/spv.rs` | Arbitrary byte inputs fed to the SPV parser as 80-byte Bitcoin block headers and Merkle branches. |
| `slip39` | `fuzz/fuzz_targets/slip39.rs` | Random word sequences, invalid checksums, conflicting thresholds, and corrupted Shamir shares. |
| `electrum` | `fuzz/fuzz_targets/electrum.rs` | Whole interactive Electrum sessions against an untrusted, scripted, or lying server injecting arbitrary responses. |
| `electrum_oneshot`| `fuzz/fuzz_targets/electrum_oneshot.rs` | Single raw JSON-RPC responses and notification frames from an Electrum server. |
| `chain_events` | `fuzz/fuzz_targets/chain_events.rs` | Malformed or adversarial transaction arrival, confirmation, and reorganization events. |
| `wallet_data` | `fuzz/fuzz_targets/wallet_data.rs` | Corrupted wallet files, malformed JSON structures, invalid descriptor payloads. |
| `watch_text` | `fuzz/fuzz_targets/watch_text.rs` | Malformed text inputs to the watch-only wallet importer (xpubs, descriptors, addresses). |

Shared seed corpus generation is implemented in `fuzz/src/bin/seed_corpus.rs`.

---

## 4. Test Gaps (What is NOT covered by automated tests)

The following areas have no automated tests in the codebase:

1. **`crates/usb`**: Has **0** tests. Hardware USB discovery, hidapi/nusb enumeration, device filtering, and interface detachment rely entirely on physical hardware or manual execution.
2. **Runtime Sandboxing Enforcement (`crates/harden`)**: Existing tests verify account paths and report flags. There are no automated negative tests confirming that:
   - macOS Seatbelt profile (`SIGNER_PROFILE`) actually blocks socket creation or file execution at OS level.
   - Linux seccomp filters intercept and kill prohibited syscalls.
   - Windows restricted tokens deny restricted privileges.
3. **Camera Frame Buffers & FFI Memory Safety (`crates/camera`)**: Automated tests only cover Apple Vision barcode decoding on a pre-existing sample. There are no unit or mock tests for:
   - Row stride arithmetic and buffer boundary validation under non-standard video dimensions.
   - Behavior when CoreVideo delivers planar formats (BiPlanar YUV) vs non-planar luma.
   - Objective-C delegate callback panic barriers (`did_output` on dispatch queue).
4. **IPC Fault & Crash Recovery (`crates/pipe`)**:
   - No automated tests simulate sudden SIGKILL or unhandled panics of the child process during mid-flight signing.
   - No automated tests simulate broken stdout pipes during large streaming transfers (e.g. multi-output PSBT review).
5. **Slint UI & View Integration (`crates/gui`)**:
   - No end-to-end headless UI tests for user interaction flows (e.g. clicking Send, typing passphrases, switching wallets).
   - Slint callback bindings and visual layout components are verified via headless screenshot rendering (`make shots`), but not asserted programmatically.
6. **Live Network Synchronization**:
   - `lookup::tests::real_server` and `settings::tests::default_servers_answer` are marked `#[ignore]` and omitted from standard test runs.
