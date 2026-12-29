# Gallium — Documentation Post-Analysis (2026-12-20)

> Written by Gemini on 2026-12-20. Follow-up audit evaluating the resolution of discrepancies identified in `docs/audit/old/ANALYSIS-2026-12-20.md` after `PLAN.md` was reorganized and split into `FEATURES.md`, `PLAN.md`, and `TESTED.md`.

---

## 1. Executive Summary

Following the initial audit in `docs/ANALYSIS-2026-12-20.md`, the documentation was refactored into three separate files with distinct boundaries:
- **`docs/FEATURES.md`**: Strictly facts verified in the source code, manifests, and build scripts.
- **`docs/PLAN.md`**: Architectural gaps, paused features, and planned work.
- **`docs/TESTED.md`**: Personal test logs on physical hardware devices.

This post-analysis verifies that all discrepancies, inaccuracies, and ambiguities highlighted in `ANALYSIS-2026-12-20.md` have been fully resolved across the new documentation set.

---

## 2. Boundary & Rule Enforcement

Each document adheres to its governing rule:

1. **`FEATURES.md` (Code Facts Only)**:
   - Contains no forward-looking claims, completion claims ("done"), dates of implementation decisions, or real-device test reports.
   - Accurately details what exists in code, configurations, and build recipes as of December 20, 2026.

2. **`PLAN.md` (Planned & Paused Features)**:
   - Houses all unimplemented features, architectural gaps, and experimental features that are currently disabled or deferred.
   - Distinguishes between completed baseline foundations (e.g., Step 1 vault slots and key files) and planned extensions (e.g., FIDO2, PIV, OpenPGP, Secure Enclave, TPM).

3. **`TESTED.md` (Physical Hardware Test Log)**:
   - Captures physical device execution results with timestamps and operational scopes.
   - Separates real-device execution from automated emulator suites documented in `FEATURES.md`.

---

## 3. Verification of Audit Findings

### 3.1 Pipe Protocol Version Tracking
* **Initial Finding**: `crates/pipe/src/lib.rs` defined `VERSION = 14`. The old `PLAN.md` stopped at version 13, completely missed version 14 (`Request::ExportKeys`, `Response::KeysExported`), and omitted version 9 (`ShowAddress { on_device }`, `OpenWallet { quiet }`).
* **Resolution**:
  * `FEATURES.md` (lines 357, 362–366) documents `pipe::VERSION (now 14)` and details the complete sequence of protocol versions from 5 through 14:
    - Protocol 5: seed entry
    - Protocol 6: shares, keys, brain wallet, multisig
    - Protocol 7: `ScanAccounts`
    - Protocol 8: `DeviceAccounts`
    - Protocol 9: `ShowAddress { on_device }`, `OpenWallet { quiet }`
    - Protocol 10: rename, delete
    - Protocol 11: hardware multisig (`DeviceKey`, `key` on sign and show address)
    - Protocol 12: slots and key files
    - Protocol 13: `KeyFilePassword`
    - Protocol 14: `ExportKeys` / `KeysExported` (also detailed in line 331)
* **Status**: **Fully Resolved**.

---

### 3.2 Storage Architecture (SQLite vs. File-Based Envelopes)
* **Initial Finding**: The old `PLAN.md` repeatedly listed SQLite (`rusqlite`) in its stack, architecture, and milestone summaries. In reality, `rusqlite` was never added as a dependency; storage is implemented via file-based JSON envelopes in `crates/store`.
* **Resolution**:
  * `FEATURES.md` (lines 51, 69, 370–376) correctly states:
    - Stack: *"Storage: one JSON file per wallet (`crates/store`): clear header, body plain or sealed with Argon2id + XChaCha20-Poly1305; no database"*.
    - Architecture: Transaction summaries are computed dynamically in memory on wallet load (line 231).
  * References to SQLite and `rusqlite` have been eliminated.
* **Status**: **Fully Resolved**.

---

### 3.3 Seed Formats: BIP39 / SLIP-39 vs. Electrum Seeds
* **Initial Finding**: The old `PLAN.md` claimed "BIP39/Electrum seeds" in Milestone 1, but Electrum seed parsing and derivation were not implemented.
* **Resolution**:
  * `FEATURES.md` (lines 37, 50, 107–128) lists only BIP39 and SLIP-39 seeds, private keys, and brain-wallet sweep.
  * `PLAN.md` (line 43) classifies Electrum seeds under *"Gaps in what is built: Seeds: Electrum seed format; BIP38 paper wallets; discovery scan of more paths"*.
* **Status**: **Fully Resolved**.

---

### 3.4 Foundation Passport, MicroSD, and QR Device Profiles
* **Initial Finding**: The old `PLAN.md` claimed microSD support and stated that Foundation Passport support "also covers SeedSigner/Keystone/Jade" via device profiles. In code, microSD was unimplemented, `crates/hw-qr/src/lib.rs` defined only `PROFILES = &[&PASSPORT]`, and `core::types::DEVICES` listed only Passport.
* **Resolution**:
  * `FEATURES.md` (lines 434, 442, 451) restricts QR devices to Passport over macOS AVFoundation camera capture, noting explicitly: `hw-qr (BC-UR, one Profile per QR device: only PASSPORT)`.
  * `PLAN.md` moves pending QR hardware capabilities to the plan:
    - Line 65: MicroSD PSBT exchange and Linux/Windows camera drivers.
    - Line 70: Keystone, SeedSigner, and Jade profiles for `hw-qr` and `core::types::DEVICES`.
* **Status**: **Fully Resolved**.

---

### 3.5 Decoy Addresses
* **Initial Finding**: The old `PLAN.md` had contradictory section headings claiming decoy addresses were done, while the text admitted the feature was paused and GUI code explicitly set `decoys_per_address: 0`.
* **Resolution**:
  * `FEATURES.md` (lines 271–283) documents only active multi-server Compare and Split features; it makes no claim of active decoy address generation.
  * `PLAN.md` (lines 11–21) features Decoy Addresses prominently as a paused capability, explaining the operational costs observed in live testing (electrs stalls from `id_from_pos`) and outlining the proposed throttled resumption strategy.
* **Status**: **Fully Resolved**.

---

### 3.6 SPV Checkpoints on Test Networks
* **Initial Finding**: Only mainnet had a validated checkpoint (`crates/chain/src/checkpoints/mainnet.bin`); Testnet4 and Signet checkpoints were absent.
* **Resolution**:
  * `FEATURES.md` (lines 38–39, 246, 251) explicitly bounds SPV verification to mainnet and documents that test networks rely on server-reported confirmation data.
  * `PLAN.md` (lines 22–23) lists periodic mainnet checkpoint refreshes and Testnet4/Signet checkpoints as open development tasks.
* **Status**: **Fully Resolved**.

---

### 3.7 Key Storage Backends and Vault Slots
* **Initial Finding**: The old `PLAN.md` described hardware token slots (FIDO2 `hmac-secret`, OpenPGP, PIV, Secure Enclave, TPM 2.0) under "Step 1 done". Code inspection confirmed only `Factor::Password` was implemented in `crates/store/src/vault.rs`.
* **Resolution**:
  * `FEATURES.md` (lines 372–376) clarifies: *"Only the password factor exists (Argon2id, own salt)"*.
  * `PLAN.md` (lines 81–113) documents the completed baseline (Step 1: password slots and `.gallium-key` files) and details all additional hardware unlock factors as planned future work.
* **Status**: **Fully Resolved**.

---

### 3.8 Hardware Wallet Testing Matrix: Emulators vs. Physical Hardware
* **Initial Finding**: The old `PLAN.md` conflated emulator/simulator test coverage with physical hardware testing. Physical device signing was untested for Passport, BitBox02, Ledger, Trezor Safe 7, and all hardware multisig transactions.
* **Resolution**:
  * `FEATURES.md` (lines 440–446, 563–564) documents only code-resident emulator test suites:
    - Foundation Passport: `none`
    - BitBox02: `make sim` (`bitbox02` firmware simulator in Docker)
    - Trezor (M1, T, Safe 3, Safe 5, Safe 7): `make trezor-sim`
    - Ledger (Nano S+, X, Stax, Flex): `make ledger-sim` (Speculos in Docker)
  * `TESTED.md` documents personal physical hardware test results:
    - **2026-12-19**: Trezor Model One, Model T, Safe 3, Safe 5 (single-sig: read accounts, sign, show address, sign messages).
    - **By 2026-12-20**: BitBox02 (single-sig: complete flow verified).
    - **By 2026-12-20**: Foundation Passport (account import via Mac camera from Envoy/Sparrow, Verify Address, signing, messages).
    - **By 2026-12-20**: Trezor and BitBox02 hardware multisig (creation via Multisig vault, signing).
    - **Untested physical devices explicitly documented**: Ledger (single-sig & multisig), Trezor Safe 7 (physical USB disabled by user).
  * `PLAN.md` (lines 62–63) references `TESTED.md` and maintains pending physical runs for Ledger and Safe 7.
* **Status**: **Fully Resolved**.

---

## 4. Summary Matrix of Audit Resolutions

| Area of Discrepancy | Previous State (`PLAN.md`) | Post-Split State (`FEATURES.md`, `PLAN.md`, `TESTED.md`) | Verification Assessment |
|---|---|---|---|
| **Pipe Protocol Version** | Stopped at 13; missed 9 & 14 | Complete history 5–14 in `FEATURES.md` | **Accurate** |
| **Storage Engine** | Claimed encrypted SQLite (`rusqlite`) | File-based JSON envelopes in `FEATURES.md` | **Accurate** |
| **Electrum Seeds** | Claimed complete in Milestone 1 | Excluded from `FEATURES.md`; in `PLAN.md` | **Accurate** |
| **QR Profiles / MicroSD** | Claimed microSD & 4 device profiles | Passport-only in `FEATURES.md`; others in `PLAN.md` | **Accurate** |
| **Decoy Addresses** | Claimed done in headers; paused in text | Omitted from active features; in `PLAN.md` | **Accurate** |
| **SPV Verification** | Broadly claimed; open status obscured | Mainnet-only in `FEATURES.md`; testnets in `PLAN.md` | **Accurate** |
| **Vault Factor Slots** | Token slots described under "Step 1 done" | Password-only in `FEATURES.md`; tokens in `PLAN.md` | **Accurate** |
| **HW Testing Status** | Conflated emulators & real hardware | Emulators in `FEATURES.md`; real runs in `TESTED.md` | **Accurate** |

---

## 5. Conclusion

The split of `docs/PLAN.md` into `docs/FEATURES.md`, `docs/PLAN.md`, and `docs/TESTED.md` has successfully eliminated the architectural discrepancies, inaccurate versioning claims, and testing ambiguities documented in `docs/ANALYSIS-2026-12-20.md`. The repository documentation now provides an honest, verifiable, and well-segregated account of Gallium's codebase, planned roadmap, and physical hardware validation.
