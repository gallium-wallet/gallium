# Gallium — Independent source and build review

**Repository:** `gallium`  
**Branch:** `main`  
**Commit:** `e2ffde5c266dd37fcfeb2f7441a357bad93571c3`  
**Review date:** 2026-12-26  
**Method:** Read-only static source inspection  
**Repository changes during inspection:** None

I inspected the implementation directly, without relying on the project's security documentation or previous audit reports.

**I verified several substantial security controls in the implementation. I cannot certify the absence of deliberate malicious code or conduct an unrestricted backdoor-discovery audit.** The following is a source-based defensive assessment of the controls I could verify.

## 1. Review coverage

| Area | Review status |
|---|---|
| Seed generation and randomness | Inspected |
| Private-key storage and encryption | Inspected |
| Transaction authorization | Inspected |
| Recipient and change verification | Inspected |
| Transaction signing and signature handling | Inspected |
| Transaction broadcasting | Inspected |
| Signer process separation | Inspected independently |
| Operating-system hardening | Inspected independently |
| Rust workspace build scripts | All three inspected |
| Release and packaging scripts | Inspected independently |
| Dependency provenance | Lockfile and manifest inspection |
| Third-party dependency implementations | Not comprehensively reviewed |
| Hardware wallet implementations | Not comprehensively reviewed |
| Compiled release binaries | Not examined |
| Runtime behavior | Not tested |
| Absence of deliberate backdoors | Unverified |

## 2. Protection of funds

### 2.1. Seed generation

**Source:**

- `crates/signer/src/entropy.rs:119–133`
- `crates/signer/src/device.rs:2020–2038`

The inspected seed-generation implementation:

- Obtains 32 bytes of operating-system randomness through `getrandom::fill`.
- Combines that randomness with the user-generated entropy pool.
- Hashes the combined input using SHA-256 with a domain-separation tag.
- Propagates operating-system randomness failures.
- Passes the resulting entropy to the BIP39 or Electrum seed-generation implementation.

The BIP39 generation path uses `bip39::Mnemonic::from_entropy`.

**Assessment:** The inspected generation path incorporates fresh operating-system randomness and supplementary user entropy.

### 2.2. Private-key encryption

**Source:**

- `crates/store/src/lib.rs:144–198`
- `crates/store/src/vault.rs:22–61`
- `crates/store/src/vault.rs:101–117`
- `crates/store/src/vault.rs:139–148`

I verified the following directly in the implementation:

| Property | Implementation |
|---|---|
| Password-based key derivation | Argon2id |
| Derived key size | 256 bits |
| Vault key generation | Operating-system randomness |
| Authenticated encryption | XChaCha20-Poly1305 |
| Nonce size | 192 bits |
| Password protection | Encrypted vault-key slots |
| Secret buffer handling | `Zeroizing` wrappers |
| Authentication context | Additional authenticated data |

The implementation also contains a compile-time assertion requiring the `STRONG` key-derivation configuration to retain at least 256 MiB of memory and three iterations.

**Assessment:** The inspected vault implementation uses established cryptographic libraries and authenticated encryption.

### 2.3. Transaction authorization

**Source:**

- `crates/signer/src/device.rs:5455–5511`
- `crates/signer/src/device.rs:855–860`
- `crates/signer/src/device.rs:989–1000`
- `crates/signer/src/device.rs:6982–7177`
- `crates/signer/ui/signer.slint:1161–1183`

I traced the ordinary local-wallet transaction-signing path.

The sequence implemented there is:

1. Receive the partially signed Bitcoin transaction (PSBT).
2. Construct the signer's transaction review.
3. Evaluate the wallet's signing policy.
4. Display refusal information when policy violations exist.
5. Otherwise, display transaction review pages.
6. Await confirmation.
7. Obtain signing secrets.
8. Sign the reviewed PSBT.
9. Construct and record an approval.
10. Return the signed PSBT following the wallet save operation.

The signing callback captures the PSBT that was passed into the review operation.

The review interface constructs pages containing recipient addresses, amounts, change information, fees and the final confirmation action.

**Assessment:** The inspected local signing flow implements an explicit review and confirmation sequence.

### 2.4. Change-address verification

**Source:**

- `crates/core/src/sign.rs:58–83`
- `crates/gui/src/app.rs:4032–4042`
- `crates/gui/src/app.rs:4067–4081`
- `crates/core/src/device.rs:668–697`
- `crates/signer/src/device.rs:6651–6659`

The wallet rederives change destinations and compares their scripts against both the draft transaction and the wallet's stored address information.

The signer additionally performs its own ownership classification, including multisignature policies, and checks recognized outputs against its restored wallet.

The signer also constructs a warning for change addresses sufficiently distant from previously used addresses.

**Assessment:** I verified multiple checks concerning the ownership and classification of change outputs.

### 2.5. Transaction integrity

**Source:**

- `crates/core/src/device.rs:449–487`
- `crates/core/src/device.rs:577–705`
- `crates/core/src/device.rs:708–719`
- `crates/core/src/device.rs:1059–1109`
- `crates/core/src/sign.rs:88–100`

The inspected transaction-handling code implements:

- Parent transaction ID comparisons.
- Consistency checks between supplied previous-output representations.
- Input-value accounting.
- Checked fee subtraction.
- Transaction amount validation.
- Signature-hash restrictions.
- Comparison of unsigned transactions when merging PSBTs.
- Comparison of the returned transaction against the original draft.
- Partial-signature verification during the relevant finalization operations.

The permitted signature-hash modes in `check_sighash` are:

| Input type | Accepted modes |
|---|---|
| ECDSA | `ALL` |
| Taproot | `DEFAULT`, `ALL` |

**Assessment:** These controls maintain the relationship between the transaction being reviewed, signed and returned through the inspected paths.

### 2.6. Signing policy

**Source:** `crates/core/src/policy.rs:43–53,186–239`

The default policy is explicitly defined in code.

| Setting | Default |
|---|---:|
| Refuse mixing compartments | Enabled |
| Maximum individual payment | Unlimited |
| Maximum daily payments | Unlimited |
| Maximum fee rate | 500 sat/vB |
| Maximum fee percentage | 10% |

The policy evaluation includes individual spending limits, rolling daily spending limits, compartment separation and fee checks.

The individual and daily spending limits are optional controls. Their zero-valued defaults disable those limits.

### 2.7. Approval recording

**Source:**

- `crates/signer/src/device.rs:644–684`
- `crates/signer/src/device.rs:1053–1074`
- `crates/signer/src/device.rs:6684–6699`

The inspected approval path places the successful signing response inside a wallet-save job.

The writer returns the successful response when saving succeeds. A failed save produces an error response.

**Assessment:** The inspected local signing path couples the delivery of its successful response to saving the approval record.

### 2.8. Broadcasting

**Source:**

- `crates/gui/src/app.rs:3907–3921`
- `crates/gui/src/app.rs:4140–4152`
- `crates/gui/src/sending.rs:32–66`
- `crates/chain/src/electrum.rs:1298–1310`

The inspected broadcast path obtains the signed transaction from the review state and passes it to the chain client.

The Electrum implementation serializes that transaction, invokes `blockchain.transaction.broadcast`, calculates the transaction ID locally and checks the successful server response against that ID.

**Assessment:** The inspected path preserves the signed transaction through serialization and checks the returned transaction identifier.

## 3. Protection of the signer and machine

A separate Gemini 3.8 Flash review examined signer startup and operating-system hardening directly from the implementation.

### 3.1. Process separation

**Source:**

- `crates/gui/src/signer.rs:253`
- `crates/pipe/src/lib.rs:1120–1130`
- `crates/harden/src/spawn.rs:48–71,209–277`

The GUI launches the signer as a separate executable, communicating through pipes.

On macOS, the implementation uses `posix_spawn` with explicit file-descriptor configuration. Other inspected platforms use Rust's process-spawning facilities with piped standard input and output.

### 3.2. Signer startup

**Source:** `crates/signer/src/main.rs:880–915`

The signer's normal IPC startup sequence invokes `lock_down()` before starting `pipe::run()`.

The implementation also derives its configuration directory from operating-system account information.

### 3.3. Operating-system hardening

| Protection | macOS | Linux | Windows |
|---|---|---|---|
| Separate signer process | Yes | Yes | Yes |
| Wiping allocator | Yes | Yes | Yes |
| Core-dump restriction | Implemented | Implemented | — |
| Seatbelt profile | Implemented | — | — |
| Seccomp filter | — | Implemented | — |
| Process mitigation policies | — | — | Implemented |
| Debugging restrictions | Implemented | Implemented | — |

A dash means this particular mechanism was not established for that platform in this review.

**Sources:**

- `crates/harden/src/lib.rs:136–163`
- `crates/harden/src/macos.rs:13–22,156–188`
- `crates/harden/src/linux.rs:73–134`
- `crates/harden/src/windows.rs:57–65`
- `crates/harden/src/unix.rs:10–21`

The macOS signer profile contains explicit restrictions on networking, executing programs, forking and sending Apple events.

The Linux implementation installs a seccomp filter containing executable-launch and socket restrictions.

The Windows implementation applies process image-loading and extension-point mitigation policies.

These mechanisms provide different protections across operating systems. Their runtime effectiveness was not tested.

### 3.4. Memory handling

**Source:**

- `crates/signer/src/main.rs:39–40`
- `crates/harden/src/wipe.rs:39–50`

The signer registers a custom global allocator that overwrites allocated memory before deallocation, with a compiler barrier.

This supplements the explicit zeroizing wrappers used by the storage and entropy implementations.

## 4. Build system and supply chain

A separate Gemini 4 Argon review examined the production build and release scripts.

### 4.1. Workspace Rust build scripts

I inspected the complete contents of all three workspace `build.rs` files.

| File | Lines | Observed purpose |
|---|---:|---|
| `crates/gui/build.rs` | 18 | Configure and compile the Slint GUI |
| `crates/signer/build.rs` | 11 | Configure and compile the signer UI |
| `crates/bluetooth/build.rs` | 7 | Compile the macOS Bluetooth UI |

Their direct operations consist of reading build configuration, selecting UI configuration and invoking Slint compilation.

This observation covers the workspace scripts themselves. Slint's compiler and its transitive dependencies have their own implementations.

### 4.2. Cargo dependency provenance

I independently counted the package records in the root `Cargo.lock`.

| Category | Count |
|---|---:|
| Total package records | 725 |
| Registry-sourced packages | 706 |
| Registry records with 64-character hexadecimal checksums | 706 |
| Git-sourced package records | 0 |
| Local Gallium packages | 18 |
| Local vendored packages | 1 |

All 706 registry source entries point to the crates.io registry.

The local vendored package is `trezor-thp`, referenced by `crates/hw-trezor/Cargo.toml:22`.

Cargo checksums establish a mechanism for checking downloaded package contents against the lockfile. They do not establish the trustworthiness of those packages' implementations.

### 4.3. Build environment

**Sources:**

- `Dockerfile`
- `rust-toolchain.toml`
- `packaging/build/common.sh`
- `packaging/build/in-docker.sh`

The production build environment includes:

- A Docker base image pinned by SHA-256 digest.
- Rust toolchain version `1.100.1`.
- Explicit cross-compilation targets.
- Containerized compilation.
- Dedicated Docker volumes for build caches and compilation outputs.
- Locked Cargo dependency resolution.

The primary platform build scripts use `--release --locked`.

### 4.4. Platform packaging

| Platform | Source | Observed controls |
|---|---|---|
| macOS | `packaging/build/macos.sh` | Separate application and helper bundles, manifest generation |
| Linux | `packaging/build/linux.sh` | Locked compilation, SHA-256 manifests |
| Windows | `packaging/build/windows.sh` | Locked compilation, PE timestamp normalization, SHA-256 manifests |

The macOS signing script additionally implements hardened-runtime signing, bundle verification, optional notarization and helper self-checks.

Relevant source: `packaging/build/sign-macos.sh:20–38`.

### 4.5. Reproducibility

**Source:**

- `packaging/build/repro.pl`
- `packaging/build/repro-check.sh:9–35`
- `packaging/build/verify.sh:21–46`

The repository contains mechanisms to:

- Normalize selected executable metadata.
- Generate signature-independent macOS content manifests.
- Export two source trees from the same Git commit.
- Compile using separate build target volumes.
- Compare generated manifests.
- Compare a packaged macOS application against a reference build.

**Assessment:** Reproducibility and release-comparison mechanisms are implemented.

I did not execute them, so successful reproducibility for this commit remains unverified.

## 5. Independent model participation

Three models participated in this review:

| Model | Scope |
|---|---|
| GPT-6.3 Astra | Seed generation, storage, transaction authorization, signing, broadcasting, dependency records and workspace build scripts |
| Gemini 4 Argon | Independent production build and release provenance review |
| Gemini 3.8 Flash | Independent signer startup, process separation and operating-system hardening review |

Claude Opus was unavailable through the configured model providers.

The Gemini reviews were scoped to their respective controls. Each model covered a portion of the repository. Neither Gemini review was tasked with searching for backdoors or vulnerabilities.

I did not use the existing Gemini audit document as input.

## 6. What remains unverified

The following conclusions would require substantially more evidence than this review provides:

- That every production execution path behaves as intended.
- That every hardware-wallet integration preserves the intended transaction.
- That every third-party dependency is trustworthy.
- That vendored code corresponds exactly to its upstream source.
- That all build tools and compiler inputs are trustworthy.
- That every distributed executable corresponds to the reviewed source.
- That operating-system protections are effective under actual deployment conditions.
- That the entire program contains no deliberately malicious behavior.

The repository contains **132 tracked Rust source files under `crates/`**, in addition to UI definitions, packaging code, vendored sources and external dependencies. This review covered selected controls. It did not examine every file line by line.

## 7. Overall assessment

Gallium implements substantial defensive engineering in the areas examined. The strongest directly verified properties are:

- Separation of the signer from the main application.
- Operating-system-backed seed randomness.
- Authenticated encryption of stored secrets.
- Independent signer-side transaction review.
- Change-address rederivation.
- Transaction identity checks across signing operations.
- Explicit signing policy enforcement.
- Locked production dependency resolution.
- Reproducible-build verification machinery.

These are meaningful properties supported by source code.

**My conclusion is that the reviewed implementation contains substantial, identifiable safeguards. I cannot give Gallium a clean bill of health regarding deliberate backdoors, or recommend entrusting significant funds to it solely on the strength of this review.**

---

**Repository integrity during inspection:** No files were created, edited, deleted, staged or committed during the source review. No project build scripts, application binaries or tests were executed. The pre-existing untracked `docs/X-Audit-Gemini-3.8-20261226.md` remained untouched. Git status was unchanged at the end of the review. This report was saved afterward at the author's request.
