# Gallium — Threat Model & Practical Risk Analysis

**Rule for this file: realistic threat assessment for the current build, evaluated against common user scenarios and grounded directly in the security architecture and issues documented in `SECURITY.md`.**

---

## 1. Security Posture Overview

For typical single-signature and hardware wallet usage under normal operating conditions, Gallium's core security baseline is solid:
- Private keys and seeds are held in memory using `Zeroizing` wrappers and cleared when dropped.
- Wallet storage at rest uses state-of-the-art authenticated encryption (Argon2id at 256 MiB / 3 iterations and XChaCha20-Poly1305).
- The signer independently inspects PSBT inputs and outputs before signing rather than trusting the GUI app, enforcing an explicit user confirmation (hold-to-sign).
- The signer exposes no listening network ports and communicates with the GUI solely over stdin/stdout pipes.

However, several specific user actions, host environments, and network conditions introduce genuine risks where an average user's security expectations are not met by the current code.

---

## 2. Realistic Threat Scenarios

### Threat 1 — Wallet Password Rotation Leaves Old Credentials on Disk
- **Underlying Issue**: `SECURITY.md` S7 (`crates/store/src/lib.rs`, `crates/signer/src/device.rs`).
- **Severity for Average User**: **High**
- **Scenario**: A user suspects their wallet password was compromised, seen by someone, or too weak, and changes it via the app.
- **Reality**: Gallium unconditionally creates or overwrites `<wallet>.gallium.bak` on save. When a password is changed, the existing file is copied to `.bak` before writing the newly encrypted file. The `.bak` file remains on disk encrypted with the **old, compromised password**. If a password is added to an unencrypted wallet, the `.bak` file remains on disk containing the keys in **plain JSON**.
- **Impact**: Anyone with file read access (local malware, backup services like iCloud/Dropbox/Time Machine, or someone accessing an old disk) can decrypt the wallet using the old credentials, rendering password rotation ineffective.

### Threat 2 — Public Network / MITM on Electrum Connections
- **Underlying Issue**: `SECURITY.md` S10, S11 (`crates/chain/src/net.rs`, `crates/gui/src/app.rs`, `crates/chain/src/electrum.rs`).
- **Severity for Average User**: **Medium–High**
- **Scenario**: A user connects Gallium to a custom or public Electrum server while on an untrusted network (e.g. airport/hotel Wi-Fi, malicious ISP).
- **Reality**:
  1. *Silent TOFU Pinning*: On the initial TLS connection to an Electrum server using a self-signed certificate, Gallium accepts and pins the certificate automatically. It does not display the certificate fingerprint, warn the user, or prompt for confirmation.
  2. *Unproven Transactions Demoted to Mempool*: When an Electrum server reports a confirmed transaction but fails the SPV Merkle block header proof, the transaction is not rejected or flagged as fraudulent; it is instead demoted to `TxStatus::Mempool`.
- **Impact**: An active network attacker on the user's first connection can permanently impersonate the Electrum server. While SPV protects mainnet confirmed transactions, a malicious server can fabricate unconfirmed mempool payments and deceive the user into believing payment has been received.

### Threat 3 — Host Compromise & The "Air-Gap" Illusion
- **Underlying Issue**: `SECURITY.md` S1, S2, S3, S4, S5 (`crates/harden/src/lib.rs`, `crates/signer/src/phrase.rs`).
- **Severity for Average User**: **Medium**
- **Scenario**: A user expects that because the signer is split into a separate process from the network app, a compromised app or general malware cannot compromise keys or spoof approvals.
- **Reality**:
  1. *No Filesystem Isolation*: App and signer run under the same OS user account with identical permissions. The network-facing app has direct read/write access to `<config>/Gallium/signer/security-phrase`, wallet files, and key files.
  2. *Security Phrase Spoofing*: The security phrase meant to authenticate the signer screen is stored on disk in plaintext accessible to the app, allowing a compromised app to draw identical approval screens.
  3. *Incomplete Platform Sandboxes*: Windows has no network or process sandbox for the signer. Linux seccomp permits `AF_UNIX` (connecting to user-session D-Bus and abstract sockets) and inherits open file descriptors from the parent.
- **Impact**: Process separation provides defense-in-depth against accidental bugs, but does not prevent an adversary who compromises the network app from reading wallets, key files, or the security phrase.

### Threat 4 — Non-Standard Derivation Paths & Policy Limits Bypass
- **Underlying Issue**: `crates/core/src/device.rs` (`review_by`).
- **Severity for Average User**: **Low** for standard wallets; **Medium** for custom/imported derivation schemes.
- **Scenario**: A user imports accounts or addresses using non-standard or custom derivation paths where an unhardened index `1` appears prior to the address index (e.g. `m/84'/0'/1/0/0` or `m/1/0/0`).
- **Reality**: The signer determines whether an address is change via the substring check `p.contains("/1/")` on the formatted path string `m/{path}`.
- **Impact**: External receive addresses matching this pattern are mistakenly classified as change. The user sees outgoing payments to these addresses categorized as internal change rather than explicit spends, and those amounts bypass the wallet's `max_send` and `max_daily` policy spending limits.

---

## 3. Threat Summary Matrix

| Threat Scenario | Primary Source | Attacker Profile | Practical Impact | Risk Level |
|---|---|---|---|---|
| **Password rotation on an active wallet** | `SECURITY.md` S7 | Local file access, cloud backup, stolen laptop | Old password still decrypts `.bak`; unencrypted wallet leaves plain JSON backup | **High** |
| **Connecting over public Wi-Fi** | `SECURITY.md` S10, S11 | Man-in-the-middle on initial network connection | Silent TLS certificate pinning; phantom unconfirmed mempool payments | **Medium** |
| **Compromised network GUI process** | `SECURITY.md` S1, S2, S3, S4 | Remote exploit of app network parsing or dependencies | Can read security phrase, wallet files, and plaintext key files directly from disk | **Medium** |
| **Malware on host OS (same user)** | `SECURITY.md` S1, S3 | Local malware or script running under user account | Can read wallet files, intercept clipboard, or bypass unenforced sandboxes | **Medium** |
| **Standard day-to-day transaction signing** | Core architecture | Remote network attacker | Core signing, PSBT parsing, and private key isolation are secure | **Low** |
| **Hardware wallet signing** | `gallium-hw` | Host compromise / malware | Keys never touch the host; verified on hardware screen | **Low** |
