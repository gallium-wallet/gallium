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
- **Severity for Average User**: **Medium** (self-signed servers), **Low** (CA-signed)
- **Scenario**: A user connects Gallium to a custom or public Electrum server while on an untrusted network (e.g. airport/hotel Wi-Fi, malicious ISP).
- **Reality**:
  1. *Silent TOFU Pinning*: On the initial TLS connection to an Electrum server using a self-signed certificate, Gallium accepts and pins the certificate automatically. It does not display the certificate fingerprint, warn the user, or prompt for confirmation.
  2. *Unproven Transactions Demoted to Mempool*: When an Electrum server reports a confirmed transaction but fails the SPV Merkle block header proof, the transaction is not rejected or flagged as fraudulent; it is instead demoted to `TxStatus::Mempool`.
- **Impact**: Only servers with self-signed certificates are affected; CA-signed ones are checked normally. An active network attacker on the user's first connection to such a server is pinned in its place for good, and so gains the powers of a malicious server, no more: on mainnet, confirmations still need a merkle proof against checked headers, so fake *confirmed* payments are not possible. Any server, honest-looking or not, can show fake *unconfirmed* payments; they are marked unconfirmed and not spent by automatic coin selection. Severity: Medium for self-signed servers, Low otherwise.

### Threat 3 — Host Compromise & The "Air-Gap" Illusion
- **Underlying Issue**: `SECURITY.md` S1, S2, S3, S4, S5 (`crates/harden/src/lib.rs`, `crates/signer/src/phrase.rs`, `crates/store/src/lib.rs`).
- **Severity for Average User**: **High** for password-less wallets, **Medium** otherwise
- **Scenario**: A user expects that because the signer is split into a separate process from the network app, a compromised app or general malware cannot compromise keys or spoof approvals.
- **Reality**:
  1. *No Filesystem Isolation*: App and signer run under the same OS user account with identical permissions. The network-facing app has direct read/write access to `<config>/Gallium/signer/security-phrase`, wallet files, and key files.
  2. *Security Phrase Spoofing*: The security phrase meant to authenticate the signer screen is stored on disk in plaintext accessible to the app, allowing a compromised app to draw identical approval screens.
  3. *Password-less wallets*: a wallet created without a password keeps its keys in plain JSON, readable by the app and by any program running as the user.
  4. *Rollback*: the app can replace an encrypted wallet with an older copy, restoring an older policy and approval log (which resets the 24-hour spending limit).
  5. *Incomplete Platform Sandboxes*: on every platform, including macOS, the signer may write files the system later runs outside its sandbox (S2). Windows has no network or process sandbox for the signer. Linux seccomp permits `AF_UNIX` (connecting to user-session D-Bus and abstract sockets) and the signer inherits stray descriptors from the parent.
- **Impact**: Process separation provides defense-in-depth against accidental bugs, but does not prevent an adversary who compromises the network app from taking the keys of password-less wallets, copying encrypted wallets and key files for offline guessing, rolling back policies, or reading the security phrase. This holds on macOS as much as on Linux and Windows.

### Threat 4 — A Crafted Wallet or Key File Freezes Gallium
- **Underlying Issue**: `SECURITY.md` S8, S12 (`crates/store/src/lib.rs`, `crates/store/src/vault.rs`, `crates/core/src/persist.rs`).
- **Severity for Average User**: **Low**
- **Scenario**: A user opens a wallet or key file that someone else made or changed, for example one handed over on a drive, or one rewritten by a program running as the user.
- **Reality**: The Argon2id cost and the number of password slots are read from the file before the password is checked (S8). The gap limit and address counts are read from the wallet data without a limit (S12); for an encrypted wallet that part is authenticated, so changing it takes the password.
- **Impact**: Opening the file makes the signer, and for S12 also the app, hang or run out of memory. Nothing is read or signed: service is lost until the file is removed.

---

## 3. Threat Summary Matrix

| Threat Scenario | Primary Source | Attacker Profile | Practical Impact | Risk Level |
|---|---|---|---|---|
| **Password rotation on an active wallet** | `SECURITY.md` S7 | Local file access, cloud backup, stolen laptop | Old password still decrypts `.bak`; unencrypted wallet leaves plain JSON backup | **High** |
| **Connecting over public Wi-Fi** | `SECURITY.md` S10, S11 | Man-in-the-middle on initial network connection | Silent pinning of a self-signed server's certificate; the attacker then acts as a malicious server | **Medium** (self-signed), **Low** (CA-signed) |
| **Compromised network GUI process** | `SECURITY.md` S1, S2, S3, S4 | Remote exploit of app network parsing or dependencies | Takes password-less wallets' keys; reads the security phrase; copies encrypted wallets and key files; rolls back policies | **High** for password-less wallets, **Medium** otherwise |
| **Malware on host OS (same user)** | `SECURITY.md` S1, S3 | Local malware or script running under user account | Reads password-less wallets' keys; can read the clipboard (where exported private keys and copied PSBTs go); on Windows the signer's sandbox is not enforced | **High** for password-less wallets, **Medium** otherwise |
| **Opening a crafted wallet or key file** | `SECURITY.md` S8, S12 | Whoever made the file, or a program that can write it | Signer (and app) hang or run out of memory on open; no keys exposed | **Low** |
| **Standard day-to-day transaction signing** | Core architecture | Remote network attacker | Core signing, PSBT parsing, and private key isolation are secure | **Low** |
| **Hardware wallet signing** | `gallium-hw` | Host compromise / malware | Keys never touch the host; verified on hardware screen | **Low** |
