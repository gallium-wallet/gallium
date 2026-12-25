# Gallium — Threat Model & Practical Risk Analysis

**Rule for this file: practical risk for users of the current build, as user scenarios, each built only on issues in `SECURITY.md` and citing their `S<n>`, with a severity for the average user and a summary matrix. Nothing in it that `SECURITY.md` does not support.** How the design protects users is in `ARCHITECTURE.md`.

---

## 1. Threat scenarios

### Threat 1 — Host Compromise & The "Air-Gap" Illusion
- **Underlying Issue**: `SECURITY.md` S1, S2, S3, S4, S5 (`crates/harden/src/lib.rs`, `crates/signer/src/phrase.rs`, `crates/store/src/lib.rs`).
- **Severity for Average User**: **High** for password-less wallets, **Medium** otherwise
- **Scenario**: A user expects that because the signer is split into a separate process from the network app, a compromised app or general malware cannot compromise keys or spoof approvals.
- **Reality**:
  1. *No Filesystem Isolation*: App and signer run under the same OS user account with identical permissions. The network-facing app has direct read/write access to `<config>/Gallium/signer/security-phrase`, wallet files, and key files. Wallets with a password and all key files are encrypted on disk, so it gets keys only from password-less wallets, or by guessing a password offline or getting it typed into a fake screen (2).
  2. *Security Phrase Spoofing*: The security phrase meant to authenticate the signer screen is stored on disk in plaintext accessible to the app, allowing a compromised app to draw identical approval screens.
  3. *Password-less wallets*: a wallet created without a password keeps its keys in plain JSON, readable by the app and by any program running as the user.
  4. *Rollback*: the app can replace an encrypted wallet with an older copy, restoring an older policy and approval log (which resets the 24-hour spending limit).
  5. *Incomplete Platform Sandboxes*: on every platform, including macOS, the signer may write files the system later runs outside its sandbox (S2). Windows has no network or process sandbox for the signer. Linux seccomp permits `AF_UNIX` (connecting to user-session D-Bus and abstract sockets) and the signer inherits stray descriptors from the parent.
- **Impact**: Process separation provides defense-in-depth against accidental bugs, but does not prevent an adversary who compromises the network app from taking the keys of password-less wallets, copying encrypted wallets and key files for offline guessing, rolling back policies, or reading the security phrase. This holds on macOS as much as on Linux and Windows.
- **Compared with a typical wallet**: everything above is what a compromised typical wallet (one program that talks to the network, keeps the files, asks for the password and signs) could do anyway; the issues take away Gallium's extra layer, they do not leave the user worse off than with such a wallet (`SECURITY.md`, "What the issues cost at worst"). Encrypted wallets stay sealed under their passwords until a password is given away.

### Threat 2 — A payment by card that pays someone else
- **Underlying Issue**: `SECURITY.md` S17 (`crates/hw-cktap`, `crates/hw-tangem`, `crates/hw/src/lib.rs`).
- **Severity for Average User**: **High** for wallets on a TAPSIGNER or Tangem card, none for others
- **Scenario**: A user pays from a wallet on a card without a screen, on a computer whose Gallium app is compromised. They check recipient, amount and change on Gallium Signer, all correct, and tap the card.
- **Reality**: the app asked, in a field the signer does not show, for signatures that do not cover the outputs. It replaces the outputs and sends every coin the transaction spends, change included, to an address of its own.
- **Impact**: what the signer showed is not what the card's signature binds; spending limits do not help.
- **Compared with a typical wallet**: the same as with any wallet app using such a card without a separate signer.

### Threat 3 — Change that no wallet finds
- **Underlying Issue**: `SECURITY.md` S18 (`crates/core/src/device.rs`).
- **Severity for Average User**: **Medium**
- **Scenario**: A compromised app builds a small payment from a large coin and sends the change to one of the user's own keys at a path no wallet uses. The signer says "change", with a long path in small print.
- **Reality**: the balance is gone from Gallium and from every wallet restored from the seed. The attacker knows the path and can sell it.
- **Impact**: coins out of reach, not stolen: who noted the path from the signer's page can still spend them.

---

## 2. Threat summary matrix

Risk levels rate the loss of the app/signer separation. At worst each threat leaves the user where a typical wallet leaves them, not below (`SECURITY.md`, "What the issues cost at worst").

| Threat Scenario | Primary Source | Attacker Profile | Practical Impact | Risk Level |
|---|---|---|---|---|
| **Compromised network GUI process** | `SECURITY.md` S1, S2, S3, S4 | Remote exploit of app network parsing or dependencies | Takes password-less wallets' keys; reads the security phrase; copies encrypted wallets and key files; rolls back policies | **High** for password-less wallets, **Medium** otherwise |
| **Malware on host OS (same user)** | `SECURITY.md` S1, S3 | Local malware or script running under user account | Reads password-less wallets' keys; copies encrypted wallets and key files; on Windows the signer's sandbox is not enforced | **High** for password-less wallets, **Medium** otherwise |
| **Compromised app, wallet on a card without a screen** | `SECURITY.md` S17 | Remote exploit of the app, and the user approving any payment by card | Everything the payment's inputs hold goes to the attacker | **High** for TAPSIGNER and Tangem wallets |
| **Compromised app, change to a far path** | `SECURITY.md` S18 | Remote exploit of the app, and the user approving any payment | Change out of reach, ransom for its path | **Medium** |
