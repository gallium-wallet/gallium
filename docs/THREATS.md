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

### Threat 2 — Change a restored seed does not find
- **Underlying Issue**: `SECURITY.md` S18 (`crates/signer/src/wallets.rs`).
- **Severity for Average User**: **Low**
- **Scenario**: A compromised app raises the number of addresses the wallet file holds, then sends a payment's change to a very high one of the user's own account. The signer warns before the change is shown ("Change goes far"), with its number and the last one used. Staying within 20 of that, the app can move further with each payment the user approves, without a warning.
- **Reality**: the wallet file still finds the coins; a wallet restored from the seed words alone does not, until its gap limit is raised far enough.
- **Impact**: coins missing after a restore, not stolen.

### Threat 3 — Another program reads the seed words off the signer's window
- **Underlying Issue**: `SECURITY.md` S19 (`crates/signer/ui/signer.slint`).
- **Severity for Average User**: **Medium**
- **Scenario**: A user makes a new seed, types one in, shows it again or exports private keys while a compromised app or malware runs under the same account.
- **Reality**: the text on those pages is offered through the system's accessibility interface, to any program of the user on Linux and Windows, and on macOS to programs the user has allowed to use it. Passwords are masked. Outside those pages there is nothing to read, and keys on a hardware wallet are never shown.
- **Impact**: whoever reads all the words, or a private key, can take the coins.

### Threat 4 — Another program loosens the signer's limits
- **Underlying Issue**: `SECURITY.md` S20 (`crates/signer/src/settings.rs`).
- **Severity for Average User**: **Low**
- **Scenario**: A user set spending limits on the signer. A compromised app opens the signer's Settings and raises them through the accessibility interface (macOS: only if the user allowed the program to use it).
- **Reality**: nothing is signed by this: every payment is still reviewed and approved on the signer. The window has to be open, and shows the changed limits.
- **Impact**: a payment the limits would have refused can be approved by a user who does not look closely.

---

## 2. Threat summary matrix

Risk levels rate the loss of the app/signer separation. At worst each threat leaves the user where a typical wallet leaves them, not below (`SECURITY.md`, "What the issues cost at worst").

| Threat Scenario | Primary Source | Attacker Profile | Practical Impact | Risk Level |
|---|---|---|---|---|
| **Compromised network GUI process** | `SECURITY.md` S1, S2, S3, S4 | Remote exploit of app network parsing or dependencies | Takes password-less wallets' keys; reads the security phrase; copies encrypted wallets and key files; rolls back policies | **High** for password-less wallets, **Medium** otherwise |
| **Malware on host OS (same user)** | `SECURITY.md` S1, S3 | Local malware or script running under user account | Reads password-less wallets' keys; copies encrypted wallets and key files; on Windows the signer's sandbox is not enforced | **High** for password-less wallets, **Medium** otherwise |
| **Compromised app, change to a high address number** | `SECURITY.md` S18 | Remote exploit of the app, and the user signing past a warning or approving several payments | Change not found by a restore from the seed alone | **Low** |
| **Seed words read off the signer's window** | `SECURITY.md` S19 | Compromised app or malware under the user account (macOS: one allowed to use accessibility) | Seed words or exported keys read while they are shown or typed | **Medium** |
| **Limits loosened in the signer's Settings** | `SECURITY.md` S20 | As for S19 | The policy no longer refuses a payment; the user's approval is still needed | **Low** |
