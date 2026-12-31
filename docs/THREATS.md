# Gallium — Threat Model & Practical Risk Analysis

**Rule for this file: practical risk for users of the current build, as user scenarios, each built only on issues in `SECURITY.md` and citing their `S<n>`, with a severity for the average user and a summary matrix. Nothing in it that `SECURITY.md` does not support.** How the design protects users is in `ARCHITECTURE.md`.

---

## 1. Threat scenarios

### Threat 1 — Host Compromise & The "Air-Gap" Illusion
- **Underlying Issue**: `SECURITY.md` S1, S2, S3, S4, S21 (`crates/harden/src/lib.rs`, `crates/signer/src/phrase.rs`, `crates/store/src/lib.rs`).
- **Severity for Average User**: **High** for password-less wallets, **Medium** otherwise
- **Scenario**: A user expects that because the signer is split into a separate process from the network app, a compromised app or general malware cannot compromise keys or spoof approvals.
- **Reality**:
  1. *No Filesystem Isolation (Windows, Linux without a policy)*: App and signer run under the same OS user account with identical permissions. On macOS a sandbox keeps the app from all of these files (S1); any other program the user runs can still open them. Elsewhere the network-facing app has direct read/write access to `<config>/Gallium/signer/security-phrase`, wallet files, and key files. Wallets with a password and all key files are encrypted on disk, so it gets keys only from password-less wallets, or by guessing a password offline or getting it typed into a fake screen (2). On Linux the packages' AppArmor profile, where AppArmor is on, refuses the app these files; on Debian 13 it can still get at them through other services of the user, on Ubuntu by working the windows of other programs through the accessibility interface (S1). The packages' SELinux policy refuses the app these files too (Fedora), except key files on a USB stick or memory card, which stay sealed with their password; it can still ask other programs of the desktop (S1).
  2. *Security Phrase Spoofing*: The security phrase meant to authenticate the signer screen is stored on disk in plaintext accessible to the app, allowing a compromised app to draw identical approval screens.
  3. *Password-less wallets*: a wallet created without a password keeps its keys in plain JSON, readable by the app and by any program running as the user.
  4. *Rollback*: the app can replace an encrypted wallet with an older copy, restoring an older policy and approval log (which resets the 24-hour spending limit).
  5. *Incomplete Platform Sandboxes*: on Linux systems with neither Landlock (kernels before 5.19, or newer ones built without it) nor AppArmor or SELinux with Gallium's policy, the signer may write files the system later runs outside its sandbox (S2). Windows has no network or process sandbox for the signer, nor for `gallium-bluetooth` (S21; on those Linux systems it can reach the user's files), which runs only while a Bluetooth wallet is used. Linux seccomp permits `AF_UNIX` (connecting to user-session D-Bus and abstract sockets; with a package's AppArmor profile on Ubuntu only the listed ones, among them the accessibility bus; with its SELinux policy on Fedora all of the desktop's programs, but not the user's systemd, S4); with screen readers turned off, on Linux 7.1 or newer, only its window and card readers.
- **Impact**: Process separation provides defense-in-depth against accidental bugs, but does not prevent an adversary who compromises the network app from taking the keys of password-less wallets, copying encrypted wallets and key files for offline guessing, rolling back policies, or reading the security phrase. This holds on Windows and on Linux without Gallium's AppArmor profile or SELinux policy; on macOS it holds for other programs of the user, not for the app.
- **Compared with a typical wallet**: everything above is what a compromised typical wallet (one program that talks to the network, keeps the files, asks for the password and signs) could do anyway; the issues take away Gallium's extra layer, they do not leave the user worse off than with such a wallet (`SECURITY.md`, "What the issues cost at worst"). Encrypted wallets stay sealed under their passwords until a password is given away.

### Threat 2 — Another program reads the seed words off the signer's window
- **Underlying Issue**: `SECURITY.md` S19 (`crates/signer/ui/signer.slint`).
- **Severity for Average User**: **Medium**
- **Scenario**: A user makes a new seed, types one in, shows it again or exports private keys while a compromised app or malware runs under the same account.
- **Reality**: the text on those pages is offered through the system's accessibility interface, to any program of the user on Windows, and on Linux unless the user has turned screen readers off (asked on the signer's first run), and on macOS to programs the user has allowed to use it. Passwords are masked. Outside those pages there is nothing to read, and keys on a hardware wallet are never shown.
- **Impact**: whoever reads all the words, or a private key, can take the coins.

### Threat 3 — Another program loosens the signer's limits
- **Underlying Issue**: `SECURITY.md` S20 (`crates/signer/src/settings.rs`).
- **Severity for Average User**: **Low**
- **Scenario**: A user set spending limits on the signer. A compromised app opens the signer's Settings and raises them through the accessibility interface (macOS: only if the user allowed the program to use it; Linux: not with screen readers turned off on the signer).
- **Reality**: nothing is signed by this: every payment is still reviewed and approved on the signer. The window has to be open, and shows the changed limits.
- **Impact**: a payment the limits would have refused can be approved by a user who does not look closely.

### Threat 4 — Another program reads the password or approves a payment on the signer
- **Underlying Issue**: `SECURITY.md` S22 (`crates/signer/ui/signer.slint`).
- **Severity for Average User**: **High** on Linux with X11 and on Windows; none on Linux with Wayland
- **Scenario**: A compromised app asks for a payment and then holds Enter in the signer's window itself, or waits for the user to type the password.
- **Reality**: X11 and Windows let any program of the user see the screen, read keys and press them in other windows. macOS allows it only to programs the user has let. The payment shows on the signer's window meanwhile. A hardware wallet with a button still asks there.
- **Impact**: coins of wallets with keys on this computer, once open or without a password, can be sent without the user.

### Threat 5 — A new Coldcard wallet with keys that are not the Coldcard's
- **Underlying Issue**: `SECURITY.md` S29 (`crates/signer/src/device.rs`).
- **Severity for Average User**: **Medium**
- **Scenario**: A user adds their Coldcard as a new wallet while the app is compromised. The app gives the signer a file of keys of its own.
- **Reality**: the signer says it read the accounts from a Coldcard and then asks for each first address to be compared with the device. Only a user who does so sees that they differ. A file planted on a drive is taken the same way for a multisig key; there the signer says "from its file".
- **Impact**: coins received by such a wallet belong to the attacker.

### Threat 6 — A false Keycard or reader takes the PIN
- **Underlying Issue**: `SECURITY.md` S30 (`crates/hw-keycard/src/card.rs`).
- **Severity for Average User**: **Low**
- **Scenario**: Someone who had access to the user's desk puts a counterfeit card in place of a version 3 Keycard, or hardware between the reader and the card.
- **Reality**: the signer's genuineness check passes, as a real Keycard answers it elsewhere. The PIN typed on the signer goes to the attacker's device. It takes special hardware and physical access.
- **Impact**: with the PIN and the card, the coins can be taken; a new wallet made from the counterfeit receives for the attacker.

### Threat 7 — A blind user is locked out of the signer
- **Underlying Issue**: `SECURITY.md` S31 (`crates/signer/src/device.rs`).
- **Severity for Average User**: **Low**
- **Scenario**: On Linux a user works the signer with a screen reader. A compromised app turns the signer's "Screen reader" switch off.
- **Reality**: nothing is asked. From its next start the signer offers no text, and neither the page that confirms turning it on again nor the signer's Settings can be read.
- **Impact**: no coins are lost; the signer cannot be used without help.

---

## 2. Threat summary matrix

Risk levels rate the loss of the app/signer separation. At worst each threat leaves the user where a typical wallet leaves them, not below (`SECURITY.md`, "What the issues cost at worst").

| Threat Scenario | Primary Source | Attacker Profile | Practical Impact | Risk Level |
|---|---|---|---|---|
| **Compromised network GUI process** | `SECURITY.md` S1, S2, S3, S4 | Remote exploit of app network parsing or dependencies | Windows, and Linux without a policy: takes password-less wallets' keys; reads the security phrase; copies encrypted wallets and key files; rolls back policies | **High** for password-less wallets, **Medium** otherwise |
| **Malware on host OS (same user)** | `SECURITY.md` S1, S3 | Local malware or script running under user account | Reads password-less wallets' keys; copies encrypted wallets and key files; on Windows the signer's sandbox is not enforced | **High** for password-less wallets, **Medium** otherwise |
| **Seed words read off the signer's window** | `SECURITY.md` S19 | Compromised app or malware under the user account (macOS: one allowed to use accessibility) | Seed words or exported keys read while they are shown or typed | **Medium** |
| **Limits loosened in the signer's Settings** | `SECURITY.md` S20 | As for S19 | The policy no longer refuses a payment; the user's approval is still needed | **Low** |
| **The signer's window worked by another program** | `SECURITY.md` S22 | Compromised app or malware under the user account, on Linux with X11 or on Windows | Password and seed words read, payments approved without the user | **High** |
| **A Coldcard wallet with another's keys** | `SECURITY.md` S29 | Compromised app; for a multisig key also a file planted on a drive | Coins received go to the attacker, if the first addresses are not compared with the device | **Medium** |
| **A false Keycard takes the PIN** | `SECURITY.md` S30 | Someone with physical access and special hardware, version 3 cards | PIN learnt; a new wallet may receive for the attacker | **Low** |
| **The signer made unreadable to a screen reader** | `SECURITY.md` S31 | Compromised app, Linux | The signer cannot be used by someone who needs the screen reader | **Low** |
