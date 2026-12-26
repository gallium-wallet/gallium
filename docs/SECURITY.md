# Gallium — Security issues

**Rule for this file: any and all security issues, each taken directly
from the source code or its architecture (cite the file, function or
design it comes from). No hypotheticals without a basis in the code, no
remediation (fixes are the author's ideas, in `IDEAS.md`). Numbered
`S<n>` (numbers are never reused), grouped by area; each gives Source,
Issue and Impact. An issue stays until the code fixes it; then remove it
in the fixing commit.** User scenarios built on these are in
`THREATS.md`; code quality issues that are not security issues are in
`CODE.md`.

Severity: **high** breaks the app/signer separation or the signer's
sandbox; **medium** weakens a protection under a stated condition;
**low** needs local file access already, or only degrades service.

## What the issues cost at worst

Every issue below takes away part of what Gallium adds on top of the
typical wallet you know, one program that talks to the network, keeps
the wallet files, asks for the password and signs, with no sandbox.
None of them leaves Gallium below such a wallet:

- **S1** gives a compromised app what such a wallet's own process has
  anyway: the wallet files (encrypted ones still sealed under their
  password, `crates/store`), the keys of wallets kept without a password,
  and the means to ask for a password with a screen of its own. The
  policy and approval log it can rewrite or roll back are protections a
  typical wallet does not have.
- **S2–S5** are gaps in the signer's sandbox (`crates/harden`); a
  typical wallet keeps its keys with no sandbox at all.
- **S9**: on Windows, Gallium's files get the permissions any file
  written in that folder gets.
- **S14** and **S15** let a compromised app stop the devices or the
  signer; nothing is signed or revealed by them.
- **S18** lets a compromised app move change to high address numbers, step
  by step or past the signer's warning, which
  a typical wallet's own process can do too; the keys stay the user's.
- **S19** shows secrets on the signer's screen to programs that may use
  the system's accessibility interface, as any window does whose toolkit
  supports it and that does not hold them back.
- **S20** lets such programs work the signer's Settings; the policy they
  can loosen is a protection a typical wallet does not have.

The severities measure how much of the separation an issue takes away,
not a risk beyond that of a typical wallet.

## Process isolation

### S1 — The main app is not kept out of the signer's files; encrypted ones stay sealed (high)

- **Source**: `crates/harden/src/lib.rs` (module doc: "the app itself
  gets no file or network sandbox"), `lock_down(Role::App)`;
  `crates/store/src/lib.rs` (body "plain JSON or sealed");
  `crates/signer/src/phrase.rs`.
- **Issue**: app and signer run as the same OS user and the app has no
  file sandbox, so the network-facing app can open the wallets folder,
  key files and `<config>/Gallium/signer/`. Wallet files with a password
  and every key file are sealed (Argon2id, XChaCha20-Poly1305,
  `crates/store`): the app sees only their clear headers. In the clear
  are wallets kept without a password, the security phrase and the
  device pairing files (which hold no wallet keys).
- **Impact**: a compromised app can
  - read the private keys of every wallet without a password (its file
    is plain JSON);
  - rewrite such a wallet's policy (spending and fee limits, mixing);
  - replace an encrypted wallet with an older copy (its `.bak` or any
    earlier one), rolling back its policy and approval log, which resets
    the 24-hour spending limit;
  - read the security phrase and so imitate the signer's screens;
  - copy encrypted wallets and key files for offline password guessing.

### S2 — A compromised signer can escape its sandbox through files (high)

- **Source**: `crates/harden/src/macos.rs` (`SIGNER_PROFILE`: `(allow
  default)`, denying only network and process exec/fork);
  `crates/harden/src/linux.rs` (seccomp only; no file restriction).
- **Issue**: the signer may write anywhere the user can, including files
  the system later runs outside the sandbox (macOS
  `~/Library/LaunchAgents`, Linux `~/.config/autostart`, systemd user
  units, shell start-up files).
- **Impact**: code running in the signer gets network access and
  program execution at the next login, defeating "no network" and "no
  programs".

### S3 — Windows: the signer's sandbox is not enforced (high)

- **Source**: `crates/harden/src/lib.rs` (table: Windows "Signer: no
  network — not enforced", "no programs — –", "no core dumps — –").
- **Issue**: on Windows the signer can open sockets and start programs;
  only DLL mitigation policies are set. Other same-user programs can read
  its memory (the self-check says so).
- **Impact**: on Windows, the separation rests on the signer having no
  networking code, not on the OS.

### S4 — Linux: `AF_UNIX` sockets reach D-Bus and other local services (high)

- **Source**: `crates/harden/src/linux.rs` (`program`: `socket` allowed
  for `AF_UNIX`, "X11, Wayland and D-Bus need it"; no rule on `connect`,
  `bind`, `sendmsg`).
- **Issue**: the signer can connect to any Unix socket, including the
  session D-Bus and abstract-namespace sockets, and receive descriptors
  over them (`SCM_RIGHTS`).
- **Impact**: a compromised signer can ask user services to act for it,
  for example `org.freedesktop.systemd1` to start a program outside the
  filter, or receive an open internet socket from another process.

### S5 — Linux, Windows: the signer inherits stray descriptors and handles (medium)

- **Source**: `crates/harden/src/spawn.rs` (`Process::spawn_own`: macOS
  uses `POSIX_SPAWN_CLOEXEC_DEFAULT`; elsewhere `std::process::Command`).
- **Issue**: Rust opens its own descriptors close-on-exec, but any
  descriptor or inheritable handle opened by C libraries in the app
  (graphics, windowing, TLS) without that flag passes to the signer.
  seccomp blocks creating internet sockets, not using inherited ones.
- **Impact**: an inherited internet socket would give the signer network
  access.

### S19 — Secrets on the signer's screen are readable through the accessibility interface (medium)

- **Source**: `Cargo.toml` (`slint` with the feature `accessibility`, the
  signer included); `crates/signer/ui/signer.slint` (page kind 3, a seed
  word, is a `Text`; kind 8, a typed seed word, a `TextInput` without
  `input-type: password`; the exported private keys a `TextEdit`; the
  security phrase, on password pages, a `Text` and part of the labels of
  the page and of the password field). Slint
  gives each of these an accessible label or value by itself
  (`lower_accessibility.rs` in `i-slint-compiler` 1.19.1). `Screen` also
  offers each page as one text, a live region that says it when it changes.
- **Issue**: while such a page is open, its text is offered to every
  program the system lets use the accessibility interface, whether or not
  the user has a screen reader, and the signer neither asks nor says so.
  macOS lets only programs the user has allowed; on Linux (AT-SPI, over
  D-Bus) and Windows (UI Automation) any program of the same user can ask.
  Passwords are masked (`InputType.password`). Read from the source, not
  tried on a running signer.
- **Impact**: a compromised app or other program of the user can read the
  words of a seed as they are shown or typed, and exported private keys,
  without keystrokes or a picture of the screen; also the security phrase,
  with which it can imitate the signer's password page (S1 gives the app
  the phrase from its file).
- **Note**: left as it is for now on purpose (the author, 2026-12-25):
  people with impaired vision need their screen reader to read them the
  seed words.
  Being considered (2026-12-26), not agreed work: accessibility on the
  signer as the user's choice, the secrets withheld or scrambled while it
  is off (`IDEAS.md`, "Accessibility on the signer as a choice").

### S20 — The signer's Settings can be worked through the accessibility interface (medium)

- **Source**: `crates/signer/ui/signer.slint` (`SignerSettings`: Slint's
  own `Button` "Save policy", `CheckBox` and `LineEdit`, which offer
  "press" and "set value" to the accessibility interface by themselves);
  `crates/signer/src/settings.rs` (`save`, `device_on`: applied at once,
  no ✓ or password); the app can open the window (`FEATURES.md`,
  "Devices on or off").
- **Issue**: a program that may use that interface (as in S19) can change
  an open wallet's limits, allow mixing and turn devices, the camera, NFC
  and Bluetooth on, without the mouse or the keyboard. On the device
  itself it can press ≡ and its items, minimize and switching the signer
  off, but not ✓, ✕ or a choice (`a11y.rs`). Read from the source, not
  tried on a running signer.
- **Impact**: a compromised app can take away the limits the policy sets
  it. Each payment still needs ✓ held on the signer, or the device.

## Storage

### S9 — Windows: written files get the folder's default permissions (low)

- **Source**: `crates/store/src/lib.rs` (`write`),
  `crates/hw-trezor/src/store.rs` and `crates/hw-bitbox/src/lib.rs`
  (`write_private`): owner-only `0o600` under `#[cfg(unix)]` only.
- **Issue**: on Windows, wallet files, key files and pairing files
  (Trezor THP host key and credential, BitBox02 Noise key) inherit the
  folder's ACL.

## Hardware wallets

### S14 — The app can turn the signer's devices off (low)

- **Source**: `crates/signer/src/device.rs` (`set_switch`: off applies
  without asking the user); `crates/pipe/src/lib.rs`
  (`Request::SetSwitch`).
- **Issue**: a device, the camera, NFC or Bluetooth is turned off at the app's
  request with nothing shown on the signer (turning on waits for ✓).
- **Impact**: a compromised app can stop hardware wallets and the camera
  from working until the user turns them on again; nothing is signed or
  revealed by it.

## Requests from the app

### S15 — A save from the app can crash the signer (low)

- **Source**: `crates/signer/src/wallets.rs` (`OpenWallet::update`: a key
  the signer does not know is named in the refusal by
  `&xpub[..xpub.len().min(12)]` and `&pubkey[..pubkey.len().min(12)]`,
  byte slices of strings from the app's `WalletData`).
- **Issue**: a slice ending inside a multi-byte character panics; an
  account's `xpub` or an imported key's `pubkey` with one across byte 12
  makes `update` panic instead of refusing the save.
- **Impact**: a compromised app can end the signer process at will; it
  is started again for the next call. Nothing is signed or revealed by
  it.

### S18 — Change can creep past what a restored wallet finds (low)

- **Source**: `crates/signer/src/wallets.rs` (`OpenWallet::update`);
  `crates/signer/src/device.rs` (`Device::review`);
  `crates/core/src/persist.rs` (`MAX_DERIVED`, `last_signed_change`,
  `far_change`).
- **Issue**: the signer takes an output as the wallet's own only if it is
  an address in its own copy of the wallet, but how many addresses each
  chain has comes with the app's saves (up to 1 000 000; a save cannot
  lower it). An app can save a high number first, then send change to a
  high address number of one of the wallet's own accounts. The signer warns
  of change more than 20 past the last change address used by a transaction
  in the app's saves that the wallet's own keys signed, which the app cannot
  make up. It does not refuse; each approved payment, sent or not, can move
  that mark by 20; and an output to the wallet's own receive addresses is
  shown as "to yourself" with its path, however high its number.
- **Impact**: a compromised app can place change where a restore from the
  seed alone does not look (it stops at the gap limit) if the user signs
  past the warning, or step by step over several approvals. The wallet file
  has the address, so opened in an honest Gallium it shows the coins.

## Limits of the design

What the trust model accepts (one server can hide transactions, servers
learn addresses, no SPV on test networks, unconfirmed payments are the
server's word, protection at rest only) is listed with its sources in
`ARCHITECTURE.md` §8, "What the trust model accepts".
