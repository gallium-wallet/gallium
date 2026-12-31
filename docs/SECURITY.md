# Gallium — Security issues

**Rule for this file: any and all security issues, each taken directly
from the source code or its architecture (cite the file, function or
design it comes from). No hypotheticals without a basis in the code, no
remediation (fixes are the author's ideas, in `IDEAS.md`). Numbered
`S<n>` (numbers are never reused), grouped by area; each gives, in plain
words, what it is In short and, if systems differ, Where it stands
(protected, partly, not protected: against this issue only), then
Source, Issue and Impact. An issue stays until the code fixes it; then remove it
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

- **S1** gives a compromised app, except on macOS and on Linux where
  AppArmor or SELinux keeps it out, what such a wallet's own process has
  anyway: the wallet files (encrypted ones still sealed under their
  password, `crates/store`), the keys of wallets kept without a password,
  and the means to ask for a password with a screen of its own. The
  policy and approval log it can rewrite or roll back are protections a
  typical wallet does not have.
- **S2–S4** are gaps in the signer's sandbox (`crates/harden`); a
  typical wallet keeps its keys with no sandbox at all.
- **S21** (Windows, in part some Linux) leaves the Bluetooth program
  without a full sandbox; a
  typical wallet does its Bluetooth in the program that has the keys.
- **S9**: on Windows, Gallium's files get the permissions any file
  written in that folder gets.
- **S19** shows secrets on the signer's screen to programs that may use
  the system's accessibility interface, as any window does whose toolkit
  supports it and that does not hold them back.
- **S20** lets such programs work the signer's Settings; the policy they
  can loosen is a protection a typical wallet does not have.
- **S22** lets other programs see and work the signer's window where the
  system lets them do so with any window; a typical wallet's window is no
  different there.
- **S29** lets a compromised app give a Coldcard wallet keys that are not
  the Coldcard's; a typical wallet, which reads the device itself, can do
  that with any hardware wallet.
- **S30** weakens the signer's check that a Keycard is genuine, which a
  wallet that does not check cards does not have at all.
- **S31** lets a compromised app make the signer unreadable to a screen
  reader; a compromised typical wallet can do what it likes with its own
  window.

The severities measure how much of the separation an issue takes away,
not a risk beyond that of a typical wallet.

## Process isolation

### S1 — The main app can open the signer's files; encrypted ones stay sealed (high)

- **In short**: The app, the part with the internet, runs as the same
  user as the signer. If someone took it over, it could open your wallet
  files. Wallets with a password stay encrypted; those without one could
  be emptied. Any other program you run can open these files too, as with
  most wallets on a computer: macOS's sandbox, AppArmor and SELinux hold
  back only Gallium's own app.
  Against all of them, use a wallet password or a hardware wallet.
- **Where**:
  - Ubuntu, with a Gallium package (AppArmor): **partly** (the app
    cannot open the files, but can press buttons in other programs)
  - Debian 13, with a Gallium package (AppArmor): **partly** (the app
    cannot open the files, but can ask another program to)
  - Fedora, with a Gallium package (SELinux): **partly** (the app cannot
    open the files, but for key files on a USB stick or memory card, and
    can ask another program to)
  - Linux with neither AppArmor nor SELinux, or without a Gallium package:
    **not protected**
  - macOS: **protected** (the app can only find out whether a file whose
    name it guesses exists; other programs are not held back)
  - Windows: **not protected**
- **Source**: `crates/harden/src/lib.rs` (module doc: "Elsewhere it gets
  no file or network sandbox yet"), `lock_down(Role::App)`;
  `crates/store/src/lib.rs` (body "plain JSON or sealed");
  `crates/signer/src/phrase.rs`.
- **Issue**: app and signer run as the same OS user and the app has no
  file sandbox but on macOS (`crates/harden/src/macos.rs`, `APP_PROFILE`;
  should macOS not take the profile, the app runs without it and its
  Settings say so), so the network-facing app can open the wallets folder,
  key files and `<config>/Gallium/signer/`. Wallet files with a password
  and every key file are sealed (Argon2id, XChaCha20-Poly1305,
  `crates/store`): the app sees only their clear headers. In the clear
  are wallets kept without a password, the security phrase and the
  device pairing files (which hold no wallet keys). On Linux the
  packages' AppArmor profile (`packaging/linux/apparmor/gallium`) refuses
  the app these files, and so does their SELinux policy
  (`packaging/linux/selinux/gallium.cil`); not where both are off or
  in programs started from a build folder. On drives, where the app reads
  multisig setup files and transactions, the AppArmor profile lets it read
  `.txt`, `.psbt`, `.txn`, `.tx` and `.json` files at the top of each, not the `Gallium Keys` folder; SELinux cannot tell files
  there apart, so its policy lets the app read all of them, key files (sealed)
  too. SELinux has one type for all of
  the desktop's programs (`unconfined_t`), and the policy allows the app
  D-Bus and sockets to that type: it can ask any of them, but the user's
  systemd, which asks SELinux itself, starts nothing for it. With AppArmor, where the kernel cannot filter D-Bus
  (Debian 13) the app can still ask a user service to read them. Where it
  can (Ubuntu), the profile still allows all messages on the accessibility
  bus (`abstractions/dbus-accessibility`), which screen readers use: the app
  can work the windows of other programs there, also one that may open the
  files.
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

- **In short**: If someone took over the signer, it could write a file
  that the system starts at the next login, and that program would have
  the internet the signer does not have.
- **Where**:
  - Linux 6.2 or newer (Landlock), or a Gallium package with AppArmor or
    SELinux: **protected**
  - Linux 5.19 to 6.1, no AppArmor profile: **partly** (it can still
    empty other files)
  - Linux older than 5.19, or a newer kernel without Landlock, and no
    AppArmor profile or SELinux policy: **not protected**
  - macOS: **protected**
  - Windows: **not protected** (the signer has no sandbox there, see S3)
- **Source**: `crates/harden/src/landlock.rs` (`restrict_writes`, which gives up on
  kernels before 5.19 and where Landlock is off).
- **Issue**: on Linux without Landlock, the signer may write
  anywhere the user can, including files the system later runs outside the
  sandbox (`~/.config/autostart`,
  systemd user units, shell start-up files). With Landlock it writes only
  to its own folders, drives and devices (kernels before 6.2 still let it
  empty other files), and with the packages' AppArmor profile or SELinux policy only what
  that lists, with or without Landlock; services it can ask to write for it are S4.
- **Impact**: code running in the signer gets network access and
  program execution at the next login, defeating "no network" and "no
  programs".

### S3 — Windows: the signer's sandbox is not enforced (high)

- **In short**: On Windows nothing but the lack of network code keeps
  the signer off the internet: the system does not block it, nor other
  programs from reading its memory.
- **Where**:
  - Windows: **not protected**
  - macOS: **protected**
  - Linux: **protected**
- **Source**: `crates/harden/src/lib.rs` (table: Windows "Signer: no
  network — not enforced", "no programs — –", "no core dumps — –").
- **Issue**: on Windows the signer can open sockets and start programs;
  only DLL mitigation policies are set. Other same-user programs can read
  its memory (the self-check says so).
- **Impact**: on Windows, the separation rests on the signer having no
  networking code, not on the OS.

### S21 — Windows, some Linux: `gallium-bluetooth` has no full sandbox (medium)

- **In short**: The small program that does the Bluetooth can use nothing
  else on macOS and most Linux systems. On Windows, someone who took it over through
  the radio could do what any program you run can: use the internet and
  read your files.
- **Where**:
  - Windows: **not protected**
  - macOS: **protected**
  - Linux with Landlock (5.19 or newer), or a Gallium package with
    AppArmor or SELinux: **protected**
  - other Linux: **partly** (no internet and no programs, but it can
    reach your files)
- **Source**: `crates/bluetooth/src/main.rs` (refuses to run without a
  sandbox, except on Windows); `crates/harden/src/lib.rs` (`lock_down`:
  on Windows only the DLL mitigation policies, for every role; on Linux
  it runs with seccomp alone where `landlock::restrict_all` fails).
- **Issue**: `gallium-bluetooth` handles what devices nearby send, after
  Windows has read it, as an ordinary program of the user.
- **Impact**: taken over, it reaches what the main app does: wallet files
  (S1; those with a password stay sealed) and, as any program there, the
  signer's memory (S3). It holds no keys, and the packets it carries are
  encrypted between the signer and the device.

### S4 — Linux: the signer can reach D-Bus and other local services (high)

- **In short**: On Linux the signer has to talk to the desktop. If
  someone took it over, it could use the same way to ask other programs
  to act for it, for example to start a program with internet access.
- **Where**:
  - Linux 7.1 or newer with Wayland, screen readers off on the signer:
    **protected**
  - Linux 7.1 or newer with X11, screen readers off on the signer:
    **partly** (it reaches the X server, and services that listen without a
    file)
  - Otherwise on Ubuntu, with a Gallium package (AppArmor): **partly** (it cannot
    start programs through the system's services, but can press buttons in
    programs that are open)
  - Otherwise on Debian 13, with a Gallium package (AppArmor): **not protected**
    (its kernel cannot filter these messages)
  - Otherwise on Fedora, with a Gallium package (SELinux): **partly** (the user's
    systemd starts nothing for it, but it can ask the desktop's other
    programs)
  - Otherwise on Linux with neither AppArmor nor SELinux, or without a Gallium package:
    **not protected**
- **Source**: `crates/harden/src/linux.rs` (`program`: `socket` allowed
  for `AF_UNIX`, "X11, Wayland and D-Bus need it"; no rule on `connect`,
  `bind`, `sendmsg`).
- **Issue**: unless the user has turned screen readers off and the kernel
  has Landlock version 9 (`landlock.rs`, `SOCKETS_ABI`), the signer can connect to any Unix socket, including the
  session D-Bus and abstract-namespace sockets, and receive descriptors
  over them (`SCM_RIGHTS`). So can `gallium-bluetooth`, whatever the user chose, which has the same
  filter; it has no keys and reads no home folders or drives, and with
  either policy it reaches neither the session D-Bus nor the accessibility
  bus. The packages' AppArmor profile
  (`packaging/linux/apparmor/gallium-signer`) limits it to the sockets and
  D-Bus calls it lists where the kernel can filter them (Ubuntu), but
  allows all messages on the accessibility bus
  (`abstractions/dbus-accessibility`), over which it can work the windows of
  other programs;
  Debian 13's kernel cannot, and there, where neither AppArmor nor SELinux
  is on and without a package this stands. The packages' SELinux policy
  (`packaging/linux/selinux/gallium.cil`) allows D-Bus and sockets to all of
  the desktop's programs, which are one type (`unconfined_t`); the user's
  systemd asks SELinux itself and refuses the signer.
- **Impact**: a compromised signer can ask user services to act for it,
  for example `org.freedesktop.systemd1` to start a program outside the
  filter, or receive an open internet socket from another process.

### S19 — Programs with screen reader access can read seed words off the signer (medium)

- **In short**: So that a screen reader can read a window aloud to people
  who cannot see it, the system lets programs ask for the text in it. A
  bad program can ask too. While the signer shows or takes your seed
  words, or shows exported private keys, such a program could copy them,
  and whoever has them can take the coins. Passwords are not given out,
  and keys on a hardware wallet never appear there.
- **Where**:
  - macOS: **partly** (only programs you allowed under Privacy &
    Security, Accessibility)
  - Linux, screen readers off on the signer (it asks on its first run):
    **protected**
  - Linux, screen readers on, as they are until you choose:
    **not protected** (any program you run can ask)
  - Windows: **not protected** (any program you run can ask)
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
  Passwords are masked (`InputType.password`). On Linux the user can turn it
  off (`hw::SCREEN_READER`): the signer then offers nothing; until the first
  run's question is answered, and for those who used Gallium before it was
  asked, it is on. Read from the source; on Linux also seen: the signer is on the
  accessibility bus with it on, and not with it off.
- **Impact**: a compromised app or other program of the user can read the
  words of a seed as they are shown or typed, and exported private keys,
  without keystrokes or a picture of the screen; also the security phrase,
  with which it can imitate the signer's password page (where S1 is
  open, the app has the phrase from its file).
- **Note**: left as it is for now on purpose (the author, 2026-12-25):
  people with impaired vision need their screen reader to read them the
  seed words.
  Being considered (2026-12-26), not agreed work, for macOS and Windows:
  accessibility on the signer as the user's choice, as on Linux (`IDEAS.md`, "Accessibility on the signer as a choice").

### S20 — Programs with screen reader access can change the signer's limits (medium)

- **In short**: The same help for people who cannot use a mouse lets
  programs press buttons and fill in fields. A bad program could use it in
  the signer's Settings: raise the spending limits you set, or turn on a
  device or the camera you turned off. It cannot approve a payment this
  way (but see S22): that takes you, on the signer or the hardware wallet.
- **Where**:
  - macOS: **partly** (only programs you allowed under Privacy &
    Security, Accessibility)
  - Linux, screen readers off on the signer: **protected** (but see S22)
  - Linux, screen readers on, as they are until you choose:
    **not protected** (any program you run can do it)
  - Windows: **not protected** (any program you run can do it)
- **Source**: `crates/signer/ui/signer.slint` (`SignerSettings`: Slint's
  own `Button` "Save policy", `Switch` and `LineEdit`, which offer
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

### S22 — Linux with X11, Windows: other programs can see and work the signer's window (high)

- **In short**: On Linux desktops that use X11 and on Windows, any program
  you run can see what is on the screen, read what you type and press keys
  for you, in the signer's window too. A bad program could read your
  password as you type it, or approve a payment by itself. A payment from
  a hardware wallet still needs you to approve it there, if it has a
  button for that.
- **Where**:
  - macOS: **partly** (only programs you allowed under Privacy &
    Security; what you type on the signer's password, seed word and PIN
    pages is kept from those that listen to the keyboard)
  - Linux with Wayland: **protected**
  - Linux with X11: **not protected**
  - Windows: **not protected**
- **Source**: `crates/signer/ui/signer.slint` (`holding`, `key-hold`: a
  payment is signed once ✓ or Enter has been held; `keys`, a `FocusScope`,
  and the password fields take keys as the system gives them);
  `Cargo.toml` (`slint` with `backend-winit`, which uses X11 where there is
  no Wayland); `packaging/linux/apparmor/gallium` (`abstractions/X`) and
  `packaging/linux/selinux/gallium.cil` (`xserver_t`): both policies let the
  app reach the X server, as it needs to for its own window.
- **Issue**: an X server gives every program connected to it the picture of
  the screen, the keys pressed, and the means to press keys and buttons
  (the XTEST extension) in any window. On Windows, programs of the same
  user at the same level can do the same (`SendInput`, `GetAsyncKeyState`).
  Nothing in the signer tells such presses from the user's. Tried on XFCE
  with X11 with two test programs using the same window library (2026-12-30):
  one's rights were enough to find the other's window and type into it. Not
  tried on Gallium itself, nor on Windows.
- **Impact**: a compromised app can read a wallet's password, seed words
  and the security phrase off the signer, and approve on it what it asked
  for itself: a payment from any wallet that is open or has no password. The
  signer's sandbox does not matter for this. Limits set in the signer hold
  until they are changed the same way (S20).

### S31 — Linux: the app can turn the signer's screen reader off without being asked (low)

- **In short**: On Linux, whether screen readers may read the signer is a
  switch the app can turn off by itself. For someone who depends on a
  screen reader, a bad program could make the signer unreadable from its
  next start, and the switch can then only be turned on again on that
  signer, which the screen reader can no longer read.
- **Where**:
  - Linux: **not protected**
  - macOS, Windows: **protected** (there is no such switch)
- **Source**: `crates/signer/src/device.rs` (`set_switch`: turning any
  switch off is done at once); `crates/signer/src/hw.rs` (`SCREEN_READER`,
  `switches`); `crates/signer/src/main.rs` (`screen_readers`).
- **Issue**: `Request::SetSwitch` with the id `screen-reader` and off needs
  no ✓ on the signer, like the switches of devices; unlike them it takes
  away the user's means of reading the signer's own pages. To turn it on
  again, the app's request needs ✓ on a signer page, and the switch in the
  signer's own Settings (`settings.rs`, `device_on`, no ✓) is on a window
  of the signer; neither can then be read by the screen reader.
- **Impact**: a compromised app can leave a blind user unable to use the
  signer until the setting is restored by someone who can see, or in its
  file. Only service is degraded.

## Hardware wallets

### S29 — The app can give the signer a Coldcard's keys as a file, and the signer says it read them from the Coldcard (medium)

- **In short**: A Coldcard's public keys can be read from a file on its
  memory card. The app, the part with the internet, reads that file and
  passes its text to the signer. If someone took over the app, it could
  pass keys of its own, and the signer would say "Read accounts from
  Coldcard", even if your Coldcard is plugged in by cable. Money sent to
  such a wallet would go to the attacker. Before making a wallet the
  signer asks you to compare each first address with the Coldcard: that
  comparison is what protects you.
- **Source**: `crates/signer/src/device.rs` (`Request::DeviceAccounts` and
  `DeviceKey` with `exports`, `export_accounts`, `export_key`,
  `device_read`, `read_page`, `create_from_seed`);
  `crates/hw-qr/src/ur.rs` (`export_accounts`);
  `crates/gui/src/app.rs` (`wizard_scan_file`, `ms_seed`);
  `crates/gui/src/setupfiles.rs` (`coldcard_exports`).
- **Issue**: the signer takes `exports` from the app for any Coldcard
  request, whatever the user chose, and cannot tell where the text came
  from. It checks that the files are of one fingerprint and that the paths
  are account paths, nothing that ties the keys to a device. For accounts
  its result page reads "Read N accounts from Coldcard [fingerprint]",
  without a word of a file; for a multisig key it says "from its file".
  The app also takes such a file from any plugged drive by itself when a
  multisig key is read from "Coldcard (USB, file)", so whoever can put a
  file on a drive chooses that key.
- **Impact**: with a compromised app, a wallet made as "Coldcard" whose
  addresses pay the attacker, if the user confirms the signer's address
  pages without comparing them with the device. A multisig gets a key the
  user does not hold; one such key alone cannot spend where two or more
  signatures are needed.

### S30 — A Keycard of version 3 is not shown to be the card that takes the PIN (medium)

- **In short**: Before asking for a Keycard's PIN, the signer checks that
  the card is a genuine Keycard. On cards of version 3 that check is not
  tied to the connection the PIN is then sent over. A counterfeit card, or
  something hidden between the reader and the card, could pass the check by
  asking a real Keycard to answer it, and then receive your PIN. It needs
  that hardware at your reader. Version 4 cards are not affected.
- **Source**: `crates/hw-keycard/src/card.rs` (`Card::genuine`,
  `Card::open`, `Card::pin`, `Selected::parse`).
- **Issue**: for applets 3.x the key of the secure channel is the one the
  card gives in its answer to SELECT, which nothing signs. The genuineness
  check is separate: IDENTIFY returns a certificate and a signature by the
  certified key over the signer's random challenge alone, which does not
  cover the channel key. Any genuine card can be asked to answer it. The
  pairing password is the public standard one. On 4.x the certified key
  signs the channel's keys, so the two are tied.
- **Impact**: whoever can put a device between the reader and the card, or
  a counterfeit in the card's place, learns the PIN, which then signs with
  the real card if they have it. It can also answer with keys of its own,
  so that a new wallet made from it pays the attacker; a Keycard has no
  screen to compare addresses on. Signing for an existing wallet refuses a
  card with another fingerprint. Read from the source and the applet's
  protocol (`crates/hw-keycard/SOURCES.md`), not tried.

## Storage

### S9 — Windows: written files get the folder's default permissions (low)

- **In short**: On Windows, wallet and pairing files get the permissions
  of the folder they are in, not stricter ones.
- **Source**: `crates/store/src/lib.rs` (`write`),
  `crates/hw-trezor/src/store.rs` and `crates/hw-bitbox/src/lib.rs`
  (`write_private`): owner-only `0o600` under `#[cfg(unix)]` only.
- **Issue**: on Windows, wallet files, key files and pairing files
  (Trezor THP host key and credential, BitBox02 Noise key) inherit the
  folder's ACL.

## Limits of the design

What the trust model accepts (one server can hide transactions, servers
learn addresses, no SPV on test networks, unconfirmed payments are the
server's word, protection at rest only) is listed with its sources in
`ARCHITECTURE.md` §8, "What the trust model accepts".
