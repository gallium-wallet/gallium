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
- **S17** takes away the signer's review for wallets on a card without a
  screen: a compromised app gets there what a typical wallet's own
  process, which gives the card its digests itself, has anyway.
- **S18** lets a compromised app misplace change, which a typical
  wallet's own process can do too; the keys stay the user's.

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

### S17 — Cards without a screen sign with the sighash type the app asks for, unseen (high)

- **Source**: `crates/hw-cktap/src/lib.rs` and
  `crates/hw-tangem/src/lib.rs` (`sign_inputs`: digest and type from
  `Psbt::sighash_ecdsa`, which obeys `PSBT_IN_SIGHASH_TYPE`);
  `crates/signer/src/device.rs` (`sign_on_device`, `device_signed`);
  `crates/core/src/device.rs` (`review_by`); `crates/hw/src/lib.rs`
  (`check_signatures`).
- **Issue**: the PSBT comes from the app, and nothing in the signer reads
  or refuses its sighash type: the review does not show it, the TAPSIGNER
  and Tangem drivers sign with it, and `check_signatures` accepts any
  type (it verifies each signature under the type the signature itself
  carries). With `SIGHASH_NONE` a signature commits to no output.
  Checked on 2026-12-25 with the Tangem driver's mock card (not a real
  one): inputs asking for `SIGHASH_NONE` were signed, and the signatures
  still verified after the output was changed to another address and
  amount. Keys the signer holds itself are not affected
  (`core::device::sign` always signs `ALL`, or `DEFAULT` for taproot).
- **Impact**: with a wallet whose key is on a TAPSIGNER or Tangem card, a
  compromised app can show the user a payment they approve, then send
  everything its inputs hold, the change included, to any address. The
  policy's limits and the approval log see only the payment shown. In a
  multisig it needs enough signatures of this kind: any cosigner's
  signature with `ALL` fixes the outputs again.

### S18 — Change to any path of ours is shown as change (medium)

- **Source**: `crates/core/src/device.rs` (`owned_for`,
  `multi_output_ours`, `Review::sending`, `Accounts::pubkey`);
  `crates/core/src/multisig.rs` (`Policy::locate`);
  `crates/signer/src/device.rs` (`review_pages`).
- **Issue**: an output counts as change when its key derives from ours and
  the path's last step but one is `1`. For seeds on the signer that is any
  path under the master, whatever the purpose, coin, account, depth or
  script type; for a hardware wallet's account, any unhardened steps below
  it; for a multisig, any index. The path is written on the page, without
  a warning. Checked on 2026-12-25: change to
  `m/84'/7'/123456'/9/1/2000000000` is reviewed as change, with 0 sat
  leaving. Gallium itself derives at most 1 000 000 addresses a chain
  (`MAX_DERIVED`).
- **Impact**: a compromised app can put a payment's change where neither
  Gallium nor any other wallet looks; the coins are still the user's, but
  unusable to one who did not write down the path (which the app can hold
  to ransom). Such an output is not counted as leaving, so the policy's
  spending limits do not stop it.

## Limits of the design

What the trust model accepts (one server can hide transactions, servers
learn addresses, no SPV on test networks, unconfirmed payments are the
server's word, protection at rest only) is listed with its sources in
`ARCHITECTURE.md` §8, "What the trust model accepts".
