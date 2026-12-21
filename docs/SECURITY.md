# Gallium — Security issues

**Rule for this file: any and all security issues, each taken directly
from the source code or its architecture (cite the file, function or
design it comes from). No hypotheticals without a basis in the code. An
issue stays until the code fixes it; then remove it in the fixing
commit.**

Severity: **high** breaks the app/signer separation or the signer's
sandbox; **medium** weakens a protection under a stated condition;
**low** needs local file access already, or only degrades service.

## Process isolation

### S1 — The main app can read and write everything the signer keeps (high)

- **Source**: `crates/harden/src/lib.rs` (module doc: "the app itself
  gets no file or network sandbox"), `lock_down(Role::App)`;
  `crates/store/src/lib.rs` (body "plain JSON or sealed");
  `crates/signer/src/phrase.rs`.
- **Issue**: app and signer run as the same OS user and the app has no
  file sandbox, so the network-facing app can open the wallets folder,
  key files and `<config>/Gallium/signer/`.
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

### S6 — The app controls a loopback hole in the signer's sandbox (low)

- **Source**: `crates/signer/src/main.rs` (`--pipe --ledger-emulator
  PORT` → `gallium_harden::allow_loopback_port`), `crates/signer/src/hw.rs`
  (`is_emulated`: only Ledger wallets are refused outside demo).
- **Issue**: the app chooses whether the signer allows TCP to
  `127.0.0.1:PORT` (macOS) and which port. In that mode the signer still
  opens every real wallet except Ledger ones.
- **Impact**: a signer started this way can reach whatever listens on
  that local port.

## Storage

### S7 — `.bak` keeps the old password, or no password, after a change (medium)

- **Source**: `crates/store/src/lib.rs` (`write`: copies the old file to
  `<file>.bak` on every save); compare `crates/store/src/keyfile.rs`
  (`write_key_file` removes its `.bak`: "a copy that still opens with an
  old password would undo changing it").
- **Issue**: changing a wallet's password keeps the previous file as
  `<wallet>.gallium.bak`.
- **Impact**: after a password change the `.bak` still opens with the
  old password; after adding a password to an unencrypted wallet the
  `.bak` holds the keys in plain JSON.

### S8 — Argon2id parameters and slot count come from the file unchecked (low)

- **Source**: `crates/store/src/lib.rs` (`Key32::derive` from
  `enc.params`), `crates/store/src/vault.rs` (`open_password_slot`,
  `open_vault_v1`, `vault_key` loops over every slot).
- **Issue**: `m_kib`, `t`, `p` and the number of password slots are read
  from the file and used before anything is authenticated; no bounds.
- **Impact**: a crafted wallet or key file makes the signer abort
  (memory) or hang (iterations, many slots) when opened.

### S9 — Windows: written files get the folder's default permissions (low)

- **Source**: `crates/store/src/lib.rs` (`write`),
  `crates/hw-trezor/src/store.rs` and `crates/hw-bitbox/src/lib.rs`
  (`write_private`): owner-only `0o600` under `#[cfg(unix)]` only.
- **Issue**: on Windows, wallet files, key files and pairing files
  (Trezor THP host key and credential, BitBox02 Noise key) inherit the
  folder's ACL.

### S12 — Address counts come from the wallet data unchecked (low)

- **Source**: `crates/core/src/persist.rs` (`restore`: `gap_limit` is
  `d.gap_limit.max(1)`; `add_keychain_data`: `derive_to(id, …,
  k.derived[0])` and `[1]`), `crates/core/src/wallet.rs` (`derive_to`
  derives and keeps every address up to the count; `add_account_xpub`,
  `add_multisig` derive up to `gap_limit`). Run by the app on open
  (`crates/gui/src/app.rs`, `add_opened`) and by the signer whenever it
  rebuilds a wallet (`crates/signer/src/wallets.rs`, `OpenWallet::wallet`).
- **Issue**: the gap limit and each keychain's derived counts (`u32`)
  have no upper bound; restoring derives that many addresses per account
  and multisig, synchronously.
- **Impact**: a wallet whose data holds a huge count makes the app and
  the signer hang or run out of memory when it is opened. An encrypted
  wallet's body is authenticated, so this needs its password; a wallet
  without one needs only write access to the file.

## Network

### S10 — Self-signed server certificates are pinned silently on first use (medium)

- **Source**: `crates/chain/src/net.rs` (`Verifier::verify_server_cert`:
  without a pin, a certificate that fails CA checks is accepted and
  learned), `crates/gui/src/app.rs` (`learned_pins` →
  `pin_certificate`, no prompt).
- **Issue**: the first TLS connection to a server without a CA-signed
  certificate pins whatever certificate it gets, without showing its
  fingerprint.
- **Impact**: an attacker on the network at that first connection is
  pinned in place of the server. What the server says is still verified
  (txids, parents, SPV on mainnet), so this gives the attacker the
  powers of a malicious server, not more.

### S11 — A merkle proof that fails is ignored, not treated as a lie (low)

- **Source**: `crates/chain/src/electrum.rs` (`prove`: a branch that does
  not verify is skipped; `report`: unproven → `TxStatus::Mempool`).
- **Issue**: a server that claims a confirmation and sends a branch that
  fails against the checked header is not distinguished from one that
  has not answered yet: no alert, the server is kept.
- **Impact**: provable lying goes unreported; the transaction is shown
  as unconfirmed (as any server-claimed mempool transaction would be).

## Limits of the design

From the server trust model and the code that implements it; they hold
until the design changes.

- **One server can hide transactions** (`chain::multi`): with one server,
  or in *Split* mode (each address asked of one server), that server can
  leave out its addresses' transactions. Only *Compare* with two or more
  servers prevents it.
- **Servers learn addresses**: every address is subscribed in the clear
  to some server; decoys are off (`crates/gui/src/app.rs`,
  `decoys_per_address: 0`). Tor hides the IP address, not the wallet.
- **Test networks have no SPV**: `spv::checkpoint` returns `None` off
  mainnet, so Testnet4/Signet confirmations are the server's word (the
  status line says so).
- **Unconfirmed payments are the server's word**: shown as unconfirmed,
  not spent by automatic selection unless Settings allows it.
- **Protection is at rest only**: an unlocked wallet's secrets are in the
  signer's memory (session-encrypted, `crates/signer/src/vault.rs`);
  hardware wallets are the only keys never on this computer.
