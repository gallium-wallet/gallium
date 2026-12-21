# Gallium — Features

A lightweight, security-focused Bitcoin wallet: Electrum-protocol backend,
clear display of where funds move, first-class coin control and
*compartments* that keep coins from mixing. Rust and Slint, built entirely
in Docker for macOS, Linux and Windows. Version 1.0.0 (in `Cargo.toml`),
GPL-3.0-only.

**Rule for this file: it states only facts found in the source code**
(code, `.slint` files, Cargo manifests, the Makefile and build scripts).
No test results reported by people, no decisions or their dates, no
intentions. Anything else goes elsewhere: ideas to `IDEAS.md`, what is
coming next to `PLAN.md`, results on real devices to `HARDWARE.md`,
test suites, emulators, fuzzing and coverage gaps to `TESTS.md`,
architecture and process boundaries to `ARCHITECTURE.md`. When
something from `PLAN.md` is built, it is described here from the code
and removed there.

## Principles

1. **Clarity over cleverness.** Every transaction, past or about to be
   signed, is shown as a flow: which coins (and compartments) go in, where
   every satoshi goes out, what is change, what is fee.
2. **Coins never mix by accident.** Compartments are enforced by the
   transaction builder and the signer's policy, not just labelled in the UI.
3. **Trust the chain, not the server.** Amounts come from parsing raw
   transactions and their parents; confirmations are checked against merkle
   proofs and a validated header chain.
4. **Keys live in one place.** Only the signer process sees keys,
   passwords and wallet files; the main app has the network and nothing
   secret.
5. **Fast at any size.** 50k–200k transactions must scroll smoothly.
6. **One GUI, many backends.** The GUI does not know whether it talks to
   the demo chain or a real network (apart from the banner).

## Status at a glance

| Area | State |
|---|---|
| Wallets | BIP39 and SLIP-39 seeds, private keys, brain-wallet sweep, watch-only, multisig, hardware wallets |
| Backend | Electrum protocol over TCP/TLS/SOCKS5 (Tor); several servers compared or split; SPV on mainnet |
| Networks | mainnet, Testnet4, Signet (public servers, no SPV checkpoint), regtest, demo |
| Platforms | macOS (Apple Silicon, signed and notarized `.dmg`), Linux and Windows builds (x86-64, aarch64) |
| Hardware | Passport (QR), BitBox02, Trezor (Model One, T, Safe 3, Safe 5, Safe 7), Ledger (Nano S Plus, X, Stax, Flex); emulator suites for BitBox02, Trezor and Ledger |


## Stack

| Area | Choice |
|---|---|
| Language | Rust 2024 edition (toolchain pinned in `rust-toolchain.toml`) |
| Bitcoin | `bitcoin` (rust-bitcoin 0.32); descriptors parsed by our own code (`core::watch`, `core::multisig`), no `miniscript` |
| Seeds | `bip39`; SLIP-39 own implementation (`signer/slip39.rs`) |
| Storage | one JSON file per wallet (`crates/store`): clear header, body plain or sealed with Argon2id + XChaCha20-Poly1305; no database |
| Backend | Electrum protocol 1.4, pipelined JSON-RPC (`crates/chain`) |
| GUI | Slint: declarative `.slint` UI, real OS windows, native menubar on macOS, platform style (Cupertino on macOS, Fluent elsewhere), lazy list models |
| Build | Docker image based on `cargo-zigbuild` (zig + macOS SDK); no host toolchain |

## Architecture

```
crates/
  core/       domain model: keychains, addresses, compartments, wallet
              state, tx summaries, coin selection, builder (PSBT), fee
              bumps, sweep, signing, policy, multisig, BIP21, message
              signing, backup export, server-claim verification
  chain/      ChainSource trait; DemoChain; Electrum client (electrum.rs),
              network transports (net.rs: TCP, TLS, SOCKS5), several
              servers (multi.rs), SPV (spv.rs, shipped checkpoint)
  pipe/       app ↔ signer protocol: framing, messages, session rules,
              both endpoints; no networking crates
  store/      wallet files, vault with slots, key files, wallets folder
  gui/        main app (binary `gallium`): ui/*.slint + Rust controller;
              no keys, no wallet files. `--screenshot DIR` renders every
              window headlessly (`make shots`)
  signer/     Gallium Signer (binary `gallium-signer`): `--pipe` is the
              trusted side (wallets.rs: files and key checks; device.rs:
              screens and flows; vault.rs; keyfiles.rs; hw.rs drivers),
              `--preview` the look
  harden/     process lock-down (Seatbelt, seccomp, Windows mitigations),
              self-check, signer spawning
  camera/     macOS AVFoundation capture for QR devices
  usb/        HID and raw USB (`gallium-usb`), the only crate touching USB
  hw/         `Driver` interface for USB hardware wallets, shared checks
  hw-qr/      BC-UR and QR device profiles
  hw-bitbox/  hw-trezor/  hw-ledger/    one crate per device
vendor/       third-party code kept as is (`trezor-thp`), see VENDORED.md
fuzz/         cargo-fuzz targets
```

`harden` and `camera` are the only crates with `unsafe`.

Rules:
- Everything spends through a PSBT, even single-sig software signing.
- Keys are derived only at signing time, only in the signer.
- The GUI never blocks: sync and generation run on workers and report events.
- Every keychain is a descriptor internally: `wpkh(xprv/84'/0'/0'/<0;1>/*)`;
  WIF → `pkh(K)`, `sh(wpkh(K))`, `wpkh(K)`, `tr(K)`; multisig →
  `wsh(sortedmulti(…))` or `sh(wsh(sortedmulti(…)))`.

## Wallets

One wizard serves New wallet and Import wallet; they differ only in the
first page. Back buttons only; the step bar is not clickable. One wallet
holds several accounts (for example native and nested segwit from one
seed). A hardware wallet's accounts are found, not chosen: all standard
types are looked up, those with history ticked, a fresh one gets Native
SegWit.

- **BIP39 seed** (pipe 5). *Import*: `EnterSeed` → seed words typed only
  on the signer (random order, decoy words, its own shuffleable keyboard,
  completion from the word list), optional passphrase. The signer keeps
  the seed in memory and answers `SeedReady` with the fingerprint and the
  xpubs of accounts 0–4 of BIP44 (`1…`), BIP49 (`3…`), BIP84 (`bc1q…`) and
  BIP86 (`bc1p…`). The app looks them up on the first server
  (`electrum::look_up`: its own connection and Tor circuit; 20 receive +
  20 change addresses; account n+1 only if n has history) and ticks the
  used ones. Another path can be added as typed. Counts and balances are
  the server's word, used only for the ticks. *New*: `NewSeed` → the
  signer collects randomness (200 mouse samples over a pad, 40 keys, each
  event with its nanosecond time hashed into a pool) and mixes it with 32
  OS bytes (SHA-256(tag ‖ OS ‖ pool), so never weaker than either); words
  one per page, three asked back, the passphrase twice if chosen.
  *Create*: `CreateFromSeed` → the signer shows each account's first
  receive address, asks for the file's password and writes the wallet.
  Gap limit per wallet (default 20).
- **SLIP-39 shares** (pipe 6, `EnterShares`): each share typed like seed
  words (its own 1024-word list); the signer shows what is missing (shares
  per group, groups) and combines them (Shamir over GF(256), RS1024,
  Feistel/PBKDF2 with the passphrase); checked against Trezor's reference
  vectors. The wallet has no words to show.
- **Private keys** (pipe 6, `EnterKeys`): WIF keys pasted one at a time
  in a password-style field on the signer, never in the app. Each key is
  looked up in every type it can have (uncompressed: legacy only); used
  types are ticked, else Native SegWit. A private-keys wallet can start
  empty (`CreateEmptyKeys`); keys are imported into it later (Wallet →
  Import private keys…, only into such wallets), and Receive offers
  "New key…" (a fresh key the signer shows for backing up).
- **Sweep private key** (Wallet menu, its own window): finds the key's
  coins and sweeps them into an open wallet. **Brain wallet** (pipe 6,
  `EnterBrain`, sweep only): SHA-256 of the phrase, compressed and
  uncompressed. The app finds the coins (`electrum::unspent`: each parent
  must hash to its txid and pay the script), builds one sweep
  (`core::sweep`) to a fresh address of an open wallet, the signer reviews
  and signs (`SignHeld`), the app broadcasts. Nothing is saved.
- **Watch-only**: xpub/ypub/zpub (and tpub/upub/vpub) with an optional
  origin `[fingerprint/path]`; descriptors `pkh`/`sh(wpkh)`/`wpkh`/`tr`
  with `/<0;1>/*` (checksum checked) and `wsh(sortedmulti(…))`; single
  addresses (P2PKH, P2SH treated as nested segwit, P2WPKH, P2TR). Created
  and extended through the signer, which shows each account's first
  address and each address before adding it (Wallet → Watch xpubs or
  addresses…). Watch-only wallets build unsigned transactions; they are
  spent by Copy PSBT / Paste signed PSBT.
- **Watched addresses in a wallet with keys** have no key: their coins
  cannot be spent, frozen or received to, are marked "watched only" and
  sit outside the balance on a "Watched" line (dashboard, status bar). An
  unconfirmed spend from one is checked against the key revealed in its
  input.
- **Multisig** (pipe 6 and 11, `core::multisig`): `sortedmulti` behind
  P2WSH or P2SH-P2WSH, 2 to 15 keys; see "Multisig".
- **Hardware wallets**: see "Hardware wallets".

Every wallet's network is fixed at creation and shown in the title bar.
Demo wallets are flagged and open only with `--demo` (and real ones only
without it).

## Compartments and coin control

- Every address belongs to one compartment; coins inherit it (a coin can
  be reassigned on its own).
- The builder refuses inputs from more than one compartment unless the
  user ticks "Allow mixing for this transaction" and confirms it; the
  signer's policy refuses mixing as well unless that rule is off.
- Change goes to a fresh change address of the source compartment, same
  script type as the inputs where possible. It can be split into N
  outputs (fresh addresses, uneven random amounts; default in Settings,
  per transaction in Send).
- Coin control is the default send flow; automatic selection never
  crosses a compartment. Unconfirmed payments from others are not spent
  unless Settings allows it (own unconfirmed change is).
- Freeze coins and addresses; incoming coins below a threshold (Settings,
  "Auto-freeze incoming below") are frozen once when first seen.
- Each compartment has a colour (presets or any `#rrggbb`); address and
  coin rows are tinted with it; change shows as "segwit change" etc. in a
  Type cell striped in that colour.

## Sending

- **Send tab**: recipients, fee rate, coin choice, change split, RBF on by
  default (Settings). BIP21 `bitcoin:` links pasted into Send fill in
  address, amount and label; unknown `req-` parameters are refused.
- **Fee warnings**: above a fee rate and above a fee percentage (both in
  Settings) the builder warns; the signer's policy refuses past its own
  limits.
- **Fee bumps** (`core::bump`): increase fee and cancel (RBF, BIP 125
  rules, extra coins only from compartments already spent, confirmed only)
  and speed up with a child (CPFP, priced for the pair). Built from the
  wallet's own copy of the transaction, never from server data.
- **Review dialog** combines signatures: Sign (this wallet), sign with
  another open wallet holding a key, sign on a hardware wallet per key,
  Copy PSBT / Paste signed PSBT. Multisig signers are steps; the next
  starts by itself.
- **Load transaction** (Tools): a PSBT (base64 or hex) or raw hex;
  previews any transaction, signs a cosigner's PSBT in its own window,
  copies raw hex. Raw hex is said to hold no partial signatures.
- **Broadcast**: the returned txid must equal the computed one.

## History and display

- **Tabs** per open wallet (+ follows the open tabs, a new wallet's tab
  comes forward); in each: History, Send, Receive (Receiving/Change
  sub-tabs), Addresses, Coins, Compartments.
- **History** opens with a dashboard (balance, unconfirmed, frozen,
  watched, count) and a balance-over-time step chart (240 columns, min/max
  per column, hover tooltip). Rows show a confirmations column; replaced
  and cancelled transactions sit before their replacement and are not
  pending.
- **Flow view** for every transaction and for review: inputs (compartment,
  address, amount) → outputs (external / change / own receive) and fee
  (sats, sat/vB, % of amount), drawn as a Sankey flow with QR codes.
- Addresses grouped in 4s, first and last group emphasised.
  Double-clicking an address lists its transactions (its share of each).
  Lists select like desktop lists (click, Ctrl/⌘, Shift, right-click) with
  resizable, sortable columns; "spend from" works on selected coins and
  addresses.
- **Information window** (Wallet): keychains as copyable keys, backups
  (see "Key storage").
- **Menus**: macOS menubar (File, Wallet, View, Tools, Help) and the ☰ app
  menu (Wallet, Tools, View submenus, Settings, Lock wallet, About, Quit);
  wallet-only items are hidden while no wallet is open; Lock wallet closes
  it. Amounts in BTC or sat. About carries a text credit for Slint.
- **Security alerts** (Tools, and a ⚠ count in the status bar) as a list.
- **Performance**: per-transaction summaries (net per compartment, fee,
  running balance) computed in memory when a wallet loads; virtualized
  tables lay out only visible rows.

## Server trust model

The Electrum server is never trusted; everything it says is verified or
marked unverified (`core::verify`, wallet events):

| Server claim | How it is checked |
|---|---|
| A transaction | Identified by the txid the wallet computes; fetched by txid and dropped unless it matches. |
| Input amounts | Only from parents whose computed txid matches the input; mismatches are ignored and raise an alert. Segwit v0/taproot signatures commit to amounts; legacy inputs carry the full parent in the PSBT. |
| An unconfirmed spend of our coins | Every such input must be validly signed by our key (ECDSA/Schnorr checked locally), else rejected with an alert. |
| Our own transactions | Recorded locally at broadcast with their verified parents; "dropped" claims only flag them. |
| Double spends | Resolved locally: confirmed > our own (newest wins) > others. A validly signed spend this wallet did not make raises an alert (seed used elsewhere?). |
| Confirmations (mainnet) | Merkle proof against checked headers (below). Until proven, a transaction is unconfirmed and the status line counts it. Test networks: the server's word, said in the status line. |
| Fee estimates | Median across servers; high rates warned about. |
| Broadcast | Returned txid must equal the computed one. |
| Amounts | Anything above 21 M BTC is refused everywhere. |

**SPV** (`chain::spv`): the app ships `checkpoints/mainnet.bin` (the
header at a recent height C plus the hash of every 2016th block), made by
`examples/spv_checkpoint.rs` from a full check of every header since
genesis (links, proof of work, difficulty adjustments, median time) and
compared with two block explorers. Headers after C must extend it under
those rules; a block before C is checked by linking its headers to the
next listed hash (electrs has no `cp_height`). Proofs are saved with the
wallet; those within 6 blocks of the tip are rechecked on each connection.

**Connections**: TCP, TLS (CA-signed, or self-signed pinned on first
use), SOCKS5 proxy/Tor with names resolved by the proxy, `.onion`
servers, one Tor circuit per wallet. Resync starts from the transactions
in the wallet file; only new ones are fetched. Reconnects by itself.
Servers have a network; a wallet uses the first servers of its own.
Test networks come with public TLS servers (Testnet4:
blackie.c3-soft.com:57010, fulcrum.theuplink.net:60002; Signet:
mempool.space:60602). `cargo run -p gallium-chain --example
electrum_probe -- HOST:PORT ITEM…` syncs a watch-only wallet from the
command line.

**Several servers** (`chain::multi`): Settings → "Use at once N servers
per wallet". Each server has its own connection, checked header chain and
Tor circuit; reports are merged (new once any server lists a
transaction, confirmed once any proves it, dropped once none lists it;
highest checked tip; median fee estimates); a server behind or on
another branch is named in the status line.
- *Compare*: every server is asked about every address, so one server
  can no longer hide a transaction.
- *Split*: each address goes to one server by
  rendezvous hashing with a per-installation key (`privacy_key`); every
  session asks the same server, so none collects the whole wallet over
  time; adding or removing a server moves only its share.

What a malicious server can still do: hide transactions (unless several
servers compare) and learn addresses (own server, Tor, split).

## Signer (trusted side)

Gallium runs as two processes with no overlap:

| | Main app | Gallium Signer |
|---|---|---|
| Network | yes | **never** (no networking crates; OS sandbox denies sockets) |
| Wallet files | not read or written (no file sandbox yet) | reads and writes them |
| Passwords, keys | never | only here |
| Hardware wallets (USB, camera) | never | yes |
| Shows | history, balances, Send form | every password prompt, transaction review, receive address, seed words, private key |

- **Passwords**: one per wallet, typed only on the signer (its own
  keyboard available; no OS keystrokes), always under the
  per-installation **security phrase** ("missing? don't type"). A wallet
  may have no password: the signer warns ("Anyone who gets the file can
  spend the coins") and such a file opens in the background without
  bringing the signer up. Passwords are set and changed only on the signer.
- **Open**: the app asks; the signer decrypts and sends only the public
  view (xpubs, addresses, labels, compartments, cached history).
- **Save**: metadata edits arrive as validated requests; the history
  cache as an opaque blob the signer seals without parsing (server data
  never reaches the signer's parsers). Saves cannot change a wallet's
  keys, devices or policy.
- **Review**: every outgoing transaction is reviewed on the signer,
  whatever signs it, from the PSBT alone (`core::device`): ownership by
  derivation, amounts from full parents, change proven by derivation.
  Hold ✓ to sign. Addresses are derived and shown (QR, grouped, path,
  compartment) by the signer, never taken from the app.
- **Policy** (`core::policy`, in the wallet file, never sent to or taken
  from the app): keep compartments apart (on), most per transaction, most
  per 24 hours, highest fee rate (500 sat/vB), highest fee as % of the
  amount (10 %); zero is no limit. A breaking transaction is refused with
  each broken rule. Limits are changed only in the signer's Settings.
- **Approval log**: every signed transaction (time, txid, sent, fee,
  recipients) and message, last 1000 in the wallet file, in its own window
  (≡ → Approvals…). The signature goes to the app only after the entry is
  on disk.
- **Rename and delete** (start screen, pipe 10): only wallets not open.
  Rename changes the name inside the file (file name stays), re-saving
  with the same key after the password (the header is authenticated).
  Delete: type the name in the app, hold ✓ on the signer; the file and
  its `.bak` move to the wallets folder's `deleted/` with the time in the
  name.
- **Export private keys** (pipe 14): Addresses → Export private key… (one
  or all selected). The signer asks once (hold ✓) and lists `address
  type:WIF` in a window of its own to copy from; keys never reach the
  app. Only for single keys it holds (not hardware, multisig, watched).
- **Start screen and "+" window** list the wallet files with Open, Import
  and New; the app opens nothing by itself.
- **Look**: a virtual hardware device in a frameless window (skins:
  Graphite, Titanium, Signal Orange, Paper), ✕/✓ buttons, hold-to-sign,
  keyboard drawer. Hidden until a request (or a new security phrase),
  then brought to the front. ≡ menu: theme, Settings… (what the OS
  enforces, each open wallet's policy, camera), Approvals…. Packaged as
  `Gallium.app/Contents/Helpers/Gallium Signer.app` (own icon).
- **Lock-down** (`crates/harden`, first thing in `main`). Signer on macOS:
  Seatbelt (`deny network*`, `process-exec*`, `process-fork`),
  `PT_DENY_ATTACH`; Linux: seccomp (only `AF_UNIX` sockets, no `execve`,
  no `io_uring`); Windows: no extension-point, remote or low-label DLLs.
  Both processes: no core dumps, not dumpable on Linux, hardened runtime
  on macOS (no entitlements but the camera: no debugging, no injected
  libraries, no `DYLD_*`). The signer finds its folder from the OS account
  (`getpwuid_r`, Roaming AppData), not `$HOME`/`$XDG_CONFIG_HOME`. It is
  started with responsibility disclaimed (`harden::spawn`, posix_spawn).
  `gallium-signer --self-check` prints what the OS enforces (exit 1 if
  something is off); the signer's Settings show the same.
- **Pipe** (`crates/pipe`): stdin/stdout of the child (`gallium-signer
  --pipe`), length-prefixed JSON (4-byte big-endian, at most 64 MiB,
  unknown fields rejected), identical on all platforms, no rendezvous
  point. The first call is `Hello` with `pipe::VERSION` (now 14; app and
  signer must match); call ids strictly increase; any rule break ends the
  session and the app starts a new signer. The signer quits when stdin
  closes; the app kills it after 3 s otherwise. The status bar shows its
  state (click: show or restart).
- **Protocol versions**: 5 seed entry; 6 shares, keys, brain, multisig;
  7 `ScanAccounts`; 8 `DeviceAccounts`; 9 `ShowAddress { on_device }`,
  `OpenWallet { quiet }`; 10 rename, delete; 11 hardware multisig
  (`DeviceKey`, `key` on sign and show address); 12 slots and key files;
  13 `KeyFilePassword`; 14 `ExportKeys` / `KeysExported`.

## Key storage

- **Wallet file** (`<name>.gallium`): clear header, body plain JSON or
  sealed (Argon2id + XChaCha20-Poly1305); a `.bak` of the previous save.
- **Vault** (`core::persist::SealedVault`, `store::vault`): the secrets
  sealed (XChaCha20-Poly1305, AAD `gallium-vault-v2` + a context) under a
  random vault key; each `Slot` wraps that key with its `factors` (all
  needed); any slot opens it. Only the `password` factor exists (Argon2id,
  own salt). Vaults from before slots are re-sealed on open.
- **Key files** (`store::keyfile`, `signer/keyfiles.rs`, pipe 12):
  `<label>-<id8>.gallium-key`, JSON `{header, vault}`; header (clear, so
  files list without unlocking): format, version, random id, network,
  master fingerprint, label; id, network and fingerprint are the vault's
  context. Always a password. New ones go to `<config>/Gallium/keys`; the
  signer also finds them in `Gallium Keys` at the top of every mounted
  drive. A wallet names its key file like a device (`device` or
  `key_devices[fp]` = `"keyfile:<id>"`) and holds no copy of that seed;
  unlocking asks the wallet's password, then the key file's ("not found:
  connect its drive"). In the wizard: "Keep the seed in: the wallet file
  / a key file of its own"; Import → Seed words → "A Gallium key file";
  multisig rows can be key files.
- **Key file password** (pipe 13): Wallet → "Password of key file
  [fp]…" replaces its password slots (vault key unchanged) and leaves no
  `.bak`.
- **Backup / use elsewhere** (`core::backup`, Information window): per
  account its SLIP-132 key for Electrum (zpub/ypub; none for Taproot) and
  descriptor; per multisig each key as Zpub/Ypub, the descriptor and a
  Coldcard-style setup file (reads back with `parse_import`). Public data
  only.
- Decrypted secrets stay in the signer's memory session-encrypted until
  the wallet is locked or closed, and are zeroized.

## Multisig

- **Wizard** ("Multisig vault", its own card in New and Import): Start →
  Keys → Finish. Keys: "+ New seed", "+ Seed words" (on the signer, BIP48
  m/48'/coin'/account'/script', `SeedKey`), "+ Hardware wallet" (BitBox02,
  Trezor, Ledger; `DeviceKey`), "+ Public key" (`[fp/path]xpub`), "+ Key
  file", or a pasted descriptor. The threshold follows the keys as a
  majority until set by hand. Refused: two keys with one fingerprint.
  Warned: m = n, 1 of n, several signer seeds in one file.
- **Import** (`multisig::parse_import`): descriptors (Sparrow, Specter,
  Nunchuk, Bitcoin Core; `/**` too), Coldcard-style setup files (Coldcard,
  Passport, Keystone) and BSMS 1.0 records (first address checked). Each
  key then says where it is (elsewhere, seed words here, a device, a key
  file here) and must match at its own path.
- **Signing**: the signer adds a signature per key it holds and finalizes
  once there are enough; change is ours only if the wallet's own policy
  derives it; inputs are checked in CHECKMULTISIG order. The descriptor is
  shown at the end of the wizard and in Information. A multisig key can be
  copied to send to a cosigner.
- **On hardware wallets** (pipe 11): driver calls `key`, `sign_multisig`,
  `show_multisig_address`; `check_signatures` also checks P2WSH /
  P2SH-P2WSH signatures before any are taken. Trezor: no registration;
  `MultisigRedeemScriptType` on inputs and change (LEXICOGRAPHIC order).
  BitBox02: registered on first use (names made unique), signed with
  `force_script_config`. Ledger: wallet policy registered on first use
  (name ≤ 16 ASCII), HMAC kept by policy id in
  `<config>/Gallium/signer/ledger.json`. The wallet file's `key_devices`
  (fingerprint → device) is set only by the signer. "Sign on Trezor [fp]"
  and "Show on Trezor [fp]" per device key. Each emulator suite makes and
  spends a 2-of-3.

## Hardware wallets

All devices are driven by the signer (USB, camera); the main app knows
device ids and names only (`core::types::DEVICES`: passport, bitbox02,
trezor, ledger). The device screen is the trust anchor. The signer's
review and policy always come first, and every signature a device returns
is checked against the PSBT's own sighash (`gallium_hw::check_signatures`)
for exactly the reviewed transaction before it is kept.

| Device | Transport | Library | Test suite |
|---|---|---|---|
| Foundation Passport | animated QR (BC-UR) both ways, macOS camera | `gallium-hw-qr`, `crates/camera`, Vision / `rqrr` | none |
| BitBox02 | USB HID, Noise pairing | `bitbox-api` over `gallium-usb` | `make sim` |
| Trezor Model One, T, Safe 3, Safe 5 | USB (raw; HID for old Model One firmware), protocol v1 | own driver | `make trezor-sim` |
| Trezor Safe 7 | USB, THP (Noise XX) | own driver, vendored `trezor-thp` | `make trezor-sim` |
| Ledger Nano S Plus, X, Stax, Flex | USB HID (APDU) | `ledger_bitcoin_client` 0.8, Bitcoin app 2.x | `make ledger-sim` |

- **Crates**: `hw` (`Driver`: present, accounts,
  sign, show_address, key, multisig calls; `Prompt`s; `Ui::cancelled` lets
  ✕ stop; one whole session per call on a worker thread); `usb` (HID via
  `hidapi`, raw USB via `nusb`, no libusb); `hw-qr` (BC-UR, one `Profile`
  per QR device: only `PASSPORT`); `hw-bitbox`, `hw-trezor`, `hw-ledger`.
  In the signer `hw.rs` maps ids to drivers, each behind a cargo feature.
- **PINs**: BitBox02, Ledger and newer Trezors on the device (the signer
  says so); Trezor Model One: scrambled on the device, a blank 3×3 grid on
  the signer (positions only).

### Foundation Passport (pipe 7)

- **Camera** (`crates/camera`, macOS): AVFoundation through `objc2`, every
  video device the system lists (built-in, USB, Desk View, Continuity
  Camera). Luma plane only; newest frame wins. QR codes read on a worker
  with Vision (`VNDetectBarcodesRequest`, better on real pictures of a
  screen), `rqrr` as fallback. Camera chosen in the signer's Settings;
  `gallium-signer --cameras` lists them, `--camera-test [id]` counts
  frames. Both bundles carry `com.apple.security.device.camera` (macOS
  judges camera access by the outermost bundle).
- **UR** (`gallium-hw-qr`): fountain-coded parts in any order, headers
  checked before allocating (≤ 20 000 parts, 4 MiB); progress counts
  fragments rebuilt. Account exports: `crypto-account`, `crypto-output`,
  `crypto-hdkey` (both tag sets) and Coldcard-layout JSON (Passport →
  Sparrow, 46 codes; Passport → Envoy, 11 codes, suggested). Keys checked
  for network, depth and origin; multisig entries skipped. PSBTs both
  ways as `crypto-psbt`: 60-byte fragments, low error correction, 250 ms
  per code. Fuzz target `ur`.
- **Wizard**: Hardware → Passport → "Open camera on the signer"
  (`DeviceAccounts`) → lookup and ticks → each account's first address,
  then the same address as a QR code for Passport's Verify Address →
  wallet with `device: "passport"`.
- **Signing**: review from the accounts' public keys
  (`device::review_accounts`), PSBT out as animated QR, signed one read
  back; only its signatures and final scripts are taken
  (`device::take_signatures`). Message signing works too.

### BitBox02 (pipe 8)

- Wizard: plug in, unlock, on first use compare the pairing code on both
  screens. Reads segwit, nested and taproot accounts 0–4 (no P2PKH
  single-sig on the BitBox02).
- Signing: the PSBT needs previous transactions of non-taproot inputs
  (the builder adds them). Show address on the device too.
- Pairing kept in `<config>/Gallium/signer/bitbox02.json` (owner-only, no
  wallet keys).
- `make sim`: the firmware simulator (x86-64 in Docker, checksum pinned)
  and `crates/hw-bitbox/examples/simulator.rs` (pairing, accounts, address,
  signed PSBT, 2-of-3).

### Trezor

One driver (`crates/hw-trezor`, id `trezor`) on a hand-written subset of
Trezor's protobuf messages (`proto.rs`, prost), not `trezor-client`.

- **Two wires, one set of messages**: Safe 7 speaks only THP; the others
  v1 (`?##`). The driver sends a v1 Cancel first (THP firmware answers
  "invalid protocol"). Above the wire everything is shared.
- **THP** (`thp.rs`): `vendor/trezor-thp` at trezor-firmware 92bae02,
  Noise XX (X25519, AES-GCM, SHA-256). Pairing by code entry: 6 digits
  from the Safe 7 typed on the signer, CPace (`cpace.rs`: Elligator 2,
  constant-time with `crypto-bigint`); the Trezor's commitment is checked.
  The credential (no autoconnect: each later connection is confirmed on
  the device) is kept in `<config>/Gallium/signer/trezor.json`.
- **Passphrase**: on the device where possible; Model One on the signer's
  password page. Sessions are kept between calls (v1 `session_id`; THP the
  whole channel, resumed on reconnect), so the passphrase and PIN are asked
  once; a failed call drops the session.
- **Accounts**: legacy, nested, segwit, taproot (where the firmware has
  it), xpub/tpub forced. **Signing** via `SignTx` (inputs by path, change
  by path, previous transactions from `non_witness_utxo`). Show address
  and message signing (legacy, nested, segwit).
- `make trezor-sim [MODELS="…"]`: release emulators (core 2.13.2, legacy
  1.15.0, pinned) in Docker, the Safe 7 with Tropic Square's `tvl` model;
  `examples/emulator.rs` checks accounts, address, message, a four-input
  PSBT, PIN grid, pairing and credential reuse, passphrase once, for all
  five models.

### Ledger

`crates/hw-ledger` (id `ledger`), Ledger's `ledger_bitcoin_client`
(synchronous, paranoid address checks) over our own HID framing.

- Waits until the device is unlocked and "Bitcoin" (or "Bitcoin Test")
  is open. Accounts as the app's default wallet policies (nothing
  registered). Signs once per account the inputs come from; mixing
  accounts makes the app warn about "external inputs". Show address and
  message signing (legacy, nested, segwit).
- `make ledger-sim`: builds Bitcoin app 2.4.2 from a pinned commit, runs
  it in Speculos and `examples/speculos.rs` (accounts, addresses, message,
  one transaction per type, 2-of-3).
- **Demo mode with the emulator**: `make ledger-emulator`, then `gallium
  --demo --ledger-emulator 9999`; the signer's sandbox allows TCP to
  127.0.0.1:9999 only (macOS); wallets from it are demo wallets and get
  two demo payments per account.

## Message signing

Sign / verify message (Tools), on the signer: legacy "Bitcoin Signed
Message" with BIP-137 headers for P2PKH, nested and native segwit;
verification accepts the Electrum/Trezor segwit convention. Works with
the software signer, Passport, BitBox02, Trezor and Ledger (no taproot without BIP-322).

## Demo mode

`--demo`: `DemoChain` implements `ChainSource`; keys and signing are real,
only the chain is simulated (mainnet-format addresses, red DEMO banner,
nothing broadcast). File → New demo wallet…. `demo::generate_history`
fills large histories for screenshots and benchmarks. The screenshot
tool (`make shots`) drives the simulated chain directly; there is no demo
controls window.

## Testing and fuzzing

- Unit and integration tests across the workspace (`make check`).
- Emulator suites per device (`make sim`, `make trezor-sim`, `make
  ledger-sim`), see "Hardware wallets".
- **Fuzzing** (`fuzz/`, cargo-fuzz on a pinned nightly; `make fuzz
  [FUZZ=target] [FUZZ_SECONDS=n]`, crashes in `fuzz/artifacts/`):
  `pipe_signer`, `pipe_app`, `psbt` (review, sign, finalize, combine;
  single key and 2-of-3), `wallet_data`, `watch_text`, `chain_events`,
  `spv`, `slip39`, `ur`, `electrum` (a whole session against a scripted,
  sometimes lying server), `electrum_oneshot`. `seed_corpus` writes a
  corpus of real inputs first.

## Build and release

Everything builds in Docker (`make`, see the Makefile header; steps in
`packaging/build/`). macOS is cross-compiled with zig and the macOS SDK
and signed on the Mac, inside out, with the hardened runtime: ad hoc by
default; with `SIGN_IDENTITY="Developer ID Application: …"` for any Mac
(secure timestamp); with `NOTARY_PROFILE=<profile>` also notarized and
stapled. The build ends with the signer's `--self-check`. Linux and
Windows builds write `SHA256SUMS`. Linux loads fontconfig at run time.

Releases: `make dmg` packs `dist/Gallium-<version>.dmg`. The version lives
in `Cargo.toml` only (`make version [V=X.Y.Z]`); a release needs a clean
tree, takes the next patch version if the current one is tagged, and tags
`v<version>` when done.

