# Gallium — plan

A lightweight, security-focused Bitcoin wallet: Electrum-protocol backend, clear
display of where funds move, first-class coin control and *compartments* that
keep coins from mixing. Rust, egui, built entirely in Docker for macOS, Linux
and Windows.

## Principles

1. **Clarity over cleverness.** Every transaction — past or about to be signed —
   is shown as a flow: which coins (and compartments) go in, where every satoshi
   goes out, what is change, what is fee.
2. **Coins never mix by accident.** Compartments are enforced by the transaction
   builder, not just labelled in the UI.
3. **Trust the chain, not the server.** Amounts come from parsing raw
   transactions and their prevouts; confirmations are checked against merkle
   proofs and a validated header chain.
4. **Fast at any size.** 50k–200k transactions must scroll smoothly.
5. **One GUI, many backends.** The GUI does not know whether it talks to the demo
   chain, regtest, testnet or mainnet (apart from the banner).

## Stack

| Area | Choice |
|---|---|
| Language | Rust (pinned in `rust-toolchain.toml`) |
| Bitcoin primitives | `bitcoin` (rust-bitcoin), later `miniscript` for descriptors/multisig |
| Seeds | `bip39`; Electrum seed format later |
| Storage | SQLite (`rusqlite`) from milestone 1; secrets sealed with Argon2id + XChaCha20-Poly1305 |
| Backend | Electrum protocol (TCP/TLS/Tor), batched JSON-RPC; `bdk_chain` evaluated in a spike |
| GUI | Slint (declarative `.slint` UI, real OS windows, native menubar on macOS, platform style: Cupertino on macOS, Fluent elsewhere), lazy list models for 200k-row tables |
| Lightning (late) | swaps first, then `ldk-node` + LSP |
| Build | Docker image based on `cargo-zigbuild` (zig + macOS SDK) — no host toolchain |

## Architecture

```
crates/
  core/    domain model: keychains, addresses, compartments, wallet state,
           tx summaries, coin selection, tx builder (PSBT), signing,
           message signing, chain event types
  chain/   ChainSource trait; DemoChain (simulated chain); ElectrumClient
           (electrum.rs: TCP, pipelined JSON-RPC on its own thread)
  pipe/    the app ↔ signer protocol: framing, messages, session rules,
           both endpoints (no networking crates; the signer uses it)
  store/   wallet files (Argon2id + XChaCha20-Poly1305), keys vault,
           wallets folder; SQLite and BIP-329 labels later
  gui/     Slint app (binary `gallium`): ui/*.slint + Rust controller;
           no keys, no wallet files: everything secret goes through the
           signer (`signer.rs`). `--screenshot DIR` renders every window
           headlessly (./build.sh shots)
  signer/  Gallium Signer (binary `gallium-signer`): `--pipe` is the
           trusted side (wallets.rs: files and key checks; device.rs:
           screens and flows; vault.rs; phrase.rs), `--preview` the look
later:
  ln/      Lightning
  cli/     scripting/debug CLI
```

Rules:
- Everything spends through a PSBT, even single-sig software signing.
- Keys are only derived at signing time; the GUI never holds private keys.
- The GUI never blocks: sync/generation runs on workers and reports events.
- Internally every keychain is (or will be) a descriptor:
  `wpkh(xprv/84'/0'/0'/<0;1>/*)`, imported WIF → `pkh(K)`, `sh(wpkh(K))`,
  `wpkh(K)`, `tr(K)`; multisig → `wsh(sortedmulti(...))`.

## Wallet types and addresses

- **Seed**: BIP39 (+ passphrase), presets BIP44 (`1…`), BIP49 (`3…`),
  BIP84 (`bc1q…`), BIP86 (`bc1p…`); custom paths, accounts, gap limits;
  discovery scan of common paths. Electrum seed format later.
- **Raw keys**: import any number of WIF keys; choose script types per key
  (uncompressed keys → P2PKH only). Sweep is a separate action.
- **Watch-only** (done): xpub/ypub/zpub (and tpub/upub/vpub) with an
  optional key origin `[fingerprint/path]`; single-key descriptors
  `pkh`/`sh(wpkh)`/`wpkh`/`tr` with `/<0;1>/*` (checksum checked); single
  addresses (P2PKH, P2SH, P2WPKH, P2TR; P2SH is treated as nested segwit,
  which only matters for fee estimates). Plain xpubs derive a script type
  chosen by the user. Created and extended through the signer, which shows
  each account's first receive address and each address before adding it.
  Watched addresses have no key: their coins are never spent, and an
  unconfirmed spend from one is checked against the key revealed in the
  input (it must hash to the address). P2WSH/multisig comes with M5.
- **Multisig**: `wsh`/`sh-wsh`/`sh` sortedmulti, cosigner xpubs, PSBT round
  trips (M5).

## Compartments

- Every address belongs to one compartment; UTXOs inherit it (a UTXO can be
  reassigned individually).
- The builder refuses inputs from more than one compartment unless the user
  explicitly overrides (typed confirmation; recorded with the transaction).
- Change goes to a fresh change address owned by the source compartment, with
  the same script type as the inputs where possible. Optionally split into
  N outputs (fresh addresses, uneven random amounts; default in Settings,
  per transaction in Send) so the change is not one obvious output.
- Coin control is the default send flow. Automatic selection never crosses a
  compartment boundary.
- Freeze coins/addresses; unsolicited tiny UTXOs (dust attacks) are frozen
  automatically.
- Address reuse and look-alike addresses (address poisoning) are flagged.
- Privacy: with public servers, optionally one connection/Tor circuit per
  compartment.
- Each compartment has a colour (presets or any #rrggbb). Address and coin
  rows are tinted with it; change shows as "segwit change" etc. in a Type
  cell striped in that colour.

## Server trust model

The Electrum server is never trusted; everything it says is either verified
or treated as unverified. Implemented in `core` (wallet + `verify.rs`) and
exercised by the demo's "lying server" buttons:

| Server claim | How it is checked |
|---|---|
| A transaction | Identified by the txid the wallet computes itself; the server cannot alter it. |
| Input amounts (fees, flow view, signing) | Only from parent transactions whose computed txid matches the input; mismatching parents are ignored and raise an alert. Segwit v0/taproot signatures also commit to input amounts; legacy inputs carry the full parent in the PSBT. |
| An unconfirmed spend of our coins | Every such input must be validly signed by our key (ECDSA/Schnorr checked locally); otherwise rejected with an alert. A fake "replacement" of our transaction is impossible without our keys. |
| Our own transactions | Recorded locally before/at broadcast, together with their verified prevouts. The server cannot delete or swap them; "dropped" claims only flag them. Fee bumps (**done**, `core::bump`) are built from this local copy and the wallet's own coins, never from server-supplied transactions. |
| Double spends | Resolved locally: confirmed > our own (newest wins, i.e. our fee bump) > others. A validly signed spend of our coins that this wallet did not make raises an alert (seed used elsewhere?). |
| Unconfirmed incoming payments | Shown as unconfirmed and not spent by automatic coin selection (configurable). |
| Server's transactions (`ElectrumClient`) | Fetched by txid and dropped unless the computed txid matches; parents fetched too, so input amounts are verified. |
| Confirmations (**done** on mainnet) | Merkle proof against checked headers. The app ships a checkpoint (`crates/chain/src/checkpoints/mainnet.bin`): the header at a recent height C plus the hash of every 2016th block, made by `examples/spv_checkpoint.rs` from a full check of every header since genesis (links, proof of work, difficulty adjustments, median time) and compared with two block explorers. Headers after C must extend it under those rules; a block before C is checked by linking its headers to the next listed hash (electrs has no `cp_height` proofs). Until proven a transaction is reported unconfirmed and the status line counts it. Proofs are saved with the wallet; those within 6 blocks of the tip are checked again on each connection. A valid inclusion proof implies miners validated the signatures. Several servers' checked chains are compared (see below). Still open: refreshing the checkpoint each release; testnet/signet checkpoints (there, confirmations are the server's word, said in the status line). |
| Broadcast | The returned txid must equal the computed one. |
| Fee estimates (milestone 2) | Bounded and compared across servers; high fees warned about (configurable thresholds). |

What a malicious server can still do: hide transactions (mitigated by
multiple servers or your own server) and learn your addresses (privacy:
own server, Tor, per-compartment connections).

**Several servers and decoy addresses (done, `chain::multi`).** Settings →
"Use at once N servers per wallet" (the first N of its network). Each
server has its own connection, checked header chain and Tor circuit; their
reports are merged (new once any server lists a transaction, confirmed once
any proves it, dropped once none lists it; highest checked tip; median fee
estimates), and a server behind the others or on another branch below the
tip is named in the status line. Two ways to use them:
- *Compare*: every server is asked about every address, so one server can
  no longer hide a transaction.
- *Split* (user's request 2026-12-18): each address goes to one server,
  picked by rendezvous hashing with a per-installation key
  (`privacy_key` in settings). Nothing records who got what, yet every
  session asks the same server, so no server collects the whole wallet
  over time; adding or removing a server moves only its share.
- *Decoys* (**paused** 2026-12-18: the code is in `chain::multi`, but the
  app does not offer or use it). Tested live it cost the server too much:
  dozens of `id_from_pos` lookups (a block read each) per usable decoy,
  and a decoy on a busy address stalled electrs until it was restarted.
  The user's own idea for picking it up again: no big batch, just one
  decoy address added every few minutes, kept for later sessions. As
  built (0–3 per address, two servers or more): real addresses from
  past blocks (fixed height window per network), chosen by the same key,
  subscribed and fetched like the wallet's but never reported. A decoy's
  transaction is looked up (`id_from_pos`) on a different server than the
  one that subscribes it. Found decoys are cached per wallet in
  `<config>/Gallium/decoys/` so later sessions subscribe them in one batch
  with the wallet's own (they are not the wallet's addresses, and the
  routing is recomputed, not stored). Busy addresses are avoided (no
  consolidations or batch payouts, no address reuse visible from the
  inputs); a decoy the server refuses is ignored, and a server that fails
  twice before it is up while it has decoys drops them. Cost: lookups take
  1–2 s each on electrs, so the first sync waits up to 30 s for decoys and
  finds the rest in the background.

## Signer process (trusted side)

Gallium runs as two processes with no overlap:

| | Main app | Signer (`Gallium Signer`) |
|---|---|---|
| Network | yes | **never** (no networking crates; OS sandbox denies sockets) |
| Wallet files | **never** (self-sandboxed out of the wallets folder) | reads and writes them |
| Passphrase, keys | never | only here |
| Hardware wallets (USB, camera for QR) | never | yes |
| Shows | history, balances, Send form | every password prompt, every transaction review, receive addresses, seed words |

- **One passphrase per wallet**, typed only on the signer (device keyboard
  available; no OS keystrokes), always under the per-installation
  **security phrase** ("missing? don't type"). Argon2id once, then HKDF into
  a *file key* and a *vault key*. Neither leaves the signer. Every wallet
  type is encrypted, including watch-only and hardware-wallet ones.
- **One file per wallet** (plus seed words on paper): outer layer with the
  file key, keys vault with the vault key.
- **Open**: the main app asks; the signer prompts, decrypts and sends only
  the public view (xpubs, addresses, labels, compartments, cached history).
- **Save**: the main app sends changes: metadata edits as validated
  requests, the history cache as an opaque blob the signer encrypts without
  parsing (server data never reaches the signer's parsers).
- **Every outgoing transaction is reviewed on the signer**, whatever signs
  it: virtual signer (signs), Trezor/BitBox (signer review, then the
  device's own), Passport (signer review, animated QR out and in),
  watch-only (review, then PSBT export). Review and signing work from the
  PSBT alone (`core::device`): ownership by derivation, amounts from full
  parents, change proven by derivation.
- **Addresses on the trusted screen**: new receive addresses and selected
  addresses are derived and shown (QR, grouped, path, compartment) by the
  signer, never taken from the main app; hardware wallets can also show
  them. Coin amounts/confirmations are shown as "reported by the wallet".
- **Policy lives in the signer** (done, `core::policy`): per wallet, in
  the wallet file next to the vault, never sent to the main app and never
  taken from it (a save carrying one is refused). Rules: keep compartments
  apart (on by default), most per transaction, most per 24 hours, highest
  fee rate (default 500 sat/vB), highest fee as % of the amount (default
  10 %); zero is no limit. A transaction that breaks one is shown with
  each broken rule and refused; limits are changed only in the signer's
  Settings window (≡ menu). The compartment of a coin comes from the
  wallet's saved data, so the mixing rule catches mistakes, not a main app
  that rewrote the wallet.
- **Approval log** (done): every signed transaction (time, txid, sent,
  fee, recipients) and message, in the wallet file (last 1000), shown in
  Settings. The signature is sent to the main app only after the log
  entry is written to disk.
- **Rename and delete** (start screen, pipe protocol 10): only wallets
  not open. Rename changes the name inside the file (the file name
  stays); the signer shows both names and, for an encrypted file, asks
  its password (the header is authenticated data of the encryption) and
  re-saves with the same key. Delete: the app asks to type the wallet's
  name, the signer asks to hold ✓, and the file (with its `.bak`) moves
  to the wallets folder's `deleted/` folder with the time in its name;
  it is not listed and not erased.
- **Limits**: the signer has no network, so it cannot watch the chain
  itself; it can only catch contradictions. Its inputs are treated as
  hostile (fuzzed PSBT parsing, strict metadata limits, opaque blobs).
- **Fuzzing** (`fuzz/`, cargo-fuzz on a pinned nightly in the build
  image; `./build.sh fuzz [target|all] [seconds]`, crashes in
  `fuzz/artifacts/`): `pipe_signer` (frames, calls, session rules),
  `pipe_app` (replies), `psbt` (review, sign, finalize, combine; single
  key and 2-of-3), `wallet_data` (saved wallets: restore and re-save),
  `watch_text` (xpubs, descriptors, multisig keys), `chain_events`
  (server transactions applied to a wallet), `spv` (headers,
  checkpoints), `slip39` (shares), `electrum` (a whole client session
  against a scripted server, honest by default and lying wherever the
  fuzzer flips a byte: what reaches the wallet must be what the server
  could prove), `electrum_oneshot` (account lookups, sweep coins). A
  seed corpus of real inputs is
  written first. Found on its first run (fixed): amounts adding up past
  u64 in the signer's review and in the wallet's history. Transactions
  with impossible amounts (above 21 M BTC) are now refused everywhere.
  Not fuzzed yet: the signer's own request handlers (UI-bound).
- **Open questions for hardening**: opening an
  encrypted file still runs Argon2 twice (file and vault salts) until
  the file-format step derives both keys from one run. The main app has
  no file sandbox yet: sandboxes are inherited, and the app starts (and
  restarts) the signer, so fencing the app out of the wallets folder
  needs a small unsandboxed launcher that starts signers for it. The
  signer may still write anywhere in the user's files (only network and
  programs are denied). Windows: no network block (an AppContainer for
  the signer would give one, with file access granted to the wallets
  folder only).
- **Lock-down** (done, `crates/harden`; with `crates/camera` the only
  crates with `unsafe`):
  first thing in `main`. Signer on macOS: Seatbelt profile (`deny
  network*`, `process-exec*`, `process-fork`), `PT_DENY_ATTACH`; on
  Linux: seccomp (only `AF_UNIX` sockets, which the display needs; no
  `execve`, no `io_uring`), not dumpable; on Windows: no extension-point
  DLLs, no remote or low-label DLLs. Both processes: no core dumps;
  not dumpable on Linux. The signer finds its folder from the OS account
  (`getpwuid_r`, Roaming AppData known folder), not from `$HOME` or
  `$XDG_CONFIG_HOME`, which the app sets. `gallium-signer --self-check`
  locks down and prints what the OS enforces (exit 1 if something is off);
  the Settings window shows the same, tested live.
- **Same-user isolation**: both processes non-dumpable on Linux (closes
  `/proc/<pid>/fd` and `/mem` to other same-user processes), hardened
  runtime on macOS (both bundles signed with `-o runtime` and no
  entitlements: no debugging, no injected libraries, no `DYLD_*`),
  mitigation policies on Windows (weakest: other same-user programs can
  still read memory; the self-check says so).
- **Communication** (`crates/pipe`): stdin/stdout pipes of the child
  process (`gallium-signer --pipe`), length-prefixed JSON (4-byte
  big-endian length, at most 64 MiB, unknown fields rejected); identical
  on macOS, Linux and Windows; no rendezvous point other processes could
  connect to. The first call is `hello` with the protocol version; call ids
  strictly increase; any rule break or malformed frame ends the session
  (the app starts a new signer). The signer quits when its stdin closes,
  so it never outlives the app; the app kills it after 3 s otherwise. The
  status bar shows the signer's state (click: show or restart it).
- **Look**: a virtual hardware device in a frameless window (skins are
  data: Graphite, Titanium, Signal Orange, Paper), physical ✕/✓ buttons,
  hold-to-sign, keyboard drawer for passwords. It starts hidden (except
  to show a new security phrase) and comes to the front, un-minimized,
  for every device request; ✓/✕ rest while it is Ready. Top bar: ≡ menu
  (theme, remembered in `<config>/Gallium/signer/skin`; Settings…,
  empty so far), minimize, power. Packaged as
  `Gallium.app/Contents/Helpers/Gallium Signer.app` (own icon), one
  download.
- **Later options**: bind the vault key to the Secure Enclave / TPM (stops
  offline cracking of a stolen file; Touch ID); multisig 2-of-2 / 2-of-3
  with the virtual signer as one cosigner (recommended for large amounts).

Build order: **1. pipe protocol** (done) → **2. signer does file work**
(done: list/create/open/save/close; passwords set, changed and entered
only on the device; security phrase; saves checked so the main app cannot
change a wallet's keys; and, since the main app no longer has keys, a
first device review + hold-to-sign for PSBTs and messages, seed words,
accounts, key import and "show address (with QR)" through the signer; the
app starts the signer with itself and opens nothing by itself: the start
screen and the "+" window list the wallet files, with Open, Import and
New) → **3. review and signing**: policy (compartment mixing, fee and
spending limits) and an approval log in the signer (PSBT export and
import: done with multisig) →
(done: policy, approval log) → file
format and migration → new-wallet wizard (who signs: virtual signer /
Passport / BitBox02 / Trezor / Tangem / watch-only; what keys: new seed,
restore BIP39/Electrum, paper wallet WIF/BIP38, collection of keys,
brain-wallet sweep only) → sandbox, non-dumpable, self-check (done for
the signer; the main app's file sandbox is open, see above) → hardware
wallets through the signer.

## Clear display of funds

- Flow view for every transaction and for the pre-sign review: inputs (with
  compartment, address, amount) → outputs (external / change→compartment / own
  receive) and fee (sats, sat/vB, % of amount).
- Addresses grouped in 4s, first and last group emphasised (the same way
  hardware wallets display them).
- Change is re-derived and proven ours before signing. Every output paying
  this wallet carries its derivation path in the PSBT, so the signer tells
  payments to others, payments to yourself and change apart by itself.
- History opens with a dashboard (balance, unconfirmed, frozen, count) and
  a balance-over-time step chart (downsampled to 240 columns, min/max per
  column, hover tooltip). Double-clicking an address lists its
  transactions (its share of each); coin and address lists select like
  any desktop list (click, Ctrl/⌘, Shift, right-click) with resizable
  columns; "spend from" works on selected coins and addresses.
- Clipboard: pasted addresses are shown back for confirmation.
- BIP21 `bitcoin:` links pasted into Send fill in address, amount and label;
  unknown `req-` parameters are refused. Registering as the OS handler for
  clicked `bitcoin:` links (macOS app-delegate URL events, Windows registry,
  Linux `.desktop` MIME type) comes with milestone 1.

## Performance

- Precomputed per-transaction summaries (net amount per compartment, fee,
  running balance) — stored in SQLite from M1.
- Virtualized tables: only visible rows are laid out.
- Batched, pipelined Electrum requests; confirmed raw txs cached forever;
  merkle proofs verified lazily (UTXOs and recent history first).
- Budget: < 16 ms/frame while scrolling 200k rows; < 1 s warm start.
- Demo can generate 1k / 10k / 50k / 200k transactions for benchmarking.

## Security

- Encrypted secrets; decrypted only for signing, then zeroized. Watch-only open
  without password.
- No auto-update, no telemetry, no network traffic except the configured server.
- `cargo-deny` / `cargo-vet`, small dependency tree, reproducible Docker builds.
- Fuzzing of parsers (PSBT, descriptors, server responses).
- CI against regtest `bitcoind` + `electrs`.
- Message signing: legacy "Bitcoin Signed Message" (P2PKH, plus the
  Electrum/Trezor segwit header convention) now; BIP-322 (incl. taproot) later.

## Networks and testing ladder

Network is a property of the wallet (fixed at creation, separate data dir,
distinct accent colour, always shown in the title bar).

1. **Demo** — simulated chain, mainnet-format addresses, red DEMO banner. Demo
   wallets are flagged and cannot be opened without `--demo` (and vice versa).
2. **Regtest** — skipped for now: `bitcoind` + `electrs` in Docker does
   not fit on the laptop.
3. **Testnet4 / Signet** — later, once test-network endpoints are found.
4. **Mainnet watch-only** (now) — `enas.galaxy:50001` (electrs 0.12,
   protocol 1.4); then spending, small amounts first.
   `cargo run -p gallium-chain --example electrum_probe -- HOST:PORT ITEM…`
   syncs a watch-only wallet from the command line.

## Hardware wallets (M4)

`Signer` trait from milestone 0: software signer, then:

| Device | Transport | Library | Notes |
|---|---|---|---|
| Foundation Passport | animated QR (BC-UR) both ways, microSD | `ur`, own AVFoundation capture (`crates/camera`), `rqrr` | done (single-sig, macOS camera); also covers SeedSigner/Keystone/Jade |
| BitBox02 | USB HID, Noise pairing | `bitbox-api` over `gallium-usb` | done (single-sig; simulator-tested, real device untested) |
| Trezor | USB (raw/WebUSB; HID for old Model One firmware) | own driver: protocol v1, THP via vendored `trezor-thp` | done (single-sig; all five models emulator-tested; real Model One, T, Safe 3, Safe 5 tested; Safe 7 real device not yet) |
| Tangem | NFC via USB PC/SC reader | `pcsc` + Tangem protocol | experimental; Macs have no NFC; card has no screen → blind signing |
| Ledger | USB HID (APDU) | Ledger's `ledger_bitcoin_client` 0.8 | done (single-sig, Bitcoin app 2.x; Speculos-tested, no real device yet) |

The device screen is the trust anchor; for multisig the descriptor is
registered on-device so it can verify change.

All devices are driven by the signer process (USB, camera, later NFC);
the main app stays network-only. PINs: BitBox02, Ledger and newer Trezors
take them on the device (the signer shows "on device"); Trezor Model One
shows scrambled digits and the signer a blank 3×3 grid (positions only).
Trezor Safe 7 Bluetooth: documented for Trezor Suite only (THP); USB
first. Satscard/Tangem wait for an NFC reader (Satscard as Import → sweep).

### Crates (decided 2026-12-19)

Each device's code is a crate of its own; only the signer links them, and
the main app knows device ids and names only (`core::types::DEVICES`).

- `crates/hw` (`gallium-hw`): the interface every USB driver implements
  (`Driver`: present, accounts, sign, show_address) and the `Prompt`s it
  sends while it works (connect, unlock, pairing code, working, confirm);
  `Ui::cancelled` lets ✕ stop it. A driver call is one whole session on a
  worker thread (find, unlock, pair, work). Standard account paths.
- `crates/usb` (`gallium-usb`): HID through `hidapi` (IOKit backend on
  macOS, pure-Rust hidraw on Linux, Win32 on Windows) and raw USB through
  `nusb` (pure Rust: IOKit, usbfs, WinUSB; no libusb); the only crate
  that touches USB.
- `crates/hw-qr` (`gallium-hw-qr`): BC-UR (was `core::ur`) and a
  `Profile` per QR device (name, menu steps); Keystone, SeedSigner and
  Jade are a profile each. `crates/camera` stays the capture.
- `crates/hw-bitbox` (`gallium-hw-bitbox`): the BitBox02 driver.
  `crates/hw-trezor` the same way; later `hw-ledger`, `hw-tangem`.
- In the signer: `hw.rs` maps ids to drivers, each behind a cargo feature
  (`bitbox`, on by default); `device::on_device` runs a driver call and
  shows its prompts. `Account` (type + `AccountXpub`) moved to
  `core::device`.

### BitBox02 (done 2026-12-19; pipe protocol 8)

- `Request::ScanAccounts` became `DeviceAccounts` (any device id).
- **Wizard**: Hardware → BitBox02 → "Read it on the signer": plug in,
  unlock on the device, first time compare the pairing code on both
  screens and confirm on the device. Reads segwit, nested and taproot
  accounts 0–4 (no legacy: the BitBox02 does not do P2PKH single-sig),
  checked for network and depth, then lookup and ticks as for Passport.
- **Signing**: the signer's review and policy first; ✓ sends the PSBT, the
  BitBox02 shows the transaction and signs; only its signatures for the
  reviewed transaction are kept (`take_signatures`). The PSBT needs the
  previous transactions of non-taproot inputs (the builder adds them).
- **Show address**: a third page shows the address on the BitBox02 too
  and compares what it works out.
- **Pairing** (Noise channel key + paired devices) in
  `<config>/Gallium/signer/bitbox02.json`, owner-only; no wallet keys.
- **Testing**: `./build.sh sim` downloads BitBox's firmware simulator
  (checksum from bitbox-api's tests), runs it as x86-64 in Docker and runs
  `crates/hw-bitbox/examples/simulator.rs`: pairing, accounts against the
  simulator's known seed, address on screen, a signed PSBT that verifies.
- Multisig: see "Multisig on hardware wallets".
- Not yet: Linux udev rules note for users.

### Trezor (done 2026-12-19; no pipe change)

One driver (`crates/hw-trezor`, device id `trezor`) for Model One, Model
T, Safe 3, Safe 5 and Safe 7, built on Trezor's protobuf messages
(hand-written subset in `proto.rs`, prost) rather than `trezor-client`
(libusb, debug-only THP pairing).

- **Two wires, one set of messages.** The Safe 7 (T3W1) speaks only THP:
  its firmware is built without the v1 codec (`thp` feature in its
  `model.toml`), over USB as well as Bluetooth. Model One, T, Safe 3 and
  5 speak v1 (`?##` packets). The driver sends a v1 Cancel first: THP
  firmware answers "invalid protocol". Above the wire (`client.rs`,
  `btc.rs`) everything is shared: button requests, PIN, passphrase,
  failures, Bitcoin.
- **THP** (`thp.rs`): Trezor's `trezor-thp` (MIT/Apache) vendored in
  `vendor/trezor-thp` at trezor-firmware 92bae02 (crates.io's 0.1.1 lacks
  the blocking host loop and later fixes), Noise XX (X25519, AES-GCM,
  SHA-256). **Pairing**: code entry only: the Safe 7 shows 6 digits, they
  are typed on the signer, CPace (`cpace.rs`: Elligator 2 on Curve25519,
  constant-time field arithmetic with `crypto-bigint`, X25519) proves both
  sides know them; the host also checks the Trezor's commitment and that
  the code follows from its secret. Then the Trezor issues a credential
  (asked for without autoconnect, so the user confirms each later
  connection on the device), kept with this computer's key for it in
  `<config>/Gallium/signer/trezor.json`, owner-only. QR and NFC pairing:
  not done.
- **PIN**: on the device (T, Safe; the signer says "Unlock on the
  device"). Model One: `PinMatrixRequest` → the signer's blank 3×3 grid,
  positions as numpad digits (7 8 9 on top), the PIN never on this
  computer.
- **Passphrase**: on the device for every model that can (capability
  PassphraseEntry; THP sessions with `on_device`); Model One: typed on the
  signer's password page (empty = standard wallet). A different
  passphrase is a different fingerprint: signing then says the inputs are
  not this Trezor's.
- **Signer side**: `gallium_hw::Ui::ask` (`Ask::PinGrid`, `Passphrase`,
  `PairingCode`): the worker thread waits on a channel; the signer shows
  the page (`Device::hw_ask`), ✓ sends what was typed, ✕ cancels on the
  device too. New prompts: `Passphrase` (on the device), `Allow` (the
  device asks whether this computer may connect or pair).
- **Accounts**: legacy, nested, segwit and taproot (taproot left out on
  firmware without it), xpub/tpub forced (`ignore_xpub_magic`; SLIP-132
  keys converted if sent anyway), root fingerprint from the device.
- **Signing** (`btc.rs`): the PSBT becomes Trezor's `SignTx` exchange:
  inputs by path and type, outputs by address, change by path (Trezor
  checks it is its own), previous transactions from `non_witness_utxo`.
  Every signature it returns is verified against the PSBT's own sighash
  (ECDSA legacy/segwit v0, Schnorr key spend) before it goes in, so a
  transaction other than the reviewed one cannot slip through.
- **Show address** (chunked on the screen) and **message signing**
  (legacy, nested, segwit; up to 1024 bytes; no BIP-322 so no taproot).
- **Testing**: `./build.sh trezor-sim [MODEL…]` runs Trezor's release
  emulators (x86-64, debug link; core 2.13.2, legacy 1.15.0, checksums
  pinned in build.sh) in a Debian trixie container
  (`packaging/trezor-emu`), the Safe 7 with Tropic Square's secure-element
  model (`tvl` 2.5 and trezor-user-env's config, pinned). The example
  `crates/hw-trezor/examples/emulator.rs` seeds the standard test mnemonic,
  then checks accounts (all four types, against keys derived locally),
  address, message signature, and a four-input PSBT (one input of each
  type, change by path) that finalizes; screens confirmed over the debug
  link, the Model One's PIN through the grid (device locked after
  seeding), the Safe 7's pairing code read over the debug link, and its
  second connection reusing the credential. All five pass (about 5 s
  each).
- **Sessions are kept** between calls, so the wallet stays open and the
  passphrase (and the Model One's PIN) is asked once: v1 passes the last
  `session_id` to `Initialize`; THP keeps the whole channel (keys, sync
  state, session) and resumes it on a new USB connection, checked with
  `GetFeatures`, falling back to a new channel if the device lost it.
  Only in memory, one driver per device in the signer (`hw::driver`);
  unplugging the Trezor ends its sessions. A failed call (other than
  declined on the device) drops the kept session, so a mistyped
  passphrase ("inputs are not this Trezor's") is asked again on the next
  try. The emulator test checks both (one passphrase for every call, and
  again after a refusal).
- Multisig: see "Multisig on hardware wallets".
- Not yet: RBF original
  transactions (`orig_hash`), QR/NFC pairing, Bluetooth (Safe 7), passphrase
  entry on the signer for models that can take it on the device, a real
  Safe 7 (the user's has its USB port turned off on purpose), Linux udev
  rules note. Real Model One, T, Safe 3 and Safe 5: accounts and signing
  tested by the user (2026-12-19), passphrase asked once.

### Ledger (done 2026-12-19; no pipe change)

`crates/hw-ledger` (device id `ledger`), on Ledger's own client for its
Bitcoin app 2.x (`ledger_bitcoin_client`, Apache-2.0, synchronous,
"paranoid" address checks). Nano S Plus, Nano X, Stax, Flex over USB HID
(our own framing: channel 0x0101, tag 0x05, sequence; `gallium-usb`); no
Bluetooth.

- **App**: the session waits until the device is unlocked and the right
  app is open: "Bitcoin" for mainnet, "Bitcoin Test" for test networks
  (`GET_APP_AND_VERSION`); the signer says "Open its … app" meanwhile.
- **Accounts**: every single-key type as the app's default wallet policy
  (`pkh`/`sh(wpkh)`/`wpkh`/`tr` of `@0/**`), so nothing is registered.
- **Signing**: the PSBT is signed once per account its inputs come from
  (one review on the device each). A transaction mixing accounts makes
  the app warn about "external inputs" (the other accounts' coins) on
  each pass: correct but alarming; coin selection within one account
  avoids it. Every signature is checked against the PSBT's sighash
  (`gallium_hw::check_signatures`, shared) before it is kept.
- **Show address** (any standard receive/change path) and **message
  signing** (legacy, nested, segwit; no BIP-322).
- **Testing**: `./build.sh ledger-sim` builds the Bitcoin app 2.4.2 from
  source (pinned commit, with Ledger's app builder 4.26.2, pinned digest)
  for the Nano S Plus, runs it in Speculos (pinned digest) with the test
  seed, and runs `crates/hw-ledger/examples/speculos.rs`: accounts (all
  four types against local keys), an address of each type on the screen,
  a message signature, one transaction per account type that finalizes.
  Screens are confirmed through Speculos's HTTP API. Passes (about 23 s).
- **Demo mode with the emulator**: `./build.sh ledger-emulator` runs
  Speculos with the mainnet Bitcoin app (APDU 127.0.0.1:9999, screen and
  buttons at http://127.0.0.1:5000); `gallium --demo --ledger-emulator
  9999` passes `--ledger-emulator 9999` to the signer. The signer's
  sandbox then allows outgoing TCP to 127.0.0.1:9999 only (Seatbelt;
  `--self-check --ledger-emulator 9999` shows it; Linux keeps its
  seccomp filter, so the emulator works on macOS only), the Ledger driver
  talks to the emulator, wallets made from its accounts are demo wallets
  (demo chain), and real Ledger wallets are refused for that run. Demo
  wallets opened empty in demo mode get two confirmed demo-chain payments
  per account, so there is something to sign.
- Multisig: see "Multisig on hardware wallets".
- Not yet: a real device run, Bluetooth.

### Foundation Passport (done 2026-12-19; pipe protocol 7)

- **Camera** (`crates/camera`, macOS only so far): AVFoundation through
  `objc2`, every video device the system lists (built-in, USB, Desk View,
  Continuity Camera iPhones; newer device types looked up at run time,
  not linked, since the SDK is older). Frames are the luma plane only
  (bi-planar 4:2:0); the newest replaces any not yet taken. The signer
  shows the picture (scaled, mirrored) and reads QR codes on a worker
  thread with the system's Vision framework (`VNDetectBarcodesRequest`,
  on the device; `rqrr` if Vision fails, and off macOS). Vision is not
  faster than `rqrr` on a clean frame (about 10 ms against 6 ms at
  1280×720); it was chosen for real camera pictures of a screen (blur,
  moiré, glare), where `rqrr` misses many codes. The camera is chosen in the signer's Settings
  (`<config>/Gallium/signer/camera`, by system id; gone or none: the
  default). `gallium-signer --cameras` lists them; `--camera-test [id]`
  opens one for 12 s and counts frames (run it with `open` so macOS
  files it under Gallium). A Continuity Camera iPhone sends its first
  frame after about 4 s, so the signer waits before calling a camera
  silent or reopening it. Only the signer opens
  the camera, but macOS judges camera access by the outermost bundle
  (Gallium.app), so both carry `com.apple.security.device.camera` and
  the usage text (decided 2026-12-19: one download over keeping the
  entitlement off the main app). The signer is started with
  responsibility disclaimed (`harden::spawn`, posix_spawn) so it asks
  for itself; macOS still files the permission under Gallium. Linux (V4L2) and Windows (Media
  Foundation): later.
- **UR** (`gallium-hw-qr`, was `core::ur`): `Scanner` collects fountain-coded parts (any
  order, repeats fine); part headers are checked before the decoder
  allocates (at most 20 000 parts, 4 MiB). Progress shows fragments
  rebuilt and different codes read: mixed codes count only once they
  combine, so the first can stand still while the second moves. A
  missed or misread code costs nothing (each part has its own checksum;
  errors never reset the scan). Account exports: `crypto-account`,
  `crypto-output`, `crypto-hdkey` (both tag sets, 3xx and 40xxx), and
  JSON in `bytes`: Coldcard's generic layout (Passport → Sparrow:
  six accounts, multisig included, 46 codes) and Passport → Envoy
  (bip84 and bip86 only, master fingerprint as a number in each
  section, `derivation`; 11 codes, so the wizard suggests it). Every key is checked for network,
  depth and origin; multisig entries are skipped. PSBTs both ways as
  `crypto-psbt` (`psbt` read too), 60-byte fragments with low error
  correction so the codes stay coarse on the small screen, 250 ms per
  code, plain parts then as many mixed ones. Fuzz target `ur`.
- **Wizard**: Hardware → Passport → "Open camera on the signer" →
  `DeviceAccounts` (was `ScanAccounts`) → the signer reads the export and keeps the accounts
  like a seed (public keys only) → `SeedReady` → lookup and ticks as for
  a typed seed (only the exported accounts; no other path) →
  `CreateFromSeed` shows each account's first address, then the same
  address as a QR code for Passport's Verify Address (any QR device
  gets that page; USB devices compare on their own screen), and writes
  a wallet with `device: "passport"` in its file (a save may not change
  it). Tested with a real Passport 2026-12-19: Envoy and Sparrow
  exports read with the Mac's camera, address check passes.
- **Signing**: the signer reviews from the accounts' public keys
  (`device::review_accounts`: same ownership and change proofs as with
  a seed), policy included; the last page shows the PSBT as animated QR
  codes for Passport, then the camera reads the signed one back. Only
  signatures and final scripts are taken (`device::take_signatures`),
  and only for exactly the reviewed transaction; the approval is logged
  before the PSBT goes back. No password needed (Passport has its PIN).
- Not yet: Passport multisig, signing with a real Passport, microSD
  files, cameras on Linux and Windows.
- Open: a Continuity Camera iPhone only works locked, landscape and
  still, so it is no handheld scanner; one gave black frames
  (2026-12-19, not yet diagnosed). Options: the Mac's own camera with a
  friendlier scan page, microSD for signed PSBTs, a USB webcam.

### Idea: phone signer (not started, 2026-12-19)

A dedicated phone app acting as a signer, speaking the same UR QR codes
as Passport, so the Mac side needs nothing new (show the PSBT as
animated QR, read the signed one back with the camera).

- Weaker than a hardware wallet (general-purpose OS, radios, other
  apps, app store), but stronger than Gallium Signer on the same Mac: a
  second device with its own screen, so a compromised Mac cannot fake
  what is approved.
- No network: no internet permission on Android; on iOS only by code
  review and airplane mode. QR is the only transport.
- Seed encrypted with a key held by the Secure Enclave / StrongBox,
  unlocked with biometrics.
- The same review as the signer (`gallium-core` built for iOS/Android):
  PSBT-only checks, change proofs, policies, approval log.
- Best use: one cosigner in a 2-of-3 multisig (phone, Mac signer,
  Passport), so no single device can spend; ideally an old phone kept
  offline for good.
- Pick up after Passport is settled.

### Idea: phone as a QR scanner for the Mac (not started, 2026-12-19)

Laptop cameras are poor scanners (often covered, fixed angle, can't
read a small device screen). The hard direction is device → Mac;
devices read the Mac's screen fine. A phone app with no keys does the
scanning and sends the code text to the Mac.

- Pairing: the Mac shows one QR code, the phone scans it (the easy
  direction) and sets up an end-to-end encrypted link (Noise-style).
- Transport: local network first (the main app has network; iOS asks
  for Local Network), Bluetooth later if needed.
- The phone is trusted for nothing. Signed PSBTs can pass through the
  main app: the signer takes only signatures for exactly the reviewed
  transaction, so the worst is withholding them. Account exports are the
  weak spot: a swapped xpub would show the attacker's addresses, so
  setup over this path needs the first receive address compared on the
  device (Passport: Verify Address) and in the signer.
- Works for any UR device (Passport, Keystone, SeedSigner, Jade); the
  Mac camera becomes optional.
- First step of the phone app; the companion signer below grows from it.

### Idea: connected companion signer on the phone (not started, 2026-12-19)

The phone app as a full signer over the same paired link (network or
Bluetooth), with no QR codes.

- With network and keys on the phone, it is a hot wallet with its own
  confirmation screen. It keeps the second-screen benefit (a compromised
  Mac cannot fake what is approved) but loses the offline guarantee: a
  phone exploit can reach the keys and send them out.
- Best as one cosigner in a 2-of-3 multisig, where losing it is not
  fatal; as the only signer, about as safe as a good phone wallet.
- One app, two modes chosen at setup and shown plainly: offline signer
  (QR only, see the phone signer idea above) or connected companion.
- Order: scanner first, then companion, reusing pairing and link.

### Idea: "Laptop + Phone" wallet over Bluetooth (not started, 2026-12-19)

The companion as the second key of a wallet that needs both the
laptop and the phone present, Bluetooth only, with no multisig jargon.

- Setup: choose "Laptop + Phone". The Mac and phone find each other over
  Bluetooth; both show the same 6-digit code to confirm (app-level key
  exchange; Bluetooth's own "Just Works" pairing can be intercepted). The
  signers swap public keys; both show the same first address.
- Paying: review on the Mac as now; the phone buzzes with "Approve 0.01
  BTC to bc1q…?", Face ID, done. Out of range: "Bring your phone closer".
- Underneath 2-of-3: laptop + phone day to day, plus a recovery sheet
  (third key) written down at setup and stored away. A lost device: the
  sheet plus the other device move the funds to a new wallet. Strict
  2-of-2 only as an advanced option, with both seeds confirmed backed up.
- Bluetooth only: on Android the app has no internet permission at all
  (system-enforced); on iOS no networking code. Range (~10 m) means the
  phone must be near; approval on the phone is still required.
- Gallium side: the signer keeps its no-network sandbox; the main app
  does Bluetooth (CoreBluetooth) but only relays messages end-to-end
  encrypted between the signer and the phone (keys only in those two).
- The phone reviews on its own from the PSBT and the wallet's keys
  (amounts, change), trusting nothing the Mac says. PSBTs of a few KB
  go in small chunks in under a second.
- iOS limits background Bluetooth: in practice "tap the notification,
  Face ID".

### Wallet setup wizard (decided 2026-12-18)

New wallet and Import wallet are one wizard; they differ only in the first
page, and a hardware wallet, watch-only keys or private keys lead to the
same steps from either. A hardware wallet's accounts are found (all
standard types looked up, those with history ticked; a fresh device gets
Native SegWit), not chosen. One wallet holds several accounts (e.g.
native and nested segwit from one seed). Seed words are typed only on
the signer: random order, decoy words, its own (shuffleable) keyboard,
completion from the word list. Also planned: SLIP-39 Shamir shares
(Trezor, 20/33 words), brain wallets (sweep only). Back buttons only; the
step bar is not clickable.

Seeds (done 2026-12-18; pipe protocol 5):
- **Import**: `EnterSeed` → the signer keeps the seed in memory (one at
  a time, until the wallet is created, the wizard closes (`ForgetSeed`)
  or another seed replaces it) and answers `SeedReady` with the
  fingerprint and the xpubs of accounts 0–4 of all four standard types.
  The app looks them up on the first server (`electrum::look_up`: one
  connection of its own, own Tor circuit; account 0 of each type, its
  first 20 receive + 20 change addresses; account n+1 only if n has
  history), ticks the used ones (none: Native SegWit 0). Counts and
  balances are the server's word, used only for the ticks. Another path
  can be added as typed (type from its purpose number). The main app
  learns the xpubs of accounts it may not import: accepted, it is the
  public side.
- **New**: `NewSeed` → the signer collects randomness (mouse over a pad,
  200 counted samples; 40 counted keys, typed or on its keyboard; every
  event with its nanosecond time hashed into a pool) and mixes it with
  32 OS bytes: SHA-256(tag ‖ OS ‖ pool) cut to 16/32 bytes, so it is
  never weaker than either source. Then the words, one per page; three
  are asked back (✕ shows the words again); the passphrase twice if
  chosen; then it keeps the seed like an import.
- **Create**: `CreateFromSeed` with the chosen accounts → the signer
  shows each account's first receive address, asks for the file's
  password, writes the wallet and forgets the seed.

The rest of the wizard (done 2026-12-18; pipe protocol 6). The signer
keeps up to 16 seeds or key sets at once (`SeedId`), each until it is
used, the wizard closes (`ForgetSeed`) or it is replaced:
- **SLIP-39 shares** (`EnterShares`): each share typed like seed words
  (its own 1024-word list, random order, decoys); the signer shows what
  is still missing (shares per group, groups) and combines them
  (Shamir over GF(256), RS1024 checksum, Feistel/PBKDF2 decryption with
  the passphrase), checked against Trezor's reference vectors. The
  master secret is the BIP32 seed; the wallet has no words to show.
- **Private keys** (`EnterKeys`): WIF keys pasted one at a time in a
  password-style field on the signer, never in the app (Wallet → Import
  keys now works the same way). Each key is looked up in every type it
  can have (uncompressed: legacy only); used types are ticked, else
  Native SegWit. `CreateFromKeys` writes the wallet.
- **Brain wallet** (`EnterBrain`): SHA-256 of the phrase, compressed and
  uncompressed. The app finds the coins (`electrum::unspent`: each
  parent must hash to its txid and pay the script), builds one sweep
  (`core::sweep`) to a fresh address of an open wallet at the normal fee
  rate, the signer reviews it (outputs to that wallet shown as yours) and
  signs (`SignHeld`), and the app broadcasts it. Nothing is saved.
- **Multisig** (`core::multisig`): `sortedmulti` behind P2WSH or
  P2SH-P2WSH, 2 to 15 keys. In the wizard each key is a new seed or seed
  words on the signer (key at BIP48 m/48'/coin'/account'/script', via
  `SeedKey`) or a pasted `[fp/path]xpub`; a whole descriptor can be
  pasted too. `CreateMultisig` puts every seed made or typed here in one
  file (`Secrets::more`; warned: fine for trying, not for savings). The
  descriptor is shown to copy at the end and in Wallet → Information.
  Watch-only wallets accept `wsh(sortedmulti(…))` descriptors.
- **Signing multisig**: the signer adds a signature per key it holds
  and finalizes once there are enough; change is ours only if one of the
  wallet's own policies derives it. The review dialog combines
  signatures: Sign (this wallet), Sign with another open wallet holding
  a key, Copy PSBT / Paste signed PSBT (any other signer; also how
  watch-only wallets spend now). Inputs are checked like single-key
  ones when the transaction comes back (CHECKMULTISIG order).
- **Servers per network**: each server has a network; a wallet uses the
  first of its own. Test networks come with public TLS servers (Testnet4:
  blackie.c3-soft.com:57010, fulcrum.theuplink.net:60002; Signet:
  mempool.space:60602), added once.
- Hardware wallets: single-key done per device (sections above);
  multisig keys on USB devices: next section.

### Multisig on hardware wallets (done 2026-12-19; pipe protocol 11)

- **Driver calls** (`gallium_hw::Driver`): `key` (xpub at a BIP48 path
  with the master fingerprint), `sign_multisig` and
  `show_multisig_address`, given `Multisig { name, policy }`.
  `check_signatures` now also checks P2WSH / P2SH-P2WSH signatures (the
  witness script must hash to the coin); the signer runs it on every
  device's PSBT before taking its signatures.
- **Trezor**: no registration. Each multisig input and change output
  carries `MultisigRedeemScriptType` (every account node in policy order,
  `address_n` change/index, `pubkeys_order` LEXICOGRAPHIC = sortedmulti),
  so the Trezor checks change is the same multisig as the inputs.
- **BitBox02**: the multisig is registered on first use (the user checks
  the keys and confirms on the device; the device asks if it is already
  known). Names are unique on the device: a taken name gets " 2", " 3".
  Signing passes the multisig as `force_script_config` (bitbox-api cannot
  infer multisig configs and would panic on them).
- **Ledger**: a wallet policy `wsh(sortedmulti(m,@0/**,…))` (or
  `sh(wsh(…))`), name cut to 16 ASCII characters, registered on first use;
  the app's HMAC for it is kept by policy id in
  `<config>/Gallium/signer/ledger.json` (no secret: without it the user
  registers again). A kept HMAC another Ledger rejects means registering
  again on this one.
- **Wallet file**: `key_devices` (fingerprint → device id), set only by
  the signer at creation; a save from the app that changes it is refused.
- **Wizard** ("Multisig vault", its own card in New and Import; the
  older multisig ticks under New seed, Seed words and Hardware wallet are
  gone): Start → Keys → Finish. The keys page is a list: "+ New seed",
  "+ Seed words" (Gallium Signer; made or typed right away), "+ Hardware
  wallet" (BitBox02, Trezor or Ledger; "Read key" asks the signer,
  `DeviceKey`), "+ Public key" (`[fp/path]xpub`), ✕ to remove (not while a
  key is being made or read: answers find their row by position), or a
  pasted descriptor for every key. The threshold follows the keys as a
  majority (2 of 3, 3 of 5) until set by hand. Network is fixed once a key
  is in. Script, account and new-seed options are under Advanced;
  changing them reads the signer's seeds again and marks device keys to
  read again. Refused: two keys of one seed or device (same
  fingerprint). Warned: m = n (losing any key loses the coins), 1 of n
  (not a vault), several signer seeds in one file.
- **Import from other wallets** (`multisig::parse_import`, the import
  field or "Paste from clipboard"): a descriptor (Sparrow, Specter,
  Nunchuk, Bitcoin Core; `/**` keys too), a Coldcard-style setup file
  (Coldcard, Passport, Keystone: `Name`, `Policy: m of n`, `Derivation`
  (may change before any key), `Format: P2WSH | P2SH-P2WSH`, then
  `FINGERPRINT: xpub` lines; its Name becomes the wallet's) or a BSMS 1.0
  record (its first address must be what its keys give). Each imported
  key then says where it is: elsewhere (Copy PSBT), seed words here, or a
  BitBox02 / Trezor / Ledger; the seed or device is read at the imported
  key's own path and must give exactly that key, or it is refused.
  Not yet: Electrum (keys without origins), unsorted `multi`, Taproot /
  miniscript.
- **Signing**: the review dialog has "Sign on Trezor [fp]" for each
  device key that has not signed yet. The signer reviews the PSBT as that
  key alone (`review_accounts` with that key's account, policy included),
  then the device signs (`SignPsbt { key }`). Addresses: "Show on Trezor
  [fp]" in the address list (`ShowAddress { key }`).
- **Tests**: `./build.sh trezor-sim` (all five models), `./build.sh sim`
  and `./build.sh ledger-sim` each make a 2-of-3 with the emulator's seed
  as key 1 (`gallium_hw::testing`), check its key, show an address (both
  kinds), sign a spend with multisig change and complete it with a second
  key. All pass; real devices untested.
- Not yet: Passport as a multisig key (its export's BIP48 entries are
  skipped, and it needs the multisig imported by QR before signing), keys
  read from a device after creation (adding a device to an existing
  multisig wallet), BSMS export.

## Key storage backends (planned, agreed 2026-12-19)

The signer always signs itself; a backend only keeps the secret between
uses. The seed is always made by the signer (or typed as words), shown
as seed words and checked, and only then handed to a backend: the words
restore the same wallet anywhere (with the same type/account and BIP39
passphrase; for a multisig, with the descriptor). A key created inside a
device (Secure Enclave, TPM, card) is never used as a seed: it has no
words.

- **Where the key lives**: in the wallet file (default, as now), or in
  its own key file (one seed per file, its own unlock rules: several
  signer keys of one multisig, each separately protected; key files can
  live elsewhere, e.g. a USB stick or another computer). A multisig
  records a signer key file like a device key.
- **Slots** (like LUKS): the file's random key is sealed in one or more
  slots: password (Argon2, as now), FIDO2 `hmac-secret` (YubiKey 5,
  Security Key, Nitrokey 3, SoloKey), OpenPGP card decryption (YubiKey
  OpenPGP, Nitrokey, Gnuk, smartcards; via PC/SC, not gpg: the signer may
  not run programs), PIV (YubiKey PIV), Secure Enclave (Keychain, Touch
  ID; needs Developer ID signing), TPM 2.0 (Windows, Linux). Rules
  combine them: AND (password + YubiKey), OR (YubiKey A or B).
- **Stored on a device** instead of a file: FIDO2 largeBlob, PIV or
  OpenPGP data objects (per model: sizes, which need the PIN), TPM NV,
  Keychain. Checked per model before use.
- **What is stored**: BIP39 entropy (words can be shown again); the
  BIP39 passphrase only if chosen ("ask every time" keeps it in no
  backend); SLIP-39 shares as typed or made (a master secret alone cannot
  give the same shares back); imported xprv/WIF as is.
- **Rules**: a backend that can be lost (one YubiKey, one computer's chip)
  needs a fallback: seed words checked at setup, or a second unlocker.
  Protection is at rest only: unlocked, the seed is in the signer's
  memory (only hardware wallets keep it off the computer); the signer
  says so when every key of a vault is on this computer.
- **Export**: a seed backup encrypted to an OpenPGP public key (opens
  with plain gpg anywhere).
- **Platforms**: Windows reaches FIDO2 keys only through its WebAuthn API;
  PC/SC and TPM need narrow sandbox exceptions; Linux needs udev rules.
- **Order**: key files with their own password (on slots from the
  start) → FIDO2 slot and OR rules → largeBlob store → OpenPGP card / PIV
  slots and the OpenPGP backup export → Secure Enclave / TPM (after
  Developer ID signing is set up).
- **Not planned**: Trezor as an unlocker (CipherKeyValue): the user said
  no (2026-12-19). The user's key for testing: YubiKey 5C, firmware 5.4.3
  (FIDO2 hmac-secret, OpenPGP 3.4, PIV; no largeBlob, which needs 5.5+,
  and YubiKey firmware cannot be updated): "stored on the device" for it
  means PIV or OpenPGP data objects.

### Step 1 done (2026-12-19; pipe protocol 12): slots and key files

- **Vault format** (`core::persist::SealedVault`, `store::vault`): the
  secrets are sealed (XChaCha20-Poly1305, AAD `gallium-vault-v2` + a
  context) under a random vault key; each `Slot` wraps that key and lists
  its `factors` (all needed); any slot opens the vault. Only the
  `password` factor exists so far (Argon2id, own salt). Slots can be added
  or removed with the vault key alone. Wallet files use it too (context
  empty: the encrypted envelope authenticates everything). Vaults written
  before slots (`v1` fields) are re-sealed with slots when the wallet is
  opened with its password. The wallet *file's* envelope is still
  password-only: unlockers other than a password will need it on slots
  too.
- **Key files** (`store::keyfile`, `signer/keyfiles.rs`):
  `<label>-<id8>.gallium-key`, JSON `{header, vault}`; header: format,
  version, random 32-hex id, network, master fingerprint, label (clear, so
  they can be listed without unlocking); id, network and fingerprint are
  the vault's context, so they cannot be swapped. A key file always has a
  password. New ones go to `<config>/Gallium/keys` (next to `wallets`);
  the signer also looks in `Gallium Keys` at the top of every mounted
  drive (`/Volumes/*`, `/media/…`, `/run/media/…`, `/mnt/*`, drive
  letters), so no file dialog is needed.
- **Wallets name their key file like a device**: `device` (single-sig) or
  `key_devices[fp]` (a multisig key) is `"keyfile:<id>"`
  (`types::key_file_id`, `Wallet::hardware()` / `key_file()`). The wallet
  file then holds no copy of that seed. Unlocking a key-file wallet asks
  the wallet's password, then the key file's (with "not found: connect
  its drive, then ✓" if it is missing); a multisig key file is unlocked
  only when its "Sign with key file [fp]" button is used. Unlocked key
  files stay in memory (session-encrypted) like the vault until the wallet
  is locked or closed. Show seed / add account work through it.
- **Pipe 12**: `CreateFromSeed.key_file`, `CreateMultisig.key_files`
  (seeds to put in new key files), `ListKeyFiles` → `KeyFiles`,
  `OpenKeyFile { id, network }` → `SeedReady` (a held seed remembers its
  key file; wallets made from it sign with that file).
- **Wizard**: Finish has "Keep the seed in: the wallet file / a key file
  of its own" (new seed and seed words); Import → Seed words → Kind "A
  Gallium key file" picks one the signer found; multisig rows of new or
  typed seeds choose "in the wallet file / in its own key file", "+ Key
  file" adds an existing one, and an imported key's place can be "Key file
  here" (matched by fingerprint). New key files are written together with
  the wallet (removed again if writing the wallet fails).
- **Key file password** (pipe 13, `KeyFilePassword { wallet, key }`):
  Wallet menu "Password of key file [fp]…"; replaces the file's password
  slots with one new one (vault key unchanged, other slots kept) and leaves
  no `.bak` (a copy opening with the old password would undo it). The
  wallet file's own `.bak` after a password change still opens with the
  old password (unchanged, open).
- **Backup / use elsewhere** (`core::backup`, Information window): per
  account its SLIP-132 key for Electrum (zpub/ypub; none for Taproot) and
  its descriptor; per multisig each key as Zpub/Ypub, the descriptor and a
  Coldcard-style setup file (reads back with `parse_import`). Public data
  only.
- **Open**: adding a second password slot (UI), FIDO2 slot next.

## Lightning (postponed)

Why existing wallets confuse: channels, inbound liquidity, two balances,
reserves, many invoice formats, force-close delays, online-to-receive, odd
backups.

| Approach | Pros | Cons |
|---|---|---|
| **A. Swaps only** (pay/receive LN via submarine swaps from on-chain) | no channels or LN backups; fits compartments and coin control; refundable via timelock | on-chain fee + ~0.1–0.5 % per payment; slower; needs a swap provider |
| **B. Embedded `ldk-node` + LSP (LSPS2 JIT channels)** | real LN: instant, cheap, self-custodial, one app | LSP dependency and setup fee; app must run to receive; channel-state backups critical; force-close timelocks; most code and risk |
| **C. Remote node** (LND/CLN API) | node always online and mature; our app is only UI | you run a node; channels still exist elsewhere |

Plan: A first (M6), B as an optional "Lightning" compartment later (M7).

UX rules: one Pay box that accepts anything (address, BOLT11/12, LN address,
BIP21) and shows the same flow view; Lightning is just a compartment with
"can send / can receive"; costs shown before the QR appears; the word
"channel" only under Advanced; bad news stated plainly with block height and
days ("412 000 sat back on-chain at block 981 240, ≈ 13 days, nothing to do");
visible backup status.

## Demo mode (`--demo`)

`DemoChain` implements `ChainSource`. Keys, signing and message signing are
real; only the chain is simulated.

The demo controls window (incoming payments, mining, fee spikes, dust,
generated history, a lying server) was removed on 2026-12-18 at the user's
request. Demo wallets stay (`--demo`, File → New demo wallet…); the
simulated chain now serves the screenshot tool (`./build.sh shots`), which
drives it directly, and tests.

## Milestones

| # | Milestone | Done when |
|---|---|---|
| 0 | Domain model, `ChainSource` + `Signer` traits, `DemoChain`, full GUI, CI builds for 3 platforms | demo features above work; 50k-tx history scrolls smoothly |
| 1 | Real keys & storage | BIP39/Electrum seeds, custom paths, WIF import, descriptors, encrypted SQLite, all 4 networks |
| 2 | Electrum backend | `enas.galaxy` mainnet watch-only (**done**: TCP client, subscriptions, verified parents, reconnect; watch-only wallets; resync from the transactions in the wallet file, only new ones fetched; SPV checks of headers and merkle proofs from a shipped checkpoint; TLS (CA-signed, or self-signed pinned on first use); SOCKS5 proxy/Tor with names resolved by the proxy, .onion servers and a Tor circuit per wallet) ; **several servers done**: compared or split, decoy addresses (see "Server trust model") → testnet4/signet checkpoints |
| 3 | Spending | coin control, compartments enforced, PSBT import/export, broadcast, sweep; **fee bumping done**: increase fee and cancel (RBF, BIP 125 rules, extra coins only from the compartments already spent, confirmed only), speed up with a child (CPFP, priced for the pair) |
| 4 | Hardware & hardening | Passport → BitBox02 → Trezor → Tangem; fuzzing; dependency audit |
| 5 | Multisig | sortedmulti, cosigner workflow, device registration |
| 6 | Lightning A | swaps |
| 7 | Lightning B | `ldk-node` + LSP (optional) |

## Build

Everything builds in Docker (`./build.sh`), see the script header. macOS is
cross-compiled with zig and the macOS SDK from the `cargo-zigbuild` image and
signed on the Mac, inside out, with the hardened runtime: ad hoc by default
(runs on this Mac); with `SIGN_IDENTITY="Developer ID Application: …"` for
any Mac (secure timestamp), and with `NOTARY_PROFILE=<notarytool keychain
profile>` also notarized and stapled. The build ends with the signer's
`--self-check`. Linux and Windows builds write `SHA256SUMS`; Authenticode
signing for Windows is not set up (needs a certificate).

Linux builds load fontconfig at run time (fontique's `fontconfig-dlopen`),
so the cross target needs no fontconfig sysroot.
