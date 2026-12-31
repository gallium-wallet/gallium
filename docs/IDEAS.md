# Gallium — Ideas

**Rule for this file: it holds only ideas the project's author created
or agreed to**, with the date they were noted where known. Nothing here
is built (what is built is in `FEATURES.md`). An idea that is agreed to
come next moves to `PLAN.md`; a built one is described in `FEATURES.md`
and removed here; a dropped one is deleted.

## Gaps in what is built

- **Decoy addresses** (built, paused 2026-12-18): the code is in
  `chain::multi` but the app sets `decoys_per_address: 0`. Tested live it
  cost the server too much: dozens of `id_from_pos` lookups (a block read
  each) per usable decoy, and a decoy on a busy address stalled electrs
  until restarted. As built (0–3 per address, two servers or more): real
  addresses from past blocks, chosen by the privacy key, subscribed and
  fetched like the wallet's but never reported; a decoy's transaction is
  looked up on another server than the one subscribing it; found decoys
  cached in `<config>/Gallium/decoys/`; busy addresses avoided. The author's
  idea for picking it up again: no big batch, one decoy address every few
  minutes, kept for later sessions.
- **Fee estimates from other services** (the author, 2026-12-29): mempool
  or others, to estimate the right fees, for Send and sweeps alike; for
  later. Now they come from the Electrum servers only.
- **SPV**: refresh the mainnet checkpoint each release; Testnet4 and
  Signet checkpoints.
- **Windows signer memory** (agreed 2026-12-23): deny the user's other
  programs access to the signer's process, and let Windows hold the key
  that encrypts open wallets' secrets in memory (`CryptProtectMemory`).
  Malware running as the user and written for Gallium can still get
  around both.
- **One Argon2 run on open**: the file envelope and the vault slot each
  run Argon2id; derive both from one run. The file envelope is still
  password-only: unlockers other than a password need it on slots too.
- **Second password slot** in the UI.
- **Fuzzing** the signer's own request handlers (UI-bound).
- **Clipboard**: show a pasted address back for confirmation.
- **Address warnings**: flag address reuse and look-alike addresses
  (address poisoning).
- **Privacy**: one connection / Tor circuit per compartment (now per
  wallet).
- **`bitcoin:` links from the OS**: macOS URL events, Windows registry,
  Linux `.desktop` MIME type.
- **Scan a payment** (the author, 2026-12-31; small, for later): in Send,
  read an address, or a whole payment with its amount and label, from a QR
  code with the camera; a reader for QR codes is already there.
- **Seeds**: discovery scan of more paths.
- **BIP38 paper wallets** (agreed 2026-12-25): sweep a private key locked
  with a passphrase (`6P…`); the signer decrypts it.
- **BIP85** (agreed 2026-12-25): further seeds derived from a wallet's
  seed, on the signer, so one backup covers several wallets; the user has
  to note each one's number.
- **Electrum 2FA seeds** (agreed 2026-12-20, postponed 2026-12-22: the
  author has none at hand and does not trust TrustedCoin, to be read up
  on first): prefixes `101` (2-of-3 P2SH) and `102` (P2WSH), two keys
  from the seed (`m/0'`, `m/1'`), the third TrustedCoin's, derived from
  its public key as Electrum does; restored as a 2-of-3 multisig holding
  both of the seed's keys, so it spends without TrustedCoin (Electrum's
  "disable 2FA" restore), TrustedCoin's key watch-only.
- **BIP-329** label export/import.
- **BIP-322** message signing (taproot included).
- **Unsorted multisig** (BIP383 `multi`, agreed 2026-12-25): open vaults
  from other wallets whose keys are in a fixed order, not sorted; check
  which hardware wallets take them.
- **Multisig**: Taproot / miniscript, Electrum import (keys without
  origins), BSMS export, adding a device key to an existing multisig.
- **Multisig set up on a hardware wallet** (2026-12-21): many devices
  have their own multisig setup. Is it compatible with ours: does a
  multisig made in Gallium give the same wallet as one made on the
  device? (Passport: see `PLAN.md`.)
- **Seed randomness** (2026-12-21): show which randomness sources were
  used when generating a seed. Can it be proven?
- **Dice seeds** (maybe, 2026-12-23): a new seed from rolls of physical
  dice typed on the signer, so the words can be recomputed from the rolls
  with another tool. The author's doubt: people would skip the dice and
  make up numbers, which is worse than the computer's randomness.
- **Drawing without OpenGL** (not now, 2026-12-26): Slint's software
  renderer in both programs, so Gallium also starts in a Windows virtual
  machine without OpenGL. Slint does not fall back to it by itself: the
  programs would have to check for OpenGL before their first window.
- **Test platforms** (2026-12-22): the author will provide a Windows VM
  and a Linux host, so the full test suite runs on macOS, Linux and
  Windows; then a `TESTS.md` that shows what was tested on which platform,
  beside the headless tests and fuzzing.
- **Regtest** `bitcoind` + `electrs` (skipped: does not fit on the
  laptop).
- **CI on GitHub** (maybe later, 2026-12-28): building and testing the
  three platforms on GitHub's machines, started by hand (none yet).
- **Supply chain**: `cargo-deny` / `cargo-vet`, reproducible builds
  checked.
- **Package repository** (for the future, 2026-12-26: no builds are
  published now): an apt and dnf repository on GitHub that people add once
  and install Gallium from. Needs a signing key of its own.
- **Windows Authenticode** signing (needs a certificate).
- **CLI** (`crates/cli`) for scripting and debugging.
- **Performance budget** to measure: < 16 ms/frame scrolling 200k rows,
  < 1 s warm start; confirmed raw transactions cached across sessions,
  proofs checked lazily (coins and recent history first).

## Accessibility on the signer as a choice (2026-12-26)

For `SECURITY.md` S19. Built for Linux (`FEATURES.md`, "Screen readers on
Linux": the text is left out, not scrambled); on macOS and Windows left as
it is for now.

- On the first run, ask whether the user wants accessibility features,
  and say that they may lower security. On: screen readers work as today.
  Off: the text other programs can reach is scrambled.
- Open question: scrambled seed words could be read out as if they were
  the real ones, to someone who has accessibility off but uses a screen
  reader; leaving the text out instead avoids that.
- Ruled out by the author: a patched Slint; a second signer build without
  accessibility; asking only when a screen reader is detected (it would
  miss some who need it and bother some who do not).

## Hardware wallets

- **Passport**: for the Continuity Camera trouble (`HARDWARE.md`,
  2026-12-19): a friendlier scan page, a USB webcam.
- **Other QR devices**: Keystone, SeedSigner and Jade as a `Profile` each
  in `hw-qr` and an entry in `core::types::DEVICES`.
- **Coldcard** (Q, Mk5; the author, 2026-12-29): coming next, see
  `PLAN.md`.
- **Trezor**: RBF original transactions (`orig_hash`), QR/NFC pairing,
  passphrase on the signer for models that can take it on the device.
- **Ledger**: Bluetooth (left out of the Bluetooth work in `PLAN.md`:
  its commands would pass through the app unencrypted).
- **Linux**: udev rules note for users.

## More systems (2026-12-28)

Besides the packages for Debian- and Fedora-based systems: a Gentoo ebuild
and a Nix package; FreeBSD perhaps, in the distant future.

## Camera and NFC in programs of their own (2026-12-25)

Like `gallium-bluetooth`, the only program with Bluetooth: a small
sandboxed helper each for the camera and for NFC, so that the signer has
neither. Not through the app, as Bluetooth goes: that is safe only for
devices whose own channel is encrypted and authenticated. The signer would
start the helper itself, before its sandbox closes, over a direct pipe.

**Camera** (macOS). The helper opens the camera and reads the QR codes; the
signer gets small gray preview pictures of a fixed largest size and the
codes' texts, both checked and fuzzed, and still parses the UR itself.

- Pros: AVFoundation, Vision, `rxing`, `crates/camera`'s `unsafe` code and
  the camera entitlement leave the process that holds the keys, which is
  where hostile pictures are read now; the helper can have a sandbox that
  denies by default; the signer's own could be tightened further
  (`SECURITY.md` S2) without having to allow for the camera.
- Cons: one more program, protocol and fuzz target; QR codes are not
  authenticated, so a compromised helper could swap the xpub in a
  Passport's export (only comparing an address on the Passport shows it);
  the app probably keeps its camera entitlement, as macOS judges by the
  outermost bundle.
- To test first: whether macOS gives the camera to a helper started this
  way, and in whose name it asks.

**NFC**. The helper talks to the card reader and passes the cards' commands
and replies on.

- Pros: the PC/SC calls (`crates/nfc`, `unsafe`) and the smart card
  entitlement leave the signer.
- Cons: little leaves it: the card protocols, where hostile replies are
  parsed, stay in the signer, and the system's smart card service is a
  process of its own already. The helper would sit between the signer and
  cards that sign blind: a TAPSIGNER's digest is only XORed with the session
  key, so whoever carries it and knows the transaction can work out that key
  and the card's code, and have it sign something else; a Tangem card's
  commands go in the clear unless it asks for encryption or its owner set a
  code.

## Network in a program of its own (the author, 2026-12-29)

A small program with a tiny window, like `gallium-bluetooth`'s, that does
all the networking: the Electrum servers (TLS, proxy) and any HTTP
services added later, such as fee estimates. It has the internet but no
wallet files and no pipe to the signer; the app keeps those and has no
internet any more.

- Pros: hostile replies from servers are read away from the app, which can
  open the signer's files (`SECURITY.md` S1); a compromised app can no
  longer send out by itself what it finds; `crates/chain` is a crate of
  its own already.
- Cons: one more program, protocol and fuzz target; a compromised helper
  can still lie about balances and fees and sees every address, so the SPV
  checks stay in the app; little gained on Windows while its sandbox is
  not enforced there.
- Files: none of the user's, and no writing anywhere. The root
  certificates are compiled in; the servers, the proxy and the
  certificates the user trusted come from the app over the pipe, and
  unknown certificates go back to it for the user to decide. Only what the
  system needs to start it and to look up names may be read.
- Open question: a window or none. A window needs fonts, graphics and the
  window server, so a wider sandbox; without one the app would show the
  network's state.
- Perhaps later: its TLS and parsing in a tiny virtual machine (Apple's
  Hypervisor framework, a guest in Rust without an operating system).

## To look into: protection from the system (the author, 2026-12-30)

- **Wayland**: are there extensions that make it more secure, against
  passwords being shared and the screen being captured?
- **TPM**: look at it again, on all systems (what came of it so far: "Key
  storage backends", "A key on this computer's TPM").
- **Others**: what do established programs, such as Signal or password
  managers, do to prevent leaks?

## An X server for the app on X11 (agreed 2026-12-30)

On X11 the app can work the signer's window (`SECURITY.md` S22). Where
Xephyr is installed, the app and `gallium-bluetooth` could each get a small X
server of their own, shown as a window, with only the signer on the real
one. For now only a warning is planned (`PLAN.md`).

- Pros: the app no longer finds the signer's window (tried with two test
  programs).
- Cons: the app's window cannot change its size, copying to and from other
  programs is not expected to work; other programs the user runs still
  reach the signer's window.

## Key storage backends (agreed 2026-12-19)

Step 1 (slots and key files) is built, see `FEATURES.md`. The rest:

The signer always signs itself; a backend only keeps the secret between
uses. The seed is always made by the signer (or typed as words), shown as
seed words and checked, and only then handed to a backend, so the words
restore the wallet anywhere. A key created inside a device (Secure
Enclave, TPM, card) is never used as a seed.

- **Slots**: FIDO2 `hmac-secret` (YubiKey 5, Security Key, Nitrokey 3,
  SoloKey), OpenPGP card decryption (via PC/SC, not gpg: the signer may
  not run programs), PIV, Secure Enclave (Keychain, Touch ID), TPM 2.0.
  Rules combine them: AND (password + YubiKey), OR (YubiKey A or B).
- **Stored on a device** instead of a file: FIDO2 largeBlob, PIV or
  OpenPGP data objects, TPM NV, Keychain; checked per model.
- **A key on this computer's TPM** (agreed 2026-12-30): a third place for a
  key, beside the wallet file and a key file. Maybe in both forms, the user
  chooses: kept inside the TPM (its own small memory: nothing to copy,
  little space), or in a file that only this TPM can open (no such limit,
  useless on another computer). Always with a PIN or password, and never
  the only copy. The signer still signs itself, with the key in memory.
- **What is stored**: BIP39 entropy; the BIP39 passphrase only if chosen
  ("ask every time" keeps it in no backend); SLIP-39 shares as typed or
  made; imported xprv/WIF as is.
- **Rules**: a backend that can be lost needs a fallback (seed words
  checked at setup, or a second unlocker). Protection is at rest only; the
  signer says so when every key of a vault is on this computer.
- **Export**: a seed backup encrypted to an OpenPGP public key.
- **Platforms**: Windows reaches FIDO2 only through WebAuthn; PC/SC and
  TPM need narrow sandbox exceptions; Linux needs udev rules.
- **Order**: FIDO2 slot and OR rules → largeBlob → OpenPGP card / PIV
  slots and the OpenPGP backup → Secure Enclave / TPM (Developer ID
  signing is now set up).
- **Not planned**: Trezor as an unlocker (CipherKeyValue): the author said
  no (2026-12-19). The author's test key: YubiKey 5C, firmware 5.4.3 (FIDO2
  hmac-secret, OpenPGP 3.4, PIV; no largeBlob, which needs 5.5+), so
  "stored on the device" means PIV or OpenPGP data objects.

## Phone ideas (not started, 2026-12-19)

**Phone as a QR scanner for the Mac.** Laptop cameras are poor scanners;
the hard direction is device → Mac. A phone app with no keys scans and
sends the code text to the Mac. Pairing: the Mac shows one QR code, the
phone scans it and sets up an end-to-end encrypted link (Noise-style);
local network first, Bluetooth later. The phone is trusted for nothing:
the signer takes only signatures for exactly the reviewed transaction.
Account exports are the weak spot (a swapped xpub), so setup over this
path needs the first address compared on the device and the signer.
Works for any UR device. First step of the phone app.

**Phone signer (offline).** A phone app as a signer speaking the same UR
codes as Passport, so the Mac needs nothing new. Weaker than a hardware
wallet, stronger than the signer on the same Mac (its own screen). No
network (no internet permission on Android; airplane mode on iOS), seed
under the Secure Enclave / StrongBox, the same review (`gallium-core` for
iOS/Android). Best as one cosigner of a 2-of-3 (phone, Mac signer,
Passport).

**Connected companion signer.** The same app as a full signer over the
paired link, no QR codes. Keeps the second screen, loses the offline
guarantee; best as one cosigner of a 2-of-3. One app, two modes chosen at
setup and shown plainly. Order: scanner, then companion.

**"Laptop + Phone" wallet over Bluetooth.** A wallet that needs both
devices, with no multisig jargon. Setup: both show the same 6-digit code
(app-level key exchange; Bluetooth "Just Works" can be intercepted), swap
public keys, show the same first address. Paying: review on the Mac, the
phone asks "Approve 0.01 BTC to bc1q…?", Face ID. Underneath 2-of-3:
laptop + phone, plus a recovery sheet written down at setup; strict 2-of-2
only as an advanced option. Bluetooth only (Android without internet
permission); the signer keeps its no-network sandbox and the main app
relays end-to-end encrypted messages (CoreBluetooth). The phone reviews
on its own from the PSBT. iOS background limits: in practice "tap the
notification, Face ID".

## Second life for old hardware (the author, 2026-12-29)

A program for an old device makes it a companion signer: it has its own
seed, shows amounts and addresses, and signs. Used as one key of a
multisig, never alone: no single device ever has all the keys, and a
stolen one cannot spend. For Gallium it is one more public key and signed
PSBT files. A separate project with its own code; first on testnet.

- **Candidates**, none tried: MP3 players that run Rockbox (the author's
  Sansa C240; a plugin, transactions by microSD card), jailbroken Kindles
  (files over USB), Nintendo 3DS and DSi (cameras, so perhaps by QR
  codes), PSP, PS Vita, old digital cameras (Canon with CHDK), Flipper
  Zero.
- To solve: good randomness on old hardware (dice rolls typed in), a seed
  encrypted with a password that is bearable to type there, a paper backup
  (old batteries and memory fail).

## Other signer options

- 2-of-2 / 2-of-3 multisig with the virtual signer as one cosigner,
  recommended for large amounts.
- **Touch ID / Windows Hello before signing** (2026-12-26): an optional
  extra step after the review on the signer, so that key presses sent by
  another program are not enough to approve. The system's prompt confirms
  that the user is there, not what is signed: amount and address are still
  read on the signer. Not a guard against a program that can read or change
  the signer's memory. Linux has no single equivalent (polkit, fingerprint
  on some systems).
  - With a system key, not only the system's yes or no (which is an `if`
    in our code): the seed stays sealed under a key kept by the system
    (Mac: Secure Enclave, set to need Touch ID for each use; Windows: the
    Hello key, in the TPM where there is one). Each signature asks for it,
    unseals the seed, signs and wipes it. A copied wallet file does not
    open without that key either, unless its fallback opens it.
  - The Hello key only signs: the sealing key would be derived from its
    signature over a fixed challenge. The system key never signs for
    Bitcoin (the Secure Enclave has no secp256k1), so the seed is in memory
    while signing.
  - The key belongs to one computer and can be lost (a reset, changed
    fingerprints if set so): the fallback rule and the slots of "Key
    storage backends" apply.

## Lightning (postponed)

Why existing wallets confuse: channels, inbound liquidity, two balances,
reserves, many invoice formats, force-close delays, online-to-receive,
odd backups.

| Approach | Pros | Cons |
|---|---|---|
| **A. Swaps only** (submarine swaps from on-chain) | no channels or LN backups; fits compartments and coin control; refundable via timelock | on-chain fee + ~0.1–0.5 % per payment; slower; needs a swap provider |
| **B. Embedded `ldk-node` + LSP (LSPS2 JIT channels)** | real LN: instant, cheap, self-custodial, one app | LSP dependency and fee; app must run to receive; channel backups critical; force-close timelocks; most code and risk |
| **C. Remote node** (LND/CLN API) | node always online; our app is only UI | you run a node |

Plan: A first, B later as an optional "Lightning" compartment.

UX rules: one Pay box that accepts anything (address, BOLT11/12, LN
address, BIP21) and shows the same flow view; Lightning is a compartment
with "can send / can receive"; costs shown before the QR appears;
"channel" only under Advanced; bad news stated plainly with block height
and days ("412 000 sat back on-chain at block 981 240, ≈ 13 days, nothing
to do"); visible backup status.

## From other wallets (agreed 2026-12-25)

What other wallets have and Gallium does not. "Who has it" is what their
websites and release notes said on 2026-12-25, not tested, and not a full
list. Problems and usefulness (high, medium, low) are Claude's subjective
estimate, asked for by the author; not an order of work.

### Inheritance and recovery

| Idea | Who has it | Problems it might bring | Useful |
|---|---|---|---|
| **Timelocked recovery key**: a second key that can spend only after the coins have not moved for a set time | Liana, Nunchuk, Bitcoin Keeper | needs miniscript (see "Multisig" above) in the signer's review and policy; not every hardware wallet can sign it; coins must be moved to themselves before the time runs out, which costs fees and links them; restoring needs the descriptor, not only the seed | High |
| **Pre-signed recovery transaction**: the same aim with a time-locked transaction, no special wallet type | Electrum (Timelock Recovery) | covers only the coins it was made for, and spending one of them breaks it; its fee is fixed years ahead; whoever holds it can start it; the signer has to explain a transaction not meant to be sent now | Medium |
| **Printable backup sheet**: descriptor as text and QR code, and the list of what restores the wallet (that kept 2026-12-31, for later) | Bitcoin-Safe | the paper shows the whole balance and history to whoever finds it; printers and PDF files keep copies; must never hold seed words | High for multisig, low otherwise |
| **Inheritance overview**: which wallets exist and which devices sign for them | Bitcoin-Safe | a map for a thief; out of date as soon as something changes | Medium |
| **Key health**: when each key last signed, with reminders | Bitcoin-Safe, Bitcoin Keeper, Nunchuk | asks for device approvals, so it has to stay optional; the dates are kept in the wallet file; a key that signed once can still fail later | High for multisig, medium otherwise |
| **Setup backup encrypted to the wallet's own keys** (BIP138) | Liana | the BIP is a draft and the format may change; one more parser of outside data in need of fuzzing; hardware wallets need a way to give the key | Medium |

### Paying and receiving

| Idea | Who has it | Problems it might bring | Useful |
|---|---|---|---|
| **Silent payments** (BIP352): one public address, a new output each time | Sparrow (send and receive), Wasabi (send) | sending: the output depends on the inputs' private keys, so the signer has to compute or prove it, and few hardware wallets can; receiving: needs a server made for it or heavy scanning, and such a server may learn which payments are ours | High for sending, medium for receiving |
| **Pay to a name** like `user@domain` (BIP353) | Sparrow | a DNS lookup tells others who is paid (Tor helps); whoever controls the domain can change the address; the signer has no network, so it has to check the DNSSEC proof itself or it only sees the address | Medium |
| **Add a payment to one still unconfirmed** | Electrum | replaces the first payment, so its txid changes and its recipient may be confused; links the two recipients; the signer has to show what is old and what is new | Medium |
| **Payjoin** (BIP77, BIP78) | Sparrow, BlueWallet; removed from Wasabi in 2.8.5 (2026-10-27) to reduce complexity and attack surface | the recipient's inputs come into our transaction, against the signer's rule that it signs what was reviewed; a second review; one more network protocol; few recipients support it | Low |
| **Reusable payment codes** (BIP47, PayNym) | Sparrow, BlueWallet, Ashigaru | needs a notification transaction on the chain, which can link the two sides; more keys to look up when restoring; silent payments do the same without it | Low |
| **Warning before paying an address never paid before** | Trezor Suite | most payments go to new addresses, so it may be clicked away; best together with "Address warnings" above | Medium |
| **Scheduled and recurring payments** | Bitcoin-Safe | reusing a recipient's address harms privacy; each payment still has to be approved on the signer; amounts in fiat need a price source | Low |

### Everyday use

| Idea | Who has it | Problems it might bring | Useful |
|---|---|---|---|
| **Amounts in fiat** | Electrum, BlueWallet, Trezor Suite | an outside price source learns that the user runs a wallet, and a wrong price misleads; off by default, over the proxy, never on the signer | High for most users |
| **CSV export of the history** | Electrum, Bitcoin-Safe | an unencrypted file with the whole history; labels beginning with `=` can run as formulas in a spreadsheet | High (taxes) |
| **Hide amounts on screen** | Sparrow, Trezor Suite | must cover every place, the chart and tooltips included; never the signer's review | Medium |
| **Block screenshots of secrets** | Electrum (Windows), Envoy | does not work the same on every system, Linux least; a false sense of safety; must not break `make shots` | Medium |
| **Suggest merging coins when fees are low** | Bitcoin-Safe | merging links the coins, so only within a compartment and with a warning | Medium |
| **Click through inputs and outputs to earlier transactions** | Sparrow, Bitcoin-Safe | the server learns which other transactions interest the user; those are not the wallet's own and need the same checks | Medium |
| **Decoy wallet under a second password** | BlueWallet, Cove, Nunchuk | wallet files are listed by name, so another one is visible; hard to make believable; people may rely on it under threat | Low |
| **Other languages** | Liana, Bitcoin-Safe | a wrong translation of a warning can cost coins; every text change needs all languages; longer texts in the signer's small window | Medium |
| **Screen reader support**: basic use is built, the rest here | Sparrow | people who cannot see the screen need to hear the seed words too (the author, 2026-12-25), but what a screen reader can read, other programs can as well (`SECURITY.md` S19), and so can people nearby; the flow view and the chart have no text version, Windows and Linux are not tried; Slint has gaps in tables, scrolled content and speed with long lists | High for those who need it |

### Bigger directions

| Idea | Who has it | Problems it might bring | Useful |
|---|---|---|---|
| **Compact block filters** (BIP157, BIP158): sync from Bitcoin's own network, no Electrum server | Wasabi, Bitcoin-Safe | a second backend beside Electrum; slow first sync and more data; unconfirmed payments are not in the filters; more code that reads outside data | High for privacy, much work |
| **Cosigners exchange PSBTs over Nostr**, encrypted | Electrum, Bitcoin-Safe | relays see who talks to whom and when; one more network protocol and set of keys; PSBTs from outside arrive by themselves | Medium, for multisig with several people |
| **Coinjoin** | Wasabi; ended in Trezor Suite in 2024 with its coordinator | depends on a coordinator, some have shut down; signs often and without a person, against the signer's design; legal risk; some services refuse such coins | Low |
