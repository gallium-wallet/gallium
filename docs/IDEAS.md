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
- **SPV**: refresh the mainnet checkpoint each release; Testnet4 and
  Signet checkpoints.
- **Main app file sandbox**: sandboxes are inherited and the app starts
  the signer, so fencing the app out of the wallets folder needs a small
  unsandboxed launcher that starts signers. The signer may still write
  anywhere in the user's files (only network and programs are denied).
- **Windows signer network block**: an AppContainer, with file access to
  the wallets folder only. Windows same-user isolation is the weakest
  (other programs can read memory; the self-check says so).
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
- **Test platforms** (2026-12-22): the author will provide a Windows VM
  and a Linux host, so the full test suite runs on macOS, Linux and
  Windows; then a `TESTS.md` that shows what was tested on which platform,
  beside the headless tests and fuzzing.
- **Regtest** `bitcoind` + `electrs` (skipped: does not fit on the
  laptop) and CI building and testing the three platforms (no CI yet).
- **Supply chain**: `cargo-deny` / `cargo-vet`, reproducible builds
  checked.
- **Windows Authenticode** signing (needs a certificate).
- **CLI** (`crates/cli`) for scripting and debugging.
- **Performance budget** to measure: < 16 ms/frame scrolling 200k rows,
  < 1 s warm start; confirmed raw transactions cached across sessions,
  proofs checked lazily (coins and recent history first).

## Hardware wallets

- **Passport**: microSD files for signed PSBTs, cameras
  on Linux (V4L2) and Windows (Media Foundation). For the Continuity
  Camera trouble (`HARDWARE.md`, 2026-12-19): a friendlier scan page,
  microSD, a USB webcam.
- **Other QR devices**: Keystone, SeedSigner and Jade as a `Profile` each
  in `hw-qr` and an entry in `core::types::DEVICES`.
- **Trezor**: RBF original transactions (`orig_hash`), QR/NFC pairing,
  passphrase on the signer for models that can take it on the device.
- **Ledger**: Bluetooth (left out of the Bluetooth work in `PLAN.md`:
  its commands would pass through the app unencrypted).
- **Linux**: udev rules note for users.

## Camera and NFC in programs of their own (2026-12-25)

Like `gallium-bluetooth`, the only program with Bluetooth: a small
sandboxed helper each for the camera and for NFC, so that the signer has
neither. Not through the app, as Bluetooth goes: that is safe only for
devices whose own channel is encrypted and authenticated. The signer would
start the helper itself, before its sandbox closes, over a direct pipe.

**Camera** (macOS). The helper opens the camera and reads the QR codes; the
signer gets small gray preview pictures of a fixed largest size and the
codes' texts, both checked and fuzzed, and still parses the UR itself.

- Pros: AVFoundation, Vision, `rqrr`, `crates/camera`'s `unsafe` code and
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

## Other signer options

- 2-of-2 / 2-of-3 multisig with the virtual signer as one cosigner,
  recommended for large amounts.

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

