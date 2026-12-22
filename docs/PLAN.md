# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## NFC cards (agreed 2026-12-22: next, the author's reader is an ACS ACR1252U)

The reader code and Coinkite's cards (TAPSIGNER, SATSCHIP, SATSCARD) are
built (see `FEATURES.md`, "Hardware wallets" → "TAPSIGNER and SATSCARD");
still to do:

- **The signer shows it is reading** (asked 2026-12-22): its status light
  blinks green while it looks for a card on the reader and while it
  talks to one.
- **A card of the wrong kind is named** (from the author's run
  2026-12-22: a Tangem card or SATSCARD held while a TAPSIGNER was
  wanted did nothing visible): the signer says what is on the reader
  and what it waits for instead.
- **Tangem (`crates/hw-tangem`)**: Tangem Wallet cards and rings, from
  Tangem's open-source SDK (TLV over APDU, its session encryption):
  read the card, its secp256k1 wallet's account keys (derived on the
  card), sign sighashes (blind), each signature checked. The access code
  is typed on the signer. The author's card has firmware 6.33r (the
  protocol before COS 8: TLV, optional Fast/Strong AES session).
  No emulator: tried on the author's card.
- **Is it genuine?** (agreed 2026-12-22) Without the network the card
  only proves it holds its key (`AttestCardKey`). The full check is
  offered, not run unasked: the signer explains what it does (the app
  sends the card's id and public key to Tangem's server and gets back
  Tangem's signatures, so Tangem learns that this card is used here and
  when), and only if the user agrees does the app fetch them and the
  signer check them against Tangem's manufacturer key.

## Passport multisig (agreed 2026-12-22: next)

Built (see `FEATURES.md`, "Multisig" → "On Passport"); still to do:

- The setup file saved for microSD (it is shown as QR codes and as text
  in Information only).
- Whether Passport takes the setup straight after its export or later
  from its own multisig menu: tried on the author's Passport.

## Electrum seeds (agreed 2026-12-20: must come soon, full support)

Every seed type Electrum has, restored and (where Electrum can) created.
Checked against Electrum's own test vectors.

| Type | How it is recognised | Keys and addresses |
|---|---|---|
| Standard (2.x) | prefix `01` | BIP32 from the seed; P2PKH at `m/0/*`, change `m/1/*` |
| Segwit (2.x) | prefix `100` | P2WPKH at `m/0'/0/*`, change `m/0'/1/*` |
| 2FA (2.x) | prefix `101` | 2-of-3 P2SH multisig: two keys from the seed (`m/0'`, `m/1'`), the third TrustedCoin's, derived from its public key as Electrum does |
| 2FA segwit (2.x) | prefix `102` | the same as P2WSH |
| Old (1.x) | 12 words from Electrum's 1626-word list, or 32 hex | not BIP32: a master public key stretched from the seed, uncompressed P2PKH keys in Electrum's old sequence |

- **Prefix**: HMAC-SHA512(key "Seed version", the normalized words: NFKD,
  lowercase, accents and extra spaces removed); its hex must start with
  the prefix.
- **Seed** (2.x): PBKDF2-HMAC-SHA512(words, "electrum" + passphrase,
  2048 rounds). The passphrase is Electrum's "seed extension"; old seeds
  have none.
- **Enter**: on the signer like BIP39 words (same keyboard, decoys,
  random order). The type is found from the words, not chosen; a phrase
  that is also valid BIP39 asks which one is meant. Lookup and ticks as
  for BIP39.
- **New**: Import and New both offer Electrum format. New makes standard
  or segwit seeds the way Electrum does (entropy, then the first phrase
  with the right prefix that is neither an old seed nor valid BIP39).
  2FA seeds cannot be made: that needs TrustedCoin's server.
- **2FA wallets**: restored as a 2-of-3 multisig wallet holding both of
  the seed's keys, so they spend without TrustedCoin (Electrum's "disable
  2FA" restore). The TrustedCoin key is the third, watch-only.
- **Old seeds**: a new keychain kind, since they are not BIP32 and have
  no descriptor; the signer derives and signs them itself.
- **Store**: the words in the vault (Show seed shows them again), the
  type with them; key files work the same way.
- **Tests**: Electrum's vectors for every type, with and without
  passphrase; a fuzz target for phrase recognition.

## Code hardening (agreed 2026-12-21)

Fix `CODE.md` C8–C12, each removed from `CODE.md` in its fixing commit.
Then run the camera on a Mac and the app on Windows (`HARDWARE.md`).
