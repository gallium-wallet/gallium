# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md` or `CODE.md`, written as direct,
concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Docs policy cleanup (agreed 2026-12-21: first thing next)

- Rename `bionic-report.md`, `gemini-report.md` to
  `ANALYSIS-2026-12-21-muse.md`, `ANALYSIS-2026-12-21-gemini.md`.
- Trust model: boundaries in `ARCHITECTURE.md`; `SECURITY.md` "Limits of
  the design" points to it instead of repeating it.
- One fact, one place: `FEATURES.md` links to `ARCHITECTURE.md` /
  `TESTS.md` for protocol, storage and test detail; fix `HARDWARE.md`'s
  pointer.
- File headers match CLAUDE.md (`THREATS.md`; `FEATURES.md` and
  `HARDWARE.md` get a "Rule for this file" line).
- Author to decide: remediation in `CODE.md` but not `SECURITY.md`; the
  external-edit rule covering every doc.
- Rewrap CLAUDE.md line 41.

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
