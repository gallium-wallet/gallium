# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Security fixes (agreed 2026-12-22: first)

Fix the issues in `SECURITY.md`, each in its own commit that removes it
there and updates `THREATS.md`. Issues whose fix is a design choice
(S1–S5: the app's file sandbox, the signer's file access, Windows,
D-Bus, inherited descriptors; S10: how a certificate is confirmed) are
agreed with the author before they are built.

- **S9** waits for a Windows VM to test it on (2026-12-22).
- **S10** (agreed 2026-12-22): a certificate that no CA vouches for, or
  one that has expired, is never accepted silently. The app shows it
  (server, why it is not verified, subject, issuer, validity dates,
  SHA-256) and the user chooses: trust once (this session), trust
  forever, reject (this session), reject forever. A trusted certificate
  past its expiry date is asked about again. A new window lists the
  known certificates and their decisions, to change or forget them.

## Passport multisig (agreed 2026-12-22: next after the security fixes)

Passport imports a multisig as a setup (script type, threshold, every
cosigner's key) from an animated QR code or microSD, then signs its
PSBTs; Gallium makes that setup file (`core::backup`, Coldcard-style)
but shows it only as text, and skips Passport's BIP48 entries.

- Passport's BIP48 key as a multisig key in the wizard.
- The setup shown on the signer as animated QR for Passport's
  Import from QR (checked against Passport's own format), and saved for
  microSD.
- Signing multisig PSBTs on Passport.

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
