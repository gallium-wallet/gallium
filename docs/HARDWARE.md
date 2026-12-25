# Gallium — Tested on real hardware

**Rule for this file: only runs on real hardware wallets (and the
cameras that read them), as reported by the project's author, one dated
line per run.** Emulator suites and automated tests are in `TESTS.md`;
what each device supports is in `FEATURES.md`.

"Everything" means: reading accounts (new wallet from the device),
signing transactions, showing addresses on the device and signing
messages.

| Date | Device | What | Result |
|---|---|---|---|
| 2026-12-25 | Tangem card | Gallium (9b22894 or shortly before): tested; the signer showed no warning of change that goes far (whether coins were sent: not said) | works |
| 2026-12-25 | Hardware wallet (which one, and whether coins were sent: not said) | Gallium (ecbd198): signed on it; the signer showed no warning of change that goes far | works |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (6ddf38a), its passphrase turned on: five more accounts read without the passphrase asked again; signed with this wallet (a payment or the signing test: not said) | works |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (7126ec7), its passphrase turned on: a new wallet read with an empty passphrase; then five more accounts: the passphrase asked again although the wallet was open, another one entered and refused as another wallet's | refusal works; **asked once too often** |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (7126ec7): the wizard's button for five more accounts of each type: the Trezor connected again, more accounts loaded | works |
| 2026-12-25 | Trezor (model not said) | Gallium (c2da75f), macOS: connected with the wizard's "Read via USB" / "Read via Bluetooth" buttons | works |
| 2026-12-19 | Trezor Model One | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Model T | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Safe 3 | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Safe 5 | everything; passphrase asked once | works |
| by 2026-12-20 | BitBox02 | everything | works |
| by 2026-12-20 | Foundation Passport | everything (accounts from Envoy and Sparrow exports read with the Mac's camera, Verify Address, signing, messages) | works |
| by 2026-12-20 | Trezor and BitBox02 | multisig: New wallet → Multisig vault with device keys, signing | works |
| 2026-12-22 | Foundation Passport, Tangem card | mainnet: a small payment from the Tangem wallet (made in Tangem's app) to a 2-of-2 multisig of a Gallium Signer seed and Passport, then back from the multisig (signed on the signer and on Passport) to the Tangem wallet | works |
| 2026-12-22 | Foundation Passport | multisig deleted on Passport, then the setup file from its microSD imported anew | works |
| 2026-12-22 | Foundation Passport | multisig setup file saved to its microSD from Information (968dee6) and imported on Passport: refused as a duplicate of the multisig it already held (same setup) | works |
| 2026-12-22 | Foundation Passport | multisig setup: taken right after the key export (Connect Wallet → Sparrow, the key read with the Mac's camera, then Passport offered to scan Gallium's setup code) | works |
| 2026-12-22 | Foundation Passport | multisig: key read in the Multisig vault wizard, setup imported on Passport, address verified on Passport, addresses match (signing not tried yet) | works |
| 2026-12-22 | ACS ACR1252U reader, Tangem card of a backup set (firmware 6.33r, an access code set) | Gallium (7d33362): wizard → Tangem → Is it genuine? → Check it on the signer: card read, key proven, Tangem's server answered, the signer's check passed (genuine) | works |
| 2026-12-22 | ACS ACR1252U reader, Tangem card of a backup set (firmware 6.33r, an access code set) | Gallium (f455a52): New → Hardware wallet → Tangem, accounts read, wallet created and its history found; a message signed and verified; a transaction signed; access code right, wrong and empty; the card taken off and another card laid on | works |
| 2026-12-22 | ACS ACR1252U reader, Tangem card B of a backup set (firmware 6.33r, an access code set, no passcode) | `--tangem`: no code typed, stops after `READ`; a wrong code refused; the right code: card key proven, the same wallets and the same m/84'/0'/0' key as card A: the two cards are one backup set | works |
| 2026-12-22 | ACS ACR1252U reader, Tangem cards A and B of a backup set (firmware 6.33r, an access code set, no passcode) | `--nfc`: B named, "an access code set". `--tangem`: B with a wrong code refused ("the access code is wrong"); A with the right code in a Strong session: card key proven (`AttestCardKey`), wallets list (0 secp256k1; 1 ed25519, 2 bls12381_G2_AUG, 3 bip0340, 4 ed25519_slip0010; all backed up), m/84'/0'/0' key derived on the card | works |
| 2026-12-22 | ACS ACR1252U reader, Tangem card B of a backup set (firmware 6.33r) | `gallium-signer --tangem`, default access code: `READ` answered (HD wallets on); `AttestCardKey` and the wallets list answered 6AF1 (wrong access code) | card read; nothing past `READ` |
| 2026-12-22 | ACS ACR1252U reader, Tangem card (firmware 6.33r, 20 wallets, no access code) | `gallium-signer --nfc`: reader found, Tangem card named; a YubiKey on USB listed as a reader of its own | works |
| 2026-12-19 | Continuity Camera iPhone (for Passport) | scanning | only locked, landscape and still; one gave black frames (not diagnosed) |
| 2026-12-23 | The Mac's camera (eb3fc11, after the camera code fixes) | New wallet → Foundation Passport: camera opened, a QR code read | works |
| 2026-12-25 | Trezor Model One, USB | Gallium (the code of 1.0.5): a wallet added, and signed for | works |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (e852037) signed with a Developer ID, without a Bluetooth entitlement: macOS asked for permission again, then all worked | works |
| 2026-12-25 | Trezor Safe 7 over Bluetooth, the Mac's camera, Tangem card | Gallium (d3d1cfe, the signer kept from having programs opened): signed with the Safe 7, a QR code scanned, the Tangem card read | works |
| 2026-12-25 | Trezor Safe 7 (firmware 2.13.2), Bluetooth (macOS) | Gallium (4e39fa3), the Trezor locked: its PIN screen came by itself and all worked; opened by hand quickly before that, it closed once and stayed the second time; the signer cancelled while the PIN screen was up and started again: typing went on | works |
| 2026-12-25 | Trezor Safe 7 (firmware 2.13.2), Bluetooth (macOS) | Gallium (c840fb6), the Trezor locked: the same as with 2.12.5 below, while the signer said "Resuming the encrypted channel"; once it said "No answer: connecting again", the PIN screen stayed | **does not work** |
| 2026-12-25 | Trezor Safe 7 (firmware 2.12.5), Bluetooth (macOS) | Gallium (c840fb6), the Trezor turned on, unlocked and locked: not found while its screen was dark, found once woken with its side button; its PIN screen did not come by itself, and opened by hand it often closed after a second (it stayed at the fourth try) | **does not work** |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (0857d94), the Trezor locked, two digits of the PIN typed on it before "sign" on the signer: its PIN screen started over | **does not work** |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (0857d94), the Trezor locked and left alone until the signer said to unlock it: about half the time its PIN screen came by itself and all worked to the end; otherwise it did not come, and after unlocking by hand the signer stayed on "unlock" | **works half the time** |
| 2026-12-24 | Trezor Model T (updated to firmware 2.13.2) | Gallium (1.0.4): all of the tests on 2.6.3 below again | works |
| 2026-12-24 | Trezor Model T (firmware 2.6.3) | Gallium (1.0.4): a new wallet, a new multisig of a signer wallet and it, and a new wallet with a passphrase; with all of them open, both single-key wallets sign messages; the multisig's signing test passed. No coins sent | works |
| 2026-12-24 | BitBox02 | Gallium (0b8a6a6, after the USB fix): tested again, the signer did not crash once | works |
| 2026-12-24 | BitBox02, Tangem card | Gallium (a2880c5): a multisig of the two, registered on the BitBox02; the signing test on both; coins received and sent | works |
| 2026-12-24 | BitBox02 | Gallium (a2880c5): a new wallet with native segwit, nested segwit and taproot accounts: the signing test (the BitBox02 shows 0 sent and no fee) and messages signed with all three; coins received at a nested segwit (`3…`) address and sent back | works |
| 2026-12-24 | BitBox02 | Gallium (a2880c5): the signer crashed four times (making the wallet, the signing test, sending), each time working when tried again | **does not work** |
| 2026-12-24 | Foundation Passport, Tangem card | Gallium (a2880c5): coins received and sent with a multisig of the two; then Wallet → Signing test… (1 sat, no fee) on both | works |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (a2880c5): a wallet closed and opened again, a message signed; its passphrase asked when needed, a wrong one and an empty one refused | works |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (a2880c5, after the multisig fix): coins sent from a multisig of two wallets of the same Trezor (standard and passphrase) to a multisig of a signer wallet and the Trezor, and from there back to the original wallet | works |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (1.0.3): a multisig of a signer seed and the Trezor, with its standard or its passphrase wallet: the signing test fails ("the Trezor's signature for input 0 does not fit: refused") | **does not work** |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (1.0.3): a multisig of two wallets of the same Trezor (standard and passphrase): the second key refused ("another device or passphrase?") until the Trezor was unplugged; the signing test then fails for both keys ("Input does not match scriptPubKey") | **does not work** |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (1.0.3): its standard and its passphrase wallet closed and opened again: only the newest one signs | **does not work** |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (1.0.3): wallets with native and nested segwit accounts, standard and with a passphrase: made, the signing test passed, messages signed with both kinds of address | works |
| 2026-12-23 | Foundation Passport, Tangem card | Gallium (1a8b4e3): the optional signing test; a new multisig of Tangem ("+ Hardware wallet") and Passport ("+ Existing wallet"), its setup imported on Passport by QR; signed with Tangem and with Passport; coins received and sent | works |
| 2026-12-23 | Tangem card | Gallium (23db104): coins received at a nested segwit (`3…`) address of a Tangem wallet, then sent together with a coin at a native segwit (`bc1…`) address to a third address of the wallet | works |
| 2026-12-23 | Foundation Passport | Gallium (409b730, its signing test after the address check, still part of making the wallet then): a new wallet made with it | works |
| 2026-12-23 | Foundation Passport | Gallium (23db104): a new wallet: Envoy export read with the Mac's camera; the signer then shows its signing test while Passport's Connect Wallet asks for a receive address | **wrong order** |
| 2026-12-23 | Tangem card | Gallium (23db104, with the signing test): a new Tangem wallet and a new multisig of it and a signer wallet made, the same addresses as before; a message signed with a nested segwit (`3…`) address. No coins sent | works |
| 2026-12-23 | Tangem card | Gallium (2e8f5f0): a multisig made with Tangem and an existing wallet; a message signed with the Tangem wallet, a wrong access code refused | works |
| 2026-12-23 | Tangem card (firmware 6.33r) | Gallium (737f8c5): a new multisig of a signer seed and Tangem (its key at the BIP87 path): coins received and sent back, signed on the signer and on Tangem; the key is the same with "+ Existing wallet" and "+ Hardware wallet" | works |
| 2026-12-23 | Tangem card (firmware 6.33r) | `--tangem`: paths of up to five steps derived, hardened or not; those of six refused ("no such wallet") | five steps at most |
| 2026-12-23 | Tangem card | Gallium (e12794d): sending from a multisig of a signer seed and Tangem (its key read with "+ Hardware wallet" or "+ Existing wallet", the same addresses): signed on the signer, then on Tangem after its access code "the card has no such wallet" | **does not work** |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (448637c): a coin sent to another address of the same wallet, fee 548 sats; the Trezor showed 548 sats as the amount and as the fee included; the right coin went to the right address | works |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (448637c), the Trezor locked: its PIN screen started over while the PIN was typed, three times for one transaction (the signer connected again after 5 silent seconds) | **does not work** |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (448637c), after both forgot each other: the Mac's pairing only, no 6-digit code of the Trezor's own asked; ✕ in the Bluetooth window ended the connection at once | works |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (af0469b), already paired with the Mac: a new wallet of an existing Trezor wallet, its history found. No coins received or sent | works |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (af0469b), after "forget all" on the Trezor only: found nearby, then "Peer removed pairing information" until the Mac forgot it too | error as reported by macOS |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (af0469b), after both forgot each other: the Mac's pairing (the same code on both, confirmed), then the signer stayed on "talking to Trezor" with nothing on the Trezor, until cancelled | **does not work** |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (af0469b), tried again after that: the Trezor's own code typed on the signer, a message signed. "Flaky", but otherwise it works | works |

## Not yet run on a real device

- Ledger (anything, multisig included)
- Trezor Safe 7 over USB (the author's has its USB port turned off on purpose)
- TAPSIGNER, SATSCHIP, SATSCARD (anything)
