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
| 2026-12-19 | Trezor Model One | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Model T | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Safe 3 | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Safe 5 | everything; passphrase asked once | works |
| by 2026-12-20 | BitBox02 | everything | works |
| by 2026-12-20 | Foundation Passport | everything (accounts from Envoy and Sparrow exports read with the Mac's camera, Verify Address, signing, messages) | works |
| by 2026-12-20 | Trezor and BitBox02 | multisig: New wallet → Multisig vault with device keys, signing | works |
| 2026-12-22 | Foundation Passport | multisig: key read in the Multisig vault wizard, setup imported on Passport, address verified on Passport, addresses match (signing not tried yet) | works |
| 2026-12-22 | ACS ACR1252U reader, Tangem card (firmware 6.33r, 20 wallets, no access code) | `gallium-signer --nfc`: reader found, Tangem card named; a YubiKey on USB listed as a reader of its own | works |
| 2026-12-19 | Continuity Camera iPhone (for Passport) | scanning | only locked, landscape and still; one gave black frames (not diagnosed) |

## Not yet run on a real device

- Ledger (anything, multisig included)
- Trezor Safe 7 (the author's has its USB port turned off on purpose)
- Passport signing a multisig transaction
- TAPSIGNER, SATSCHIP, SATSCARD (anything)
