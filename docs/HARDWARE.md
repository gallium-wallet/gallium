# Gallium — Tested on real hardware

What has been tried on real hardware, as reported by the project's
author. Emulator suites and automated tests are in `TESTS.md` and
`FEATURES.md` (they are in the code); this file holds what the code
cannot show. Add a dated line per run.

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
| 2026-12-19 | Continuity Camera iPhone (for Passport) | scanning | only locked, landscape and still; one gave black frames (not diagnosed) |

## Not yet run on a real device

- Ledger (anything, multisig included)
- Trezor Safe 7 (the author's has its USB port turned off on purpose)
