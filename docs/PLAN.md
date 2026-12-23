# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Code hardening (agreed 2026-12-21)

The fixes are in; left: run the app on Windows.

## A signing test before a wallet's first address (agreed 2026-12-23)

- One check in common code, the same for every device: a made-up coin at
  the new wallet's own first address (each account's, or the multisig's)
  is spent in a PSBT that is never sent; the device signs it at the real
  path, and its signature is verified against its key.
- The signer runs it while making the wallet, single-key and multisig,
  each device on its own. If it fails the wallet is not made, and the
  reason is shown.
- Keys held elsewhere cannot be tested; the signer says so.
- Order: Tangem and TAPSIGNER, then BitBox02, Trezor and Ledger (first on
  their emulators), then Passport by QR; keys on the signer too.
