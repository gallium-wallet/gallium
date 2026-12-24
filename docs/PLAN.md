# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Code hardening (agreed 2026-12-21)

The fixes are in; left: run the app on Windows.

## Trezor and the signing test (asked by the author 2026-12-24)

- Multisig on Trezor firmware that cannot sort a multisig's keys (Model
  One before 1.13.0, the others before 2.8.7: it ignores
  `pubkeys_order`): send the keys already sorted for each address.
- Read the firmware's version and tell the user to update when it is
  that old.
- Several wallets of one Trezor (standard and passphrase) open at once:
  a session for each; closing a wallet forgets its session.
- Signing test: the smallest amount (1 sat), no fee; the window's button
  says Done once every device has passed.
