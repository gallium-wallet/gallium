# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Code hardening (agreed 2026-12-21)

Left:

- C19: memory wiped when freed, in the signer and the main app; its cost
  measured. Removed from `CODE.md` in the fixing commit.
- Run the app on Windows.

## Multisig keys from existing wallets (agreed 2026-12-23)

The Multisig vault wizard also offers the user's existing wallets as
keys: one with a seed (unlocked on the signer, which derives the multisig
key), in a key file, or of a hardware wallet (the device gives the key).
Not offered: multisig, watch-only and private-key wallets, old Electrum
seeds. The warning about several signer seeds in one place covers them.
