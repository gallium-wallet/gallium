# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Code hardening (agreed 2026-12-21)

The fixes are in; left: run the app on Windows.

## The signing test as an optional step (agreed 2026-12-23)

- Making a wallet asks nothing of a device beyond reading its keys.
- The signing test is a separate, optional step in the app for every
  hardware wallet (Passport too), with an explanation of what it does.
  The signer opens again only if the user chooses to run it.
