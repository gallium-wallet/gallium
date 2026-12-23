# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Code hardening (agreed 2026-12-21)

The fixes are in; left: run the app on Windows.

## Tangem as a multisig key it can sign with (agreed 2026-12-23)

The card derives at most five steps, BIP48 keys sign at six. Tangem's
multisig key is taken at m/48'/coin'/script' instead (vault number 0
only); other keys stay at BIP48 paths.
