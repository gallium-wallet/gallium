# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Electrum seeds (agreed 2026-12-20: must come soon, full support)

Built but for one form: an old (1.x) seed written as 32 (or 64) hex
digits instead of words. `core::electrum` reads it; the signer's seed
entry takes only words, so it cannot be typed yet.

## Code hardening (agreed 2026-12-21)

Fix `CODE.md` C8–C12, each removed from `CODE.md` in its fixing commit.
Then run the camera on a Mac and the app on Windows (`HARDWARE.md`).

## README from the website's data (agreed 2026-12-23)

`make site` also writes the repository's `README.md` from `docs/site.json`
and the docs it reads: a link to the website, a short list of features and
protections, the hardware wallets with their test status, how to build.
