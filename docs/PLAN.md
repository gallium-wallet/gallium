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

## Website (asked by the author 2026-12-22)

A generator for a static site on GitHub Pages: `make site
OUT=../gallium-wallet.github.io`, re-run at will, writing outside the
tree. Its content comes from the docs through one file easy to parse
(`docs/site.json`, updated when a feature is built): features, hardware
support (runs on real devices from `HARDWARE.md`), security, what sets
Gallium apart, what is new in each version, screenshots from `make
shots`, why choose it, the download, how to build and install it from
the repository (self-signed), and the Slint badge.
