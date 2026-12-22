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

## Reproducible builds (asked by the author 2026-12-22, a security feature)

Anyone building a commit gets the same bytes as anyone else, and can
check it with one command.

- macOS, Linux and Windows binaries byte-identical across builds of one
  commit: Linux x86-64 already is; macOS differs only in the Mach-O
  build UUID (zig's linker gives each link its own), to be set from the
  binary's own hash after linking; Windows to be checked.
- The build environment pinned as far as it reaches the output: base
  image by digest (done), toolchain (done), and what the image installs
  for the release (the macOS icons' tools), so a later image gives the
  same app.
- A command that builds a commit or tag twice from scratch and compares,
  and one that compares a build with a published list of SHA-256s; for
  macOS the comparison covers the app with its signature taken off.
- Each release records its SHA-256s; the website lists reproducible
  builds among the protections and says how to check one.

## `make` builds every platform (asked by the author 2026-12-22)

Plain `make` builds macOS, Linux and Windows; `make macos` stays for the
Mac alone.
