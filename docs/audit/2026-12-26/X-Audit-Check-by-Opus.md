# Check of the backdoor audits (2026-12-26)

Written by Claude Opus 5.6 (Claude Code), which checked the claims of the
three `X-Audit-*` reports against the code.

None of the three reports shows a backdoor, and my own checks found none. The reports aren't equally trustworthy, though: **reject Argon's as evidence, accept Gemini's with corrections, and accept GPT's as written**.

The reports are kept as received (`21158bc`):
[Argon](X-Audit-Argon-4-20261226.md), [Gemini](X-Audit-Gemini-3.8-20261226.md),
[GPT](X-Audit-GPT-6.3-Astra-20261226.md). `S<n>` refers to [SECURITY.md](SECURITY.md).

## Argon: rejected
Much of it describes code that isn't in Gallium. Eight of the files it cites don't exist, including `core/src/signing.rs`, `core/src/seed.rs` and `chain/src/tls.rs`. Neither do `SessionGate`, `HOLD_NS`, `verify_prevout` or `CertMemory`.

| Claim | What the code does |
|---|---|
| Windows tokens and job objects block the signer's network | **False, and the most dangerous claim.** Windows doesn't enforce this (S3) |
| Linux uses Landlock | Seccomp only, with no file restriction (S2) |
| Update check, price, fee and OpenAlias lookups | None exist; the only HTTPS request is Tangem's card check |
| Builds run with `--network none --offline` | Neither is set; the build container has network access |
| All base images are pinned by digest | The build image is; the BitBox, Trezor and Coinkite emulator images are not |
| Argon2id with 64 MiB and 4 lanes | 256 MiB and 1 lane |
| Seeds need 120 events | 200 mouse samples and 40 keys |
| SLIP-39 shares are created | They are only read and combined |
| Every sensitive action needs a 1.2 s hold | Only software signing, deleting a wallet and exporting keys do |
| Factory root keys for BitBox, Ledger and Trezor | Only Coinkite and Tangem have one |
| `unsafe` for Linux V4L2 and Windows WinRT | The camera is macOS only; NFC uses PC/SC |

Its "no backdoors" verdict may be right, but this report doesn't support it.

## Gemini: mostly correct
- **Rejected:** "user funds remain protected" if the app is compromised. Such an app can read the keys of wallets without a password and imitate the signer's screens (S1).
- **Rejected:** "exhaustive review". Nothing in the report supports that.
- **Misleading:** it lists the macOS and Linux sandboxes but never says Windows has none (S3).
- **Too broad:** "all process allocations" are wiped. `gallium-bluetooth` doesn't use the wiping allocator, and memory allocated by C code isn't covered.
- **Minor:** only the Trezor emulator downloads use `fetch()`; BitBox has its own checksum check. Taproot signatures also mix in fresh randomness, so they aren't deterministic.

## GPT 6.3 Astra: nothing rejected
The code references, dependency counts and policy defaults I checked were right. It also says plainly that it can't rule out a backdoor. I can't verify its account of which models did what.

## What I checked myself
- **Vendored Trezor code:** all 16 source files are identical to the upstream commit it names.
- **Vendor keys:** the Coinkite and Tangem keys match the ones those companies publish.
- **Signing:** every signing path I traced waits for approval on the signer.
- **Seeds and keys:** new ones use the operating system's randomness, and no reply type to the app carries a seed or private key.
- **Release builds:** they ignore the variables that could swap in another signer.

I didn't read every line, audit the 706 crates.io packages, or examine compiled binaries. The reports reveal no new issue for `SECURITY.md`.
