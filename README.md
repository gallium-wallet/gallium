<!-- Written by `make site` (site/generate.py) from docs/site.json and the docs it reads: edit those, not this file. -->

# Gallium

**A Bitcoin wallet whose keys live in a separate signer that never touches the network.**

Gallium is a lightweight desktop Bitcoin wallet for macOS, Linux and Windows. A network-facing app shows your history and builds transactions; a separate signer, drawn like a hardware device, holds the keys, checks every transaction itself and signs only when you hold ✓. Coins are kept in compartments that never mix by accident, and the Electrum server is never trusted.

**Website: [https://gallium-wallet.github.io](https://gallium-wallet.github.io)**

![Gallium's history view](https://gallium-wallet.github.io/img/history.png)

## Features

- **Wallets**: BIP39 seeds, typed only on the signer · SLIP-39 shares · Electrum seeds · Old Electrum (1.x) seeds, marked legacy · Private keys and sweeps · Watch-only · Mainnet, Testnet4, Signet · A clearer way to set up any wallet
- **Hardware wallets**: Optional signing test · Several Trezor wallets at once · Trezor hidden wallets in the wizard · Bluetooth support on macOS, with Trezor Safe 7 · TAPSIGNER and SATSCHIP over NFC · SATSCARD sweep · SATSCARD slots in a list · Tangem cards and rings · Bluetooth support on Linux, with Trezor Safe 7 · Bluetooth support on Windows, with Trezor Safe 7 · Clearer help with a Trezor over Bluetooth · Your computer's name on the Trezor · Untested devices are marked · Keycard Shell · Keycard · Keycard: older cards only if you allow them · Coldcard · Coldcard Q by QR codes · Camera support on Linux, with Passport · Camera support on Windows, with Passport · Devices on or off
- **Coin control**: Compartments · Coin control by default · Change split and dust freezing · Clearer compartments, coins and addresses · Sort your coins, set the column widths
- **Sending**: Fee bumps · PSBT everywhere · Sign with a memory card · See the payment before you make it · Change the coins at any point · Fee warnings and BIP21 · Retry failed payments · Change you can recover · Warning for unsafe addresses
- **Servers and privacy**: SPV on mainnet · Several servers: compare or split · Tor and TLS · Certificates you decide on · Servers on or off
- **Signer**: Hold to sign · Spending policy and approval log · Security phrase · Self-check · The signer can't change your other files (Linux) · The signer can't change your other files (macOS) · The signer can't have macOS go online for it · Typing on the signer is kept from listening programs (macOS) · The way screen readers use can be closed (Linux) · See whether your computer protects itself · The signer starts with nothing of the app's · The app is kept from your wallet files (macOS) · SELinux on Fedora · AppArmor on Ubuntu and Debian
- **Key storage**: Encrypted wallet files · Key files on a drive · Backup / use elsewhere
- **Multisig**: Multisig vaults · A vault set up step by step · Test your vault's backup · See what you checked, and when · Import from other wallets · Passport as a multisig key · Setup file to microSD · Setup file from a USB stick or microSD · Existing wallets as keys
- **Everyday**: Much easier to read and use · A block explorer built in · Recognize known addresses · Better instructions for moving to other wallets · Know what your wallet file gives away · A clearer History page · A clearer Receive page · How to pay from the other wallet too · What you need to restore a wallet · Message signing · Settings, redesigned · The signer's settings, redesigned · Accessibility: screen readers and full keyboard use · Sweeps start with your default fee · Copy an address from a transaction · Load more addresses · Notifications
- **Builds**: Reproducible builds · Packages checked while you make them · Known checksums of each release · One command for every platform · Packages for Linux

Every detail, written from the source code: [FEATURES.md](https://github.com/gallium-wallet/gallium/blob/main/docs/FEATURES.md).

## Security

- **Audited against Bitcoin's rules**: Keys, transactions and signatures are handled by the widely used rust-bitcoin library with libsecp256k1, Bitcoin Core's signature library. Gallium's own code on top of it went through a deep analysis by an AI model (Claude) against Bitcoin's consensus rules, relay policy and BIPs: 22 findings, 19 of them fixed in 1.0.6, two narrowed and one dropped. What is left is public.
- **Signer sandbox**: On macOS (Seatbelt) and Linux (seccomp) the signer cannot open internet sockets or start programs; no debugging and no core dumps. Windows does not enforce it yet (see the open issues below).
- **Every server claim checked**: txids computed locally, amounts from verified parents, unconfirmed spends of your coins must be validly signed by your key, amounts above 21 M BTC refused.
- **Every device signature checked**: Signatures from hardware wallets are checked against the PSBT's own sighash for exactly the reviewed transaction before they are kept.
- **Hostile input parsed as hostile**: Server answers, PSBTs, frames between the two processes, camera codes and NFC cards' replies are treated as hostile; the parsers are fuzzed.
- **A strict pipe between app and signer**: Length-prefixed JSON frames of one expected type, unknown fields refused; any rule break ends the session.
- **Reproducible builds**: Computers with the same kind of processor build one commit to the same bytes, so anyone can check a build against the published source: with `make verify-release` against the known checksums of a release, or with `make verify` against a build of your own.
- **Secrets kept short-lived**: An open wallet in the app holds public data only; in the signer, decrypted secrets stay session-encrypted until the wallet is locked or closed and are wiped (best effort).

Known security issues: 12 open (5 high, 5 medium, 2 low), each with its source in the code, in [SECURITY.md](https://github.com/gallium-wallet/gallium/blob/main/docs/SECURITY.md); what they mean for users in [THREATS.md](https://github.com/gallium-wallet/gallium/blob/main/docs/THREATS.md). The design and its trust model: [ARCHITECTURE.md](https://github.com/gallium-wallet/gallium/blob/main/docs/ARCHITECTURE.md).

## Hardware wallets

| Device | Connection | Run on a real device | Emulator suite |
|---|---|---|---|
| Foundation Passport | Animated QR codes both ways, read with the computer's camera | yes (2026-12-29) | — |
| Keycard Shell | Animated QR codes both ways, read with the computer's camera | not yet | yes |
| BitBox02 | USB | yes (2026-12-30) | yes |
| Trezor Model One | USB | yes (2026-12-31) | yes |
| Trezor Model T | USB | yes (2026-12-30) | yes |
| Trezor Safe 3 | USB | yes (2026-12-28) | yes |
| Trezor Safe 5 | USB | yes (2026-12-28) | yes |
| Trezor Safe 7 | Bluetooth | yes (2026-12-30) | yes |
| Ledger Nano S Plus, X, Stax, Flex | USB, Bitcoin app 2.x | not yet | yes |
| Coldcard Mk4, Mk5, Q | USB, files on a memory card, or QR codes (Q only) | not yet | yes |
| TAPSIGNER, SATSCHIP | NFC on a USB PC/SC reader | not yet | yes |
| SATSCARD (sweep) | NFC on a USB PC/SC reader | yes (2026-12-29) | yes |
| Tangem cards and rings | NFC on a USB PC/SC reader | yes (2026-12-31) | — |
| Keycard | NFC on a USB PC/SC reader | not yet | yes |

Real-device runs: [HARDWARE.md](https://github.com/gallium-wallet/gallium/blob/main/docs/HARDWARE.md). Tests and emulators: [TESTS.md](https://github.com/gallium-wallet/gallium/blob/main/docs/TESTS.md).

## Platforms

- **macOS**: Apple Silicon, built from source: signed ad hoc for your own Mac, or with a Developer ID of your own for any Mac. The signer runs in a Seatbelt sandbox.
- **Linux**: x86-64 and aarch64, built from source. The signer runs under seccomp. NFC readers need pcscd.
- **Windows**: x86-64 and aarch64, built from source. The signer's network and program sandbox is not enforced on Windows yet.

## Build

Everything builds in Docker: the host needs only Docker, make and git.

Recommended: check out the tag of a release and build that; without it you build the newest changes, which may not be tested yet.

```sh
git clone https://github.com/gallium-wallet/gallium.git
cd gallium
git checkout v1.3.0
make linux-deb  # Ubuntu, Debian: a package in dist/
make linux-rpm  # Fedora: a package in dist/
make macos-dmg  # Mac: a disk image in dist/, for this Mac only
```

The last three print every file that goes in and whether it matches the known checksums of the release. If one differs, nothing is made (`ANYWAY=1` if you changed the source yourself).

All build commands:

```sh
make            # every platform: all three below
make macos      # dist/Gallium.app, signed ad hoc for this Mac
make linux      # dist/linux-x86_64/ and dist/linux-aarch64/
make windows    # dist/windows-x86_64/ and dist/windows-aarch64/
make check      # formatting, clippy and the tests
```

Builds are reproducible on computers with the same kind of processor (Intel/AMD or ARM): `make verify-release V=<version>` builds a release and compares it with its known checksums (`checksums/`, where there is a list for it), and `make verify BUILD=<app, dmg or folder>` compares a build with your own of the same commit. More on the [website](https://gallium-wallet.github.io#verify).

## Not affiliated with any hardware maker

Gallium is a free, non-commercial and independent project. It is not made, endorsed or supported by Foundation, BitBox, Trezor, Ledger, Coinkite, Tangem, Keycard or any other maker of the hardware it works with. Their names and trademarks belong to them and are used only to say what Gallium works with.

## License

Free software under the GPL-3.0-only license ([LICENSE](LICENSE)). The user interface is made with [Slint](https://slint.dev).
