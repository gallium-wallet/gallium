# Gallium — Tested on real hardware

**Rule for this file: only runs on real hardware wallets (and the
cameras that read them), as reported by the project's author, one dated
line per run.** Emulator suites and automated tests are in `TESTS.md`;
what each device supports is in `FEATURES.md`.

"Everything" means: reading accounts (new wallet from the device),
signing transactions, showing addresses on the device and signing
messages.

~~Struck through~~: outdated, kept as history. A later run works, or the
message it is about was replaced; the result says since when.

Short hashes name builds from before this repository's first commit.

| Date | Device | What | Result |
|---|---|---|---|
| 2026-12-31 | Tangem card and Trezor Model One | Gallium a61b64d, on the author's Mac: a 2 of 2 multisig of the two made in the new wizard, its setup file saved to a memory card, the signing test passed (Wallet → Signing test…). Restored from that file it had the same addresses, but no device was chosen for its keys, so there was no signing test. No coins received or sent | works |
| 2026-12-30 | Trezor Safe 7, Bluetooth (Windows) | Gallium e8b3359 on the author's Windows PC, worked by Claude over SSH, the author at the device: a wallet's accounts read; a new, empty passphrase wallet made and its signing test confirmed on the Trezor; the test of another wallet refused by name when another Trezor (on the cable) or another passphrase answered. No coins received or sent | works |
| 2026-12-30 | Trezor Model One (firmware 1.12.1), USB | Gallium e8b3359 on the author's Windows PC, worked by Claude over SSH, the author at the device: found, its accounts read, a wallet made and its signing test confirmed on the Trezor. No coins received or sent | works |
| 2026-12-30 | Camera (Windows) | Gallium e8b3359 on the author's Windows PC, worked by Claude over SSH, the author at the device: its picture shown on the signer; no code read | works |
| 2026-12-30 | Tangem card | Gallium b89c215, the package 1.1.2-5 on Fedora and on Ubuntu, screen readers off on the signer (what was done: not said) | works |
| 2026-12-30 | Trezor Model One, USB | Gallium b89c215, the package 1.1.2-5 on Fedora and on Ubuntu, screen readers off on the signer (what was done: not said) | works |
| 2026-12-30 | Trezor Model T, USB | Gallium b89c215, the package 1.1.2-5 on Fedora and on Ubuntu, screen readers off on the signer (what was done: not said) | works |
| 2026-12-30 | Trezor Safe 7, Bluetooth (Linux) | Gallium b89c215, the package 1.1.2-5 on Fedora and on Ubuntu, screen readers off on the signer (what was done: not said) | works |
| 2026-12-30 | Camera (Linux) | Gallium b89c215, the package 1.1.2-5 on Fedora and on Ubuntu, screen readers off on the signer (what it read: not said) | works |
| 2026-12-30 | Camera (macOS) | Gallium 80fd02f, on the author's Mac (what it read: not said) | works |
| 2026-12-30 | Tangem card, a YubiKey plugged in | Gallium 5bbe9ac, on the author's Mac: with the reader empty the signer asks for the card; another card is named, and once it is off the Tangem is asked for again; then the Tangem itself, as before | works |
| 2026-12-30 | Trezor Model One, USB | Gallium aa249a0, the signer writing only its own files and asking only the system services listed for it, on the author's Mac: something signed | works |
| 2026-12-30 | Trezor Safe 7, Bluetooth (macOS) | Gallium aa249a0, the signer writing only its own files and asking only the system services listed for it, on the author's Mac (what was done: not said) | works |
| 2026-12-30 | Camera (macOS) | Gallium aa249a0, the signer writing only its own files and asking only the system services listed for it, on the author's Mac (what it read: not said) | works |
| 2026-12-30 | Tangem card | Gallium aa249a0, the signer writing only its own files and asking only the system services listed for it, on the author's Mac (what was done: not said). With no card on the reader the signer said "Another card … not a Tangem card": it meant the YubiKey plugged in; changed since | works |
| 2026-12-30 | Card reader (NFC) | Gallium 46589b4, the app in its sandbox, on the author's Mac (which card and what was done: not said) | works |
| 2026-12-30 | Trezor Safe 7, Bluetooth (macOS) | Gallium 5424c0a, the app in its sandbox, on the author's Mac (what was done: not said) | works |
| 2026-12-30 | Trezor, USB | Gallium 5424c0a, the app in its sandbox, on the author's Mac (which model and what was done: not said) | works |
| 2026-12-30 | Camera (macOS) | Gallium 5424c0a, the app in its sandbox, on the author's Mac (what it read: not said) | works |
| 2026-12-30 | Card reader (NFC) | Gallium 0360271, started by its launcher, on Windows, Fedora and Ubuntu (which card and what was done: not said) | works |
| 2026-12-30 | Trezor Model T, USB | Gallium 0360271, started by its launcher, the package 1.1.2-4 on Fedora and on Ubuntu (what was done: not said) | works |
| 2026-12-30 | Trezor Safe 7, Bluetooth (Linux) | Gallium 0360271, started by its launcher, the package 1.1.2-4 on Fedora and on Ubuntu (what was done: not said) | works |
| 2026-12-30 | Camera (Linux) | Gallium 0360271, started by its launcher, the package 1.1.2-4 on Fedora and on Ubuntu (what it read: not said) | works |
| 2026-12-30 | BitBox02, USB | Gallium 0360271, started by its launcher, on Windows (what was done: not said) | works |
| 2026-12-30 | Trezor Safe 7, Bluetooth (Windows) | Gallium 0360271, started by its launcher, on Windows (what was done: not said) | works |
| 2026-12-30 | Camera (Windows) | Gallium 0360271, started by its launcher, on Windows (what it read: not said) | works |
| 2026-12-30 | Tangem card | Gallium 0360271, started by its launcher, on the author's Mac: a wallet made with it through the card reader. Nothing said to be signed | works |
| 2026-12-30 | Trezor Model One, USB | Gallium 0360271, started by its launcher, on the author's Mac (what was done: not said) | works |
| 2026-12-30 | Trezor Safe 7, Bluetooth (macOS) | Gallium 0360271, started by its launcher, on the author's Mac (what was done: not said) | works |
| 2026-12-30 | Camera (macOS) | Gallium 0360271, started by its launcher, on the author's Mac (what it read: not said): macOS asked for permission first | works |
| 2026-12-29 | Foundation Passport, memory card | Gallium 9b43a1f (Linux package 1.1.2-2), on macOS, Ubuntu, Fedora and Windows: a transaction of the Passport wallet saved to the card, signed on Passport, read back in Gallium and sent to a seed made in Gallium; the coins sent back from that seed to the Passport wallet | works |
| 2026-12-29 | SATSCARD | Gallium built by the author after the fix of the run below (which commit and system: not said): the sweep "worked perfectly" | works |
| 2026-12-29 | Tangem card | Gallium (which build: not said), on the author's Mac: real coins moved "through Tangem", one of the transactions "quite big": 6 inputs, 1 output and the fee | works |
| 2026-12-29 | SATSCARD | Gallium built by the author (which build and system: not said): read and its slot unsealed; then "Sweep" said "Not ready yet: this kind of wallet cannot be created so far", nothing sent | **the sweep does not work** |
| 2026-12-29 | Tangem card | Gallium 0fd69fe, on the author's Mac: a new wallet, with the known right addresses; transactions signed, not broadcast; messages; the signing test of a multisig made before; a wrong access code and a card taken off too soon told properly | works |
| 2026-12-29 | Tangem card | Gallium on Windows (which builds, and what was done: not said), "multiple times": "worked perfectly in all those cases" | works |
| 2026-12-29 | Tangem card | Gallium, "at least in 1.1.1", on Ubuntu, Fedora and macOS (what was done: not said; asked about Linux with its security policies on) | works |
| 2026-12-29 | Tangem card | Gallium on Fedora (which build: not said): signed | works |
| 2026-12-29 | Trezor Safe 7, Bluetooth (macOS) | Gallium after 1.1.0 (the app built last, 668655c), on the author's Mac: removed and added again "in all combinations"; the app said that the Trezor is in pairing mode when it was; "all worked perfectly". No coins said to be received or sent | works |
| 2026-12-28 | Trezor Safe 7, Bluetooth (macOS) | Gallium built from 880580d, on the author's Mac. Asked for: pairing anew after "Forget all", the signing test, signing after a lock, ✕ in the Bluetooth window; "still works perfectly". With the Mac forgotten by the Trezor only, the signer said so and to forget the Trezor on the Mac too | works |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux, ARM) | Gallium, the `.deb` 1.0.12-21 for ARM (880580d), on Raspberry Pi OS (kernel 6.12, no Landlock, no AppArmor) on a ClockworkPi uConsole with a Raspberry Pi Compute Module (5 or 4: not sure), 4 GB: the app usable on its small screen and quick; paired; the wallet's signing test and a signed message. No coins said to be received or sent | works |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux, Windows) | the Gallium builds of the runs below (Ubuntu, Fedora, Windows): coins moved on all three | works |
| 2026-12-28 | Foundation Passport | Gallium on Windows and on Linux (which builds: not said): a transaction signed, codes read both ways; not broadcast | works |
| 2026-12-28 | Trezor (model not said) | Gallium (which build and system: not said): a transaction signed for a multisig with a Tangem card; not broadcast | works |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Windows) | Gallium 299516b, on the author's Windows PC, its first run there. Asked for: pairing with the code on the signer, the signing test, signing after a lock and after a restart without pairing, the Bluetooth window, a small amount of coins; "all worked perfectly", also while Windows was looking for Bluetooth devices | works |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | Gallium 1.0.12-20 (56aa8d2), on the tablet with Fedora: asked to pair anew from Gallium and run the signing test; "all worked as expected" | works |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | Gallium 1.0.12-19 (f105524), on the tablet with Ubuntu: connected when already paired; removed on the Trezor (this entry only) and on the computer, paired again, the old name and the THP pairing kept; all devices removed on the Trezor, paired again, now "Gallium on" the computer's name; each at the first try. The wallet's signing test, a message signed, small amounts of coins moved. With Fedora: pairing, a message signed and the signing test, the same | works |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | Gallium 1.0.12-17 (fdf208e), on the tablet (Ubuntu was to be next; which system: not said): paired from Gallium; connected at the third try, before that "InProgress" and "ATT error: 0x0e" while signing. With the desktop's Bluetooth settings open, "Device disconnected" halfway through the signing test, the Trezor's screen frozen; with them closed it worked at once | works; **not while the Bluetooth settings are open** |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | ~~Gallium 1.0.12-16 (0de0685), on the tablet with Fedora: in pairing mode found and paired from Gallium, the desktop's menu not used; the wallet's signing test; locked, it connected and asked for the PIN. Not in pairing mode and forgotten by the computer: listed, refused with the reason. Forgotten by the Trezor only: listed, then "does not answer", twice, without saying that the computer's pairing has to be removed. No coins said to be received or sent~~ | ~~works; the last message **not helpful**~~ the signer now says what to do (fdf208e) |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | ~~Gallium 1.0.12-15 (e6c0370), on the tablet with Fedora, repeated several times: once paired, the Trezor found and connected without the desktop's menu, the PIN asked for when it was locked, the wallet's signing test; "Looking for Trezor" rather slow. In pairing mode, removed on the Trezor or on the computer, not found by Gallium; paired from the desktop's menu, then found. No coins said to be received or sent~~ | ~~works once paired; **not found to pair**~~ works since 1.0.12-16 |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | ~~Gallium 1.0.12-10 (4c2a69d), on the tablet with Fedora, recorded step by step: paired and unlocked, the Trezor did not connect from the desktop's menu with Gallium closed either; Gallium listed it but did not connect ("InProgress"), nor did the desktop while Gallium looked. Locked, it was not listed~~ | ~~**does not connect**~~ works since 1.0.12-16 |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | ~~Gallium 1.0.12-10 (4c2a69d), on the tablet (which system: not said): connected once, after pairing by hand in the desktop's Bluetooth menu; the signer and the Bluetooth window show the Trezor only while it is connected there by hand; while Gallium looks for devices, connecting from that menu fails at once ("Connection failed - other device")~~ | ~~**does not work**~~ works since 1.0.12-16 |
| 2026-12-28 | Trezor Safe 7, Bluetooth (Linux) | ~~Gallium, the `.rpm` 1.0.12-8 (a90937b), on a tablet with Fedora and KDE: the Trezor not found until paired in the desktop's Bluetooth menu, and later only while connected there by hand, which did not always work; then the 6-digit code typed on the signer, and the wallet's signing test. The Bluetooth window opened in the middle of the screen. No coins said to be received or sent~~ | ~~signs; **not found by itself**~~ works since 1.0.12-16 |
| 2026-12-28 | Trezor (model not said) and BitBox02 | Gallium for Windows (c925c3f), on a Windows PC: a multisig of the two (what exactly was done: not said) | works |
| 2026-12-28 | Trezor Model One, USB | Gallium for Windows (c925c3f), on a Windows PC: the right addresses; the wallet's signing test and a signed message. No coins said to be received or sent | works |
| 2026-12-28 | Trezor Model T, USB | Gallium for Windows (c925c3f), on a Windows PC: the right addresses; the wallet's signing test and a signed message. No coins said to be received or sent | works |
| 2026-12-28 | Trezor Safe 3, USB | Gallium for Windows (c925c3f), on a Windows PC: the right addresses; the wallet's signing test and a signed message. No coins said to be received or sent | works |
| 2026-12-28 | Trezor Safe 5, USB | Gallium for Windows (c925c3f), on a Windows PC: the right addresses; the wallet's signing test and a signed message. No coins said to be received or sent | works |
| 2026-12-28 | BitBox02, USB | Gallium for Windows (c925c3f), on a Windows PC: the right addresses; the wallet's signing test and a signed message. No coins said to be received or sent | works |
| 2026-12-28 | A camera on a Windows PC, Foundation Passport | Gallium for Windows (c925c3f): Passport's account read by its QR codes, the same wallet as elsewhere, its addresses the known right ones; the wallet's signing test and a signed message, codes read both ways. Camera access first had to be turned on in Windows' Settings, as the signer said; `--cameras` had listed the camera and said "Allowed" before that. No coins said to be received or sent | works |
| 2026-12-27 | A tablet's camera (`uvcvideo`), Foundation Passport | Gallium, the `.deb` 1.0.12-7 (56e60cc), on Ubuntu 26.10 with AppArmor on: Passport's wallet imported by its QR codes, with the right addresses; the wallet's signing test, codes read both ways; as fast and reliable as on the MacBook. `--camera-test`: 8 different codes in 187 frames, 37 ms per frame. No coins said to be received or sent | works |
| 2026-12-27 | A tablet's two cameras (`uvcvideo`), Foundation Passport | ~~Gallium, the `.deb` 1.0.12-6 (c877413), on Ubuntu 26.10: the camera found and its picture shown, gray, at a good speed; in `--camera-test` (1280×720, 188 frames in 12 s) and in New wallet → Foundation Passport no QR code read~~ | ~~**does not read codes**~~ works since 1.0.12-7 |
| 2026-12-27 | Trezor (model not said) | Gallium, the `.deb` 1.0.12-4 (64fab43): a 2 of 2 multisig of the two, made in Gallium on another computer, imported from its setup file with each key's device chosen; the wallet's signing test on both. No coins said to be received or sent | works |
| 2026-12-27 | Trezor (model not said), USB | Gallium 1.0.12, the `.deb` built on the tablet, on Ubuntu 26.10 (kernel 7.3, AppArmor on), not in a virtual machine: used (what exactly: not said) | works |
| 2026-12-27 | Trezor Model One, USB | Gallium, the `.rpm` with the SELinux policy enforced, on Fedora 45 with KDE (kernel 7.2.11) on a laptop, not in a virtual machine: a message signed, the wallet's signing test; no hangs | works |
| 2026-12-27 | Trezor Model T, USB | Gallium, the `.rpm` with the SELinux policy enforced, on Fedora 45 with KDE (kernel 7.2.11) on a laptop, not in a virtual machine: a message signed, the wallet's signing test; no hangs | works |
| 2026-12-27 | Trezor Safe 3, USB | Gallium, the `.rpm` with the SELinux policy enforced, on Fedora 45 with KDE (kernel 7.2.11) on a laptop, not in a virtual machine: a message signed, the wallet's signing test; no hangs | works |
| 2026-12-27 | Trezor Safe 5, USB | Gallium, the `.rpm` with the SELinux policy enforced, on Fedora 45 with KDE (kernel 7.2.11) on a laptop, not in a virtual machine: a message signed, the wallet's signing test; no hangs | works |
| 2026-12-27 | BitBox02, USB | Gallium, the `.rpm` with the SELinux policy enforced, on Fedora 45 with KDE (kernel 7.2.11) on a laptop, not in a virtual machine: a message signed, the wallet's signing test; no hangs | works |
| 2026-12-27 | BitBox02, USB | Gallium, the `.rpm` with the SELinux policy enforced (1.0.9-2), on Fedora | work |
| 2026-12-27 | Trezor Model T, USB | Gallium, the `.deb`, on Kali Linux (kernel 6.19.14, AppArmor on) on a tablet, not in a virtual machine: used several times | works |
| 2026-12-27 | Trezor (model not said), USB | the same Gallium on the same Fedora as below (the SELinux policy only logging, its hidden refusals shown too): still gets stuck; the log names no USB device | **does not work in a virtual machine** |
| 2026-12-27 | Trezor (Model T and Model One, as reported for Fedora below), USB | Gallium on Ubuntu in a virtual machine: "same results" as on Fedora | **does not work in a virtual machine** |
| 2026-12-27 | BitBox02, USB | Gallium, the `.rpm` with the SELinux policy that only logs (465fe13), on Fedora 45 with KDE (kernel 7.2.11, aarch64) in UTM: paired, all accounts there with the same addresses as before, signed for the wallet | works |
| 2026-12-27 | Trezor Model T, USB | Gallium, the `.rpm` with the SELinux policy that only logs (465fe13), on Fedora 45 with KDE (kernel 7.2.11, aarch64) in UTM: connected and its wallet loaded; signing a transaction or a message, the Trezor gets stuck, and once stopped on the signer it must be connected again to be found | **does not sign in a virtual machine** |
| 2026-12-27 | Trezor Model One, USB | Gallium, the `.rpm` with the SELinux policy that only logs (465fe13), on Fedora 45 with KDE (kernel 7.2.11, aarch64) in UTM: attached to the virtual machine; when the app reads it, the whole virtual machine hangs until it is unplugged | **does not work in a virtual machine** |
| 2026-12-25 | Hardware wallet (which one, and whether coins were sent: not said) | Gallium (ecbd198): signed on it; the signer showed no warning of change that goes far | works |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (6ddf38a), its passphrase turned on: five more accounts read without the passphrase asked again; signed with this wallet (a payment or the signing test: not said) | works |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | ~~Gallium (7126ec7), its passphrase turned on: a new wallet read with an empty passphrase; then five more accounts: the passphrase asked again although the wallet was open, another one entered and refused as another wallet's~~ | ~~refusal works; **asked once too often**~~ works since 6ddf38a |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (7126ec7): the wizard's button for five more accounts of each type: the Trezor connected again, more accounts loaded | works |
| 2026-12-25 | Trezor (model not said) | Gallium (c2da75f), macOS: connected with the wizard's "Read via USB" / "Read via Bluetooth" buttons | works |
| 2026-12-19 | Trezor Model One | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Model T | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Safe 3 | everything; passphrase asked once | works |
| 2026-12-19 | Trezor Safe 5 | everything; passphrase asked once | works |
| by 2026-12-20 | BitBox02 | everything | works |
| by 2026-12-20 | Foundation Passport | everything (accounts from Envoy and Sparrow exports read with the Mac's camera, Verify Address, signing, messages) | works |
| by 2026-12-20 | Trezor and BitBox02 | multisig: New wallet → Multisig vault with device keys, signing | works |
| 2026-12-22 | Foundation Passport | mainnet: a small payment from the Tangem wallet (made in Tangem's app) to a 2-of-2 multisig of a Gallium Signer seed and Passport, then back from the multisig (signed on the signer and on Passport) to the Tangem wallet | works |
| 2026-12-22 | Foundation Passport | multisig deleted on Passport, then the setup file from its microSD imported anew | works |
| 2026-12-22 | Foundation Passport | multisig setup file saved to its microSD from Information (968dee6) and imported on Passport: refused as a duplicate of the multisig it already held (same setup) | works |
| 2026-12-22 | Foundation Passport | multisig setup: taken right after the key export (Connect Wallet → Sparrow, the key read with the Mac's camera, then Passport offered to scan Gallium's setup code) | works |
| 2026-12-22 | Foundation Passport | multisig: key read in the Multisig vault wizard, setup imported on Passport, address verified on Passport, addresses match (signing not tried yet) | works |
| 2026-12-19 | Continuity Camera iPhone (for Passport) | scanning | only locked, landscape and still; one gave black frames (not diagnosed) |
| 2026-12-23 | The Mac's camera (eb3fc11, after the camera code fixes) | New wallet → Foundation Passport: camera opened, a QR code read | works |
| 2026-12-25 | Trezor Model One, USB | Gallium (the code of 1.0.5): a wallet added, and signed for | works |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | Gallium (e852037) signed with a Developer ID, without a Bluetooth entitlement: macOS asked for permission again, then all worked | works |
| 2026-12-25 | Trezor Safe 7 over Bluetooth, the Mac's camera | Gallium (d3d1cfe, the signer kept from having programs opened): signed with the Safe 7, a QR code scanned, the Tangem card read | works |
| 2026-12-25 | Trezor Safe 7 (firmware 2.13.2), Bluetooth (macOS) | Gallium (4e39fa3), the Trezor locked: its PIN screen came by itself and all worked; opened by hand quickly before that, it closed once and stayed the second time; the signer cancelled while the PIN screen was up and started again: typing went on | works |
| 2026-12-25 | Trezor Safe 7 (firmware 2.13.2), Bluetooth (macOS) | ~~Gallium (c840fb6), the Trezor locked: the same as with 2.12.5 below, while the signer said "Resuming the encrypted channel"; once it said "No answer: connecting again", the PIN screen stayed~~ | ~~**does not work**~~ works since 4e39fa3 |
| 2026-12-25 | Trezor Safe 7 (firmware 2.12.5), Bluetooth (macOS) | Gallium (c840fb6), the Trezor turned on, unlocked and locked: not found while its screen was dark, found once woken with its side button; ~~its PIN screen did not come by itself, and opened by hand it often closed after a second (it stayed at the fourth try)~~ | ~~**does not work**~~ works since 4e39fa3 |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | ~~Gallium (0857d94), the Trezor locked, two digits of the PIN typed on it before "sign" on the signer: its PIN screen started over~~ | ~~**does not work**~~ works since 4e39fa3 |
| 2026-12-25 | Trezor Safe 7, Bluetooth (macOS) | ~~Gallium (0857d94), the Trezor locked and left alone until the signer said to unlock it: about half the time its PIN screen came by itself and all worked to the end; otherwise it did not come, and after unlocking by hand the signer stayed on "unlock"~~ | ~~**works half the time**~~ works since 4e39fa3 |
| 2026-12-24 | Trezor Model T (updated to firmware 2.13.2) | Gallium (1.0.4): all of the tests on 2.6.3 below again | works |
| 2026-12-24 | Trezor Model T (firmware 2.6.3) | Gallium (1.0.4): a new wallet, a new multisig of a signer wallet and it, and a new wallet with a passphrase; with all of them open, both single-key wallets sign messages; the multisig's signing test passed. No coins sent | works |
| 2026-12-24 | BitBox02 | Gallium (0b8a6a6, after the USB fix): tested again, the signer did not crash once | works |
| 2026-12-24 | BitBox02 | Gallium (a2880c5): a multisig of the two, registered on the BitBox02; the signing test on both; coins received and sent | works |
| 2026-12-24 | BitBox02 | Gallium (a2880c5): a new wallet with native segwit, nested segwit and taproot accounts: the signing test (the BitBox02 shows 0 sent and no fee) and messages signed with all three; coins received at a nested segwit (`3…`) address and sent back | works |
| 2026-12-24 | BitBox02 | ~~Gallium (a2880c5): the signer crashed four times (making the wallet, the signing test, sending), each time working when tried again~~ | ~~**does not work**~~ works since 0b8a6a6 |
| 2026-12-24 | Foundation Passport | Gallium (a2880c5): coins received and sent with a multisig of the two; then Wallet → Signing test… (1 sat, no fee) on both | works |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (a2880c5): a wallet closed and opened again, a message signed; its passphrase asked when needed, a wrong one and an empty one refused | works |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (a2880c5, after the multisig fix): coins sent from a multisig of two wallets of the same Trezor (standard and passphrase) to a multisig of a signer wallet and the Trezor, and from there back to the original wallet | works |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | ~~Gallium (1.0.3): a multisig of a signer seed and the Trezor, with its standard or its passphrase wallet: the signing test fails ("the Trezor's signature for input 0 does not fit: refused")~~ | ~~**does not work**~~ works since a2880c5 |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | ~~Gallium (1.0.3): a multisig of two wallets of the same Trezor (standard and passphrase): the second key refused ("another device or passphrase?") until the Trezor was unplugged; the signing test then fails for both keys ("Input does not match scriptPubKey")~~ | ~~**does not work**~~ works since a2880c5 |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | ~~Gallium (1.0.3): its standard and its passphrase wallet closed and opened again: only the newest one signs~~ | ~~**does not work**~~ works since a2880c5 |
| 2026-12-24 | Trezor Model One (firmware 1.12.1) | Gallium (1.0.3): wallets with native and nested segwit accounts, standard and with a passphrase: made, the signing test passed, messages signed with both kinds of address | works |
| 2026-12-23 | Foundation Passport | Gallium (1a8b4e3): the optional signing test; a new multisig of Tangem ("+ Hardware wallet") and Passport ("+ Existing wallet"), its setup imported on Passport by QR; signed with Tangem and with Passport; coins received and sent | works |
| 2026-12-23 | Foundation Passport | Gallium (409b730, its signing test after the address check, still part of making the wallet then): a new wallet made with it | works |
| 2026-12-23 | Foundation Passport | ~~Gallium (23db104): a new wallet: Envoy export read with the Mac's camera; the signer then shows its signing test while Passport's Connect Wallet asks for a receive address~~ | ~~**wrong order**~~ works since 409b730 |
| 2026-12-23 | Tangem card (firmware 6.33r) | `--tangem`: paths of up to five steps derived, hardened or not; those of six refused ("no such wallet") | five steps at most |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (448637c): a coin sent to another address of the same wallet, fee 548 sats; the Trezor showed 548 sats as the amount and as the fee included; the right coin went to the right address | works |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | ~~Gallium (448637c), the Trezor locked: its PIN screen started over while the PIN was typed, three times for one transaction (the signer connected again after 5 silent seconds)~~ | ~~**does not work**~~ works since 4e39fa3 |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (448637c), after both forgot each other: the Mac's pairing only, no 6-digit code of the Trezor's own asked; ✕ in the Bluetooth window ended the connection at once | works |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (af0469b), already paired with the Mac: a new wallet of an existing Trezor wallet, its history found. No coins received or sent | works |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | ~~Gallium (af0469b), after "forget all" on the Trezor only: found nearby, then "Peer removed pairing information" until the Mac forgot it too~~ | ~~error as reported by macOS~~ the signer now says what to do (seen with 880580d) |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | ~~Gallium (af0469b), after both forgot each other: the Mac's pairing (the same code on both, confirmed), then the signer stayed on "talking to Trezor" with nothing on the Trezor, until cancelled~~ | ~~**does not work**~~ worked when tried again |
| 2026-12-24 | Trezor Safe 7, Bluetooth (macOS) | Gallium (af0469b), tried again after that: the Trezor's own code typed on the signer, a message signed. "Flaky", but otherwise it works | works |

## Not yet run on a real device

- Ledger (anything, multisig included)
- Coldcard (anything: USB, memory card, multisig)
- Coldcard Q (anything by QR codes)
- Keycard Shell (anything)
- Keycard (anything, the card on a reader)
- Trezor Safe 7 over USB (the author's has its USB port turned off on purpose)
- TAPSIGNER (anything), SATSCHIP (anything)
