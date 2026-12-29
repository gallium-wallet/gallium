# Gallium — Plan

**Rule for this file: only work the project's author has agreed is
coming next**, taken from `IDEAS.md`, `SECURITY.md` or `CODE.md`,
written as direct, concise plans. No new ideas here (they go to `IDEAS.md`). When an item
is built, it is described in `FEATURES.md` from the code and removed
here.

## Code hardening (agreed 2026-12-21)

The fixes are in; left: run the app on Windows.

## Bluetooth hardware wallets (agreed 2026-12-24)

The Trezor Safe 7 over Bluetooth, on macOS first. A program of its own,
`gallium-bluetooth`, is the only one that talks to Bluetooth. It has no
keys, no internet and no wallet files. The app starts it when first needed
and relays between it and the signer; the driver, its encrypted channel
(THP) and the pairing stay in the signer, so app and relay only see
encrypted packets.

- **Generic**: the relay knows no wallet protocol. A device type is an
  entry in a table (service and characteristic UUIDs, packet size, how to
  write), and it connects to nothing outside the table. Adding a device
  later means an entry there and a link in its driver.
- **`btleplug`** from crates.io on macOS, only in the relay. On Linux
  `zbus`, straight to the system's Bluetooth service (BlueZ) (agreed
  2026-12-28).
- **Pairing on Linux**: the signer shows the computer's 6-digit code, to
  compare with the Trezor's; ✓ if they are the same (agreed 2026-12-28).
- **Not now**: Ledger over Bluetooth. Its commands are not encrypted above
  the Bluetooth link, so a compromised app could change them on the way.

Steps:

1. Done (2026-12-24, macOS 27.2, the author's Safe 7): a trial helper with
   everything denied but Bluetooth (no internet, no home folder) found the
   Safe 7, connected and got its answer to a THP channel request, 244 bytes
   each way. No Bluetooth entitlement was needed (signed ad hoc). macOS files the permission under the outer
   app. Not tried: a first pairing (macOS did not ask for one).
2. Done (2026-12-24): the Trezor driver takes the packet size from the
   link (244 bytes over Bluetooth, 64 over USB), sends no protocol v1 probe
   over Bluetooth and carries no session from one kind of link to the
   other; run against the emulator's Bluetooth port (`make trezor-sim`).
3. Done (2026-12-24): `gallium-bluetooth`, its messages and the relay
   through the app, with a fuzz target and a Bluetooth switch in Settings
   (`ARCHITECTURE.md` §1, §4). Not run against a device in this
   form.
4. Done (2026-12-24): signer screens for looking, choosing the device and
   the first pairing (`FEATURES.md`, "Trezor"); run against the emulator's
   Bluetooth port, not a device.
5. Done (2026-12-24): packaged as `Helpers/Gallium Bluetooth.app`, signed
   without entitlements, with an icon of its own. Bluetooth works without an
   entitlement when signed with Developer ID too (2026-12-25).
6. Done (2026-12-25): the author's Safe 7 paired, reconnected, received,
   spent, and used while locked (`HARDWARE.md`).
7. Linux: done (2026-12-28; `FEATURES.md`, "Safe 7 over Bluetooth"; the
   author's Safe 7 on it: `HARDWARE.md`). Next: Windows, straight to its own
   Bluetooth with the `windows` crate, the pairing code shown on the
   signer; the steps of comparing the code are shared with Linux, and
   `btleplug` stays on macOS (agreed 2026-12-28): done
   (`HARDWARE.md`). Then the BitBox02 Nova once the author has one. On Windows the small window of
   `gallium-bluetooth` is cut to its shape like the signer's
   (`crates/shape`; agreed 2026-12-28), or it may get the same black box.

## The camera on Linux and on Windows (agreed 2026-12-27)

For Passport. Both are built (`FEATURES.md`, "Foundation Passport") and
work with one on the author's Windows PC and Ubuntu tablet
(`HARDWARE.md`); left: the other Linux systems, once all of Bluetooth,
camera and multisig import are in.

## Linux packages (agreed 2026-12-26)

`make linux-deb` and `make linux-rpm`: built (`FEATURES.md`, "Build and
release"); installed by the author on Ubuntu and on Fedora with GNOME and
KDE (`TESTS.md` §6); BitBox02 and the Trezors work with one on
real computers, the Trezors not in a virtual machine (`HARDWARE.md`,
`CODE.md` C23). Snap and Flatpak: only the empty `make` targets for now.

## Notifications (agreed 2026-12-26)

The system's own notifications, sent by the app only (the signer is not
involved), while Gallium runs with the wallet open.

- **When**: an incoming payment is first seen (once: not again when it
  confirms); a payment sent from here confirms; coins are spent by a
  transaction this Gallium did not send (a cosigner, the same seed
  elsewhere); a new entry in Alerts.
- **Not**: for sending itself, a replacement by our own fee bump or cancel,
  dust frozen automatically, connections, fees, or the history a restore or
  first sync loads. After a wallet is opened again, one summary of what is
  new.
- **Off by default**, one switch in Settings; the system's permission is
  asked for only when it is turned on. No amounts, addresses or wallet
  names in the text, unless a second switch, "Show amounts", is on (amounts
  only).
- **A click** brings Gallium to the front and, where the system allows it,
  opens the transaction.
- **A test** (2026-12-26): built (`FEATURES.md`, "History and display").
  Left: the author presses it, on macOS first.

Steps:

1. Done (2026-12-26): macOS, run by the author (`TESTS.md` §6).
2. Linux: built (`FEATURES.md`, "History and display"); the test
   notification shown on Ubuntu and on Fedora with GNOME and KDE, and
   clicked on Ubuntu and KDE (`TESTS.md` §6). Left: one about a payment.
3. Windows: built (as above), never run. Left: the author sees one and
   clicks it on Windows, turns the switch off and finds the registry key
   gone.

## AppArmor and SELinux policies (agreed 2026-12-26)

An extra lock around the installed Linux programs, on systems that have
one of the two. Optional: without it Gallium runs as before. It is about
S1, S2 and S4 of `SECURITY.md`, on Linux only.

- **The app**: no access to wallet files, key files and the signer's
  folder; it may start the signer, which then gets rules of its own (no
  launcher needed).
- **The signer**: writes only to its own folders and where the user
  exports; only the devices and local services it needs. Screen readers
  must keep working (its accessibility goes over D-Bus).
- **Relay** (`gallium-bluetooth`): the system's Bluetooth service and its
  window; no wallet files, no network, no desktop services.

Steps:

1. AppArmor: enforced (`FEATURES.md`, "Linux packages"); a
   notification works with it (`TESTS.md` §6), and so does a Trezor
   Model T (`HARDWARE.md`). Left: a Tangem card, a key
   file on a stick and a multisig file saved to one.
2. Both packages carry both policies, and the system loads the one it uses
   (agreed 2026-12-26): done, both are in both.
3. SELinux: enforced (`FEATURES.md`, "Linux packages"). On a
   laptop with Fedora the BitBox02 and four Trezors work with
   it (`HARDWARE.md`), and a multisig file was saved to a stick and a
   microSD card (`TESTS.md` §6). Left: a Tangem card, a
   key file on a stick.
4. Instructions on the website: why to have it, how to see that it is on,
   and that the recommended way is to make the package (`make linux-deb`,
   `make linux-rpm`) and install it, which sets the policy up. Done: the website has the commands for both.

## Coldcard (agreed 2026-12-29)

The Coldcard Q and Mk5 as hardware wallets. What is known, from Coinkite's
source (`Coldcard/firmware` 8ba875b, `ckcc-protocol` 650c54b; MIT with
Commons Clause: read, never copied):

- **Ways to reach them**: both have USB (its own protocol, encrypted),
  microSD and NFC. Only the Q scans QR codes; its large ones are BBQr,
  which Gallium does not read or write (it has UR codes only).
- **Taproot**: the normal firmware refuses to spend it ("Install EDGE
  firmware to spend taproot").
- **Emulator**: Coinkite's own simulator, one program for both
  (`unix/simulator.py`, `--mk5` or `--q1`, also `--headless`). It takes the
  USB protocol over a Unix socket, has folders for the microSD card, and the
  Q's scanner reads from a file or the clipboard. Not run here yet.
- **Real device**: the author has ordered a Mk5; the Q would have the
  simulator only.

All ways are to be built: USB, microSD, QR codes (the Q) and NFC. Built and
tested against the simulator before the Mk5 arrives; not released as working
until the author has received and spent with it (agreed 2026-12-29).

## Keycard and Keycard Shell (agreed 2026-12-29)

Two products. **Keycard** is a smart card with the keys, no screen, used
with a card reader. **Keycard Shell** is a device with a screen, keypad and
camera that signs with a Keycard put into it, over QR codes. What is known,
from their source (`keycard-tech/status-keycard` fec96eb, Apache-2.0;
`keycard-shell` b7c6f25, MIT):

- **Keycard**: signs a hash it is given and shows nothing, so the signer's
  review is the only one, as with a TAPSIGNER. An encrypted channel and a
  PIN. Paths up to 10 steps. Taproot signatures in applet version 4.
- **Shell**: UR codes, as Passport: `crypto-account` out, `crypto-psbt` in.
  Taproot needs a Keycard of version 4; a multisig has at most 6 keys. It
  also has USB.
- **Emulator for the card**: the applet runs in jCardSim, a Java Card
  simulator, in their own tests (`im.status.keycard.test.target=simulator`).
  It runs inside the Java test program, so a small bridge to a socket is
  needed. Their tests leave Taproot signing out on it. Not run here yet.
- **Emulator for the Shell**: none found (2026-12-29). Its `tests/` folder
  runs parts of the firmware on a computer, with made-up hardware; there is
  no whole device to talk to.
- **Real device**: the author has ordered a Shell with two cards.

Both are to be built: the card against jCardSim, the Shell with tests only
until it arrives; not released as working until the author has received and
spent with each (agreed 2026-12-29).
