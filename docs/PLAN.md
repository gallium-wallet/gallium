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
- **`btleplug`** from crates.io, only in the relay.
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
7. Then Linux and Windows (each with its own pairing code), and the
   BitBox02 Nova once the author has one.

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

Steps:

1. Done (2026-12-26): macOS, run by the author (`TESTS.md` §6).
2. Linux: built (`FEATURES.md`, "History and display"). Left: the author
   sees one and clicks it on a Linux desktop (X11 and Wayland differ).
3. Windows: built (as above), never run. Left: the author sees one and
   clicks it on Windows, turns the switch off and finds the registry key
   gone.

## Linux: `.desktop` file and icon (agreed 2026-12-26)

In `dist/linux-*`, next to the programs; the windows and notifications
belong to that entry, so the desktop shows the icon for them.

## Windows: starting (agreed 2026-12-26)

In a Windows (ARM) virtual machine in UTM neither program opens a window
or says why, and `--help` prints nothing.

1. What the programs print is seen: `--help` and errors in the command
   line they were started from; a failed start also as a message box.
2. Icons for `gallium.exe` and `gallium-signer.exe`, and for their windows.
3. Why they do not start: probably no OpenGL there. Waiting for the error
   the author reads in the virtual machine. If it is that: Slint's software
   renderer as a fallback.
