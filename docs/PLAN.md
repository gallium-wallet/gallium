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
   each way. No Bluetooth entitlement was needed (signed ad hoc; to be
   checked with Developer ID). macOS files the permission under the outer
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
   without entitlements, with an icon of its own. Still to be checked: that
   Bluetooth works without an entitlement when signed with Developer ID.
6. The author's Safe 7: pair, reconnect, receive and spend, before a
   release.
   First run 2026-12-24 (`HARDWARE.md`): works, but the first try after a
   new pairing with the Mac got stuck. Since then a connection that stays
   silent is made anew (tried with the emulator; the cause on the device is
   not known). To be run again.
7. Asked by the author 2026-12-24, after that run:
   - The way to connect is chosen outright, "Pair via cable (Model One, T,
     Safe 3, Safe 5, Safe 7)" or "Pair via Bluetooth (Safe 7)", instead of
     the signer turning to Bluetooth by itself; and no going through the
     Trezors nearby with ✕, which is confusing.
   - The wizard's Details step says more for every kind of wallet: the
     connections there are, what is supported.
   - "Talking to Trezor" says what is going on, step by step (starting the
     Bluetooth program, the secure channel, …).
   - A blinking blue light while Bluetooth is used, where the green one
     blinks for NFC.
   - `gallium-bluetooth` gets a small window of its own: the signer's colors,
     style and width, about a fifth of its height; a small light for
     activity, the devices connected, and an X that closes every connection
     at once. A setting shows it or keeps it hidden as now.
8. Then Linux and Windows (each with its own pairing code), and the
   BitBox02 Nova once the author has one.
