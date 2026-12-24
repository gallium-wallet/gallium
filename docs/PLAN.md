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

1. Trial on the author's Mac (thrown away after): scan, connect and one
   packet each way from a sandboxed helper; which sandbox rules and
   entitlement macOS wants, and which app its permission prompt names.
2. Trezor driver: the packet size from the link (244 bytes over
   Bluetooth, 64 over USB), no protocol v1 probe over Bluetooth, no
   session carried from one kind of link to the other; tested against the
   emulator's Bluetooth port if its builds have it.
3. The relay and its messages: small bounded frames passed on by the pipe
   threads, not by the app's timer; a fuzz target; a Bluetooth switch in
   the signer's Settings.
4. Signer screens: choosing the device, first pairing.
5. Packaging: signing, entitlements, reproducible builds.
6. The author's Safe 7: pair, reconnect, receive and spend, before a
   release.
7. Then Linux and Windows (each with its own pairing code), and the
   BitBox02 Nova once the author has one.
