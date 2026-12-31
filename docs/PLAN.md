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

Built (`FEATURES.md`, "History and display") and work on macOS, Linux and
Windows (`TESTS.md` §6). Left: on Windows, the author turns the switch off
and finds the registry key gone.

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
   Model T (`HARDWARE.md`). So does a Tangem card on
   Ubuntu (`HARDWARE.md`), and a key file and a multisig file on a memory
   card (`TESTS.md` §6).
2. Both packages carry both policies, and the system loads the one it uses
   (agreed 2026-12-26): done, both are in both.
3. SELinux: enforced (`FEATURES.md`, "Linux packages"). On a
   laptop with Fedora the BitBox02 and four Trezors work with
   it, and a Tangem card works on Fedora (`HARDWARE.md`), and a multisig file was saved to a stick and a
   microSD card, and a key file used from one (`TESTS.md` §6).
4. Instructions on the website: why to have it, how to see that it is on,
   and that the recommended way is to make the package (`make linux-deb`,
   `make linux-rpm`) and install it, which sets the policy up. Done: the website has the commands for both.

## Coldcard (agreed 2026-12-29)

USB and memory cards are built for the Mk4, Mk5 and Q, and QR codes for the
Q (`FEATURES.md`), and run against Coinkite's simulator (`TESTS.md` §2).
Left to be built:

- **NFC**: on the NFC code there is (`crates/nfc`). A Coldcard's NFC is of
  another kind (ISO 15693) than the cards'; the author tries it on the real
  Mk5, and then it stays, gets another reader or another way, or is dropped
  (agreed 2026-12-29).

Not released as working until the author has received and spent with a real
one (a Mk5 is ordered; the Q would have the simulator only).

## Keycard (agreed 2026-12-29)

The card and Keycard Shell are built (`FEATURES.md`) and run against the
applet and the Shell's firmware on this computer (`TESTS.md` §2). Left:
neither is released as working until the author has received and spent with
each on the real one (a Shell with two cards is ordered).

## A launcher, and walls around the app (agreed 2026-12-30)

A separate small program, `gallium-launcher`, starts first on every system
and starts the app, the signer and `gallium-bluetooth`. That was step 1,
built (`ARCHITECTURE.md` §1). With it each program can have a sandbox of
its own. It is about S1, S4 and S21 of `SECURITY.md`.

It cannot lock itself in before it starts them, as sandboxes are inherited
(but with a Linux package's policy). On macOS and Linux each program locks
itself in first; on Windows none has a sandbox.

Steps, each working by itself:

2. The app's wall on macOS is built (`ARCHITECTURE.md` §3).
3. The app's wall on Windows: tried and dropped (2026-12-30). It was built
   on the branch `windows-app-wall`, not merged.
   - Why: other programs on Windows have both the internet and the user's
     files anyway. The wall would hold back Gallium's own app only, so it
     helps only if someone takes over that app through its connection, and
     it costs a second helper program. Not worth it: Gallium stays simpler.
   - What an AppContainer took from the app, tried on the author's Windows
     11 PC: files on USB sticks (also with the capability
     `removableStorage`), connections to this computer, so Tor, and
     notifications. The first two need a helper program outside it, the
     last the launcher.
   - What worked: the wallets, the home folder and starting programs were
     refused to the app; settings, the clipboard, servers in the home
     network, and files and connections the helper handed over.
   - The author's try of Gallium itself in it: `TESTS.md` §6.
4. The signer and `gallium-bluetooth` in AppContainers on Windows: dropped
   with it, not tried.
5. Linux, the signer kept from D-Bus where no screen reader is used: done
   (2026-12-30; `FEATURES.md`, "Screen readers on Linux").

## A warning on X11 (agreed 2026-12-30)

On Linux with X11 the signer says clearly that other programs can see and
work its window (`SECURITY.md` S22), and recommends Wayland. A warning
only: nothing is refused.

## Usability: connect, send, review (agreed 2026-12-31)

In this order:

1. Done: connecting a Trezor, BitBox02 or Passport in steps (`FEATURES.md`).
2. Send: the fee's cost and a rough waiting time beside Slow, Normal and Fast,
   the chosen one marked; RBF and change splitting in a folded "Advanced".
3. Review: PSBT, file and raw hex under one "Sign elsewhere…"; they stay in
   view where the wallet has no keys here.

## The new Send panel (agreed 2026-12-31)

Astra's design, tried by the author in its demo
(`reviews/2026-12-31/astra-impressions-3.md`, `send-proposal.html`); items 2
and 3 of the section above are built with it. The author's changes to the
demo: no "Try a payment" or "Reset demo"; addresses shown as Gallium shows
them now; the number of change outputs stays a field with arrows, 1 to 8.

1. One coin picker, opened from Send and from Review: the proposed coins
   ticked, search, by address, unavailable coins with the reason, other
   compartments with `MIX`, totals; Cancel changes nothing. Only the chosen
   coins are ever spent.
2. Send in three parts (payment, spend from, network fee) with a live
   preview from the builder Review uses; "Pay multiple…"; Slow, Normal, Fast
   and Custom; RBF and change outputs under "Advanced options".
3. Review: what leaves the wallet first, "Edit selection…" until something is
   signed, PSBT, file and raw hex under one heading.

## The vault's design across the app (agreed 2026-12-31)

The multisig vault's concepts (side rail, cards, one dialog per choice) in
every wizard and for every device. The principles, GPT's, taken by the author:
one decision at a time; every key shown the same way; controls close to what
they affect; consequences in ordinary language; creating apart from
restoring; recovery given the prominence it deserves. By area:

1. Done: the same step-by-step navigation for every kind of wallet
   (`FEATURES.md`).
2. Done: a card for each device, its connection and check clear.
3. Sending: a calm payment form, advanced settings on demand (with item 2 of
   the section above).
4. Transaction review: recipient, amount, fee and total in a clear order
   (with item 3 of the section above).
5. Recovery: a personal checklist of exactly what the user needs.
6. Settings: grouped sections, short explanations, sensible defaults.

## Recovery and whole journeys (agreed 2026-12-31)

From Astra's impressions and Claude's second draft
(`reviews/2026-12-31/draft-claude-2.md`). The author's wallets come first: a
single-seed native segwit wallet, with and without a passphrase, and Trezor
devices. In this order (4 and then 5 before 3: agreed the same day):

1. Done: "To restore this wallet you need" (`FEATURES.md`).
2. Done: a folded "Advanced" says what is in force (`FEATURES.md`).
3. Done: a harness for journeys through the app (`TESTS.md` §1), so far the
   endings of a review with its file window open.
4. Done: backups checked against Bitcoin Core (`make backup-check`).
5. Done: payments that go wrong, tried on regtest (`make payments-check`).
