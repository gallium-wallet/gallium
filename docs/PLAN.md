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
its own. It is about S1, S2 (Windows), S3, S4 and S21 of
`SECURITY.md`.

It cannot lock itself in before it starts them, as sandboxes are inherited
(but with a Linux package's policy). On macOS and Linux each program locks
itself in first; on Windows the launcher makes its AppContainer.

Steps, each working by itself:

2. The app's wall on macOS is built (`ARCHITECTURE.md` §3).
3. The app's wall on Windows (design agreed 2026-12-30, each part tried on
   the author's PC but the ✓ on the signer):
   - The app in an AppContainer with the capabilities `internetClient` and
     `privateNetworkClientServer` (without the second a server in the same
     network is blocked when Windows has it as private). It keeps its
     settings, which the launcher opens to it, and nothing else of the
     user's.
   - A new small program, the helper, on Windows only, listens to the app
     for what an AppContainer cannot do, so that the launcher need not. Its
     wall is a restricted token at low integrity: the wallets, the home
     folder, starting programs and other programs' memory are closed to it.
     It takes four requests, fuzzed:
     - list the files Gallium knows (`.psbt`, `.txn`, `.tx`, `.txt`,
       `.json`) at the top of drives other than `C:`;
     - open one of them for reading, by its number in the list;
     - save a new file, its name checked, never over one that is there;
     - connect to an address on this computer. 127.0.0.1:9050 and :9150
       (Tor) without asking; any other only after ✓ on the signer, once:
       asked when a server or proxy there is added, or first used if it was
       set before. The answers are kept in the signer's folder, out of the
       app's reach; the launcher tells them to the helper.
   - The helper hands the app the open file or connection itself, so what is
     in them does not pass through it.
   - Notifications: Windows takes them from neither of the two, so the
     launcher shows them. It still takes only single letters, one for each
     kind of news, and has the texts itself; it tells the app of a click, and
     limits how often they come. On Windows they have no amounts and no
     counts.
   - Settings and the self-check say what holds.
4. The signer and `gallium-bluetooth` in AppContainers on Windows, tried
   with the author's devices (USB, Bluetooth, camera, card reader). If one
   cannot work there, step 3 stands without it.
5. Namespaces on Linux (needs only step 1): the launcher starts each
   program in a user, mount, process and IPC namespace of its own, without
   root, and all but the app in a network namespace too. A program sees
   only the files, sockets and devices it needs: the signer no D-Bus
   (but see screen readers below) and, on Wayland, no X11; `gallium-bluetooth` only the system's D-Bus. Then
   each locks itself in as today, and no program may make more namespaces.
   The AppArmor and SELinux rules allow the launcher this (Ubuntu refuses
   it without them). Tried first with the author's devices.
   - Screen readers reach the signer over D-Bus, so the user chooses, on
     the signer, on its first run. Until then, and for those who already
     use Gallium, they work as today. Off: no D-Bus at all, which also
     closes S19 and S20 on Linux. On: the session's D-Bus as today, so S4
     stays as it is. Turning them on later needs ✓ on the signer.
   - The choice is kept in the signer's folder, out of the app's reach where
     a policy or namespaces hold it back; the launcher only reads it when
     it starts the signer.
   - Two policies for the signer in both AppArmor and SELinux, one without
     D-Bus and one with it. Without a choice made by the launcher the
     system takes the strict one; the launcher may ask for the other as it
     starts the signer (`/proc/self/attr`, without root), and for no third.
   - Where namespaces cannot be made, or a program's window does not open
     in them (two tries), it starts without them, and the self-check says
     so. Decided before the program is connected to anything, and never
     once its namespaces have worked, so that a program taken over cannot
     crash its way out.

## A warning on X11 (agreed 2026-12-30)

On Linux with X11 the signer says clearly that other programs can see and
work its window (`SECURITY.md` S22), and recommends Wayland. A warning
only: nothing is refused.
