# Gallium — Unsafe and fragile code

**Rule for this file: unsafe or fragile code found by external tools,
AI agents or Claude while working here, to be reviewed and fixed where needed and possible, though
not an imminent threat (lower in the queue than `SECURITY.md`). Each
entry is checked against the code first and worded as what is true. No
security vulnerabilities or broken sandbox boundaries (those belong in
`SECURITY.md`). Numbered `C<n>` (numbers are never reused), grouped by
area. Each entry states the Source, Found by, Finding, and Defensive
Improvement; the improvement is checked like the finding and is not
agreed work until it is in `PLAN.md`. An entry stays until the code
fixes it or the author drops it; then remove it in the fixing commit.**

---

## Process & Error Handling

### C6 — Worker results reach the current flow by kind, not by call
- **Source**: `crates/signer/src/device.rs` (`Device::work`, `Device::on_device`).
- **Found by**: Muse (`docs/audit/old/ANALYSIS-2026-12-21-muse.md` §3.1), Gemini (`docs/audit/old/ANALYSIS-2026-12-21-gemini.md` §2.3); the call-matching gap, Claude while checking them.
- **Finding**: A worker thread's result is boxed as `dyn Any` and handed to whatever flow is current if it is a `Step::Working` (or `Step::Hardware`) step; its closure then downcasts with `.expect("work result type")` / `.expect("driver result type")`. Nothing ties the result to the call that started the job. Today the types always match, because a working flow is never replaced while its job runs: `rejected` keeps it, and a new device call gets `ErrorCode::Busy`. A change that lets a flow be replaced mid-job would panic the signer's event loop, or, with the same `T`, deliver one call's result to another.
- **Defensive Improvement**: Carry the call id with the result and check it against the flow, and handle a failed downcast with `finish(call, failed(…), None)` instead of `expect`.

### C22 — A row's menu opens inside a Slint change handler
- **Source**: `crates/gui/ui/widgets.slint` (`RowBase`, `changed menu-wanted`), used by the five lists of the main window.
- **Found by**: Claude, while fixing the crash the author found (Ctrl-Enter on an address).
- **Finding**: The menu asked for by keyboard is shown from `changed menu-wanted`. On macOS `show` returns only when the menu closes, and the window goes on running meanwhile; if `menu-wanted` is touched in that time, Slint runs the handler inside itself and panics (`assertion failed: !inner.evaluating.get()`, `change_tracker.rs` in `i-slint-core` 1.19.1). It depends on `RowKeys.menu-row`, now cleared only after `show`, and on the row's index: a list that moves its existing rows to other indices while the menu is open would still get there. Not seen to happen.
- **Defensive Improvement**: Show the menu from the key handler itself, as a right-click does from the mouse handler, with one menu per list for the row the keyboard is on.

### C23 — Waiting for a Trezor over USB cancels a transfer five times a second
- **Source**: `crates/usb/src/lib.rs` (`Raw::read`), called with `SLICE` (200 ms, `crates/hw-trezor/src/client.rs`) for as long as the Trezor has not answered, e.g. while its user confirms.
- **Found by**: Claude, after the author's Trezors failed on Linux in a virtual machine (`HARDWARE.md`, 2026-12-27). That this is the cause is not shown: on real computers with Linux the Model One, Model T, Safe 3 and Safe 5 work with the same code.
- **Finding**: Each `Raw::read` submits a transfer, and when the time is up cancels it (`transfer_blocking` in `nusb` 0.2.9). If a packet comes in just then, the transfer ends as cancelled with the packet in it; `read` returns "nothing came" for every cancelled transfer and drops it, and the message is never complete. Through a virtual machine's USB forwarding each cancel takes a longer way. The BitBox02 is read through the kernel's HID driver, which cancels nothing.
- **Defensive Improvement**: Leave the transfer pending when the time is up and take it up again at the next read (`submit` once, then `wait_next_complete`, which does not cancel). It is then cancelled only when the connection is closed.

### C27 — Holding ✓ to sign takes longer where drawing is slow
- **Source**: `crates/signer/ui/signer.slint` (the `Timer` that moves `hold`).
- **Found by**: the author, in a virtual machine with macOS (2026-12-30).
- **Finding**: The hold is meant to take 1.2 seconds, but time is not measured: each tick of a 16 ms timer adds 0.016 / 1.2. Where ticks come later than that, the hold takes as much longer. In the virtual machine, which has no OpenGL graphics card (`Apple Software Renderer`), a processor core was fully busy drawing and the hold took about ten seconds. It never gets shorter than meant.
- **Defensive Improvement**: Add the time passed since the last tick (`animation-tick()`), with an upper limit per tick, so that a single long stall cannot finish a hold whose release is still waiting to be handled.

### C28 — The signer relies on an undocumented macOS setting not to flood the system
- **Source**: `crates/harden/src/macos.rs` (`no_autofill`, `SIGNER_SERVICES`).
- **Found by**: Claude, after a test build without the setting froze the author's Mac (2026-12-30).
- **Finding**: While a text field has the focus (seen on the password page and on the seed word page, which is not a password field) AppKit opens its AutoFill helper (`com.apple.SafariPlatformSupport.Helper`). The signer's sandbox refuses it, and AppKit then tries again without end (measured: thousands of times a second), moving the keyboard focus each time, until the Mac stops responding. `NSAutoFillHeuristicsEnabled`, set for the signer's process only, keeps AppKit from asking (tried on macOS 27.3.1). Apple does not document it: a macOS version that ignores it would bring the flood back, and another refused service could be asked for the same way.
- **What limits it**: `on_flood` (`crates/harden/src/input.rs`): the signer ends itself after three seconds in a row of more than 10 000 messages to the system a second, and Gallium says so. The Mac is safe, but the signer could not be used.
- **Defensive Improvement**: Run `packaging/macos/wall-test/calm.sh` on a page of the signer with a text field with each new macOS version, before a release.

## Wizard

### C30 — A multisig key set to "Key file here" is shown as "Coldcard Q (QR)"
- **Source**: `crates/gui/src/app.rs` (`ms_refresh`'s rows: `4 => 11`; `ms_place`: `12`); `crates/gui/ui/wizards.slint` ("Where key … is").
- **Found by**: Claude, auditing v1.1.2..v1.2.0 (2026-12-31).
- **Finding**: With ten devices in the list, "Key file here" is entry 12, which is what `ms_place` takes, but the row built from it reports `place` 11, the entry of the Coldcard Q. After "Key file here" is picked for an imported key, the list shows "Coldcard Q (QR)", while the row asks for a key file. The number was right with six devices.
- **Defensive Improvement**: Derive both numbers from `MS_DEVICES.len()` (`2 + len` for the key file), and test that each entry picked is the one shown.

### C31 — The wizard's Next does not wait for a Coldcard Q to be read
- **Source**: `crates/gui/ui/wizards.slint` (`device-reads`, `can-next`); `crates/gui/src/app.rs` (`wizard_finish`).
- **Found by**: Claude, auditing v1.1.2..v1.2.0 (2026-12-31).
- **Finding**: `device-reads` is true for devices 1 to 9; the Coldcard Q is 10. For it `can-next` is true on the connect page with nothing scanned, and on the accounts page with no account or while looking them up. Read without the device, the last step only says "The signer has nothing for this yet: go back a step."
- **Defensive Improvement**: Make `device-reads` `root.device >= 1` up to the number of devices, taken from the list itself.

### C32 — A Coldcard's export file on any drive takes the place of the plugged-in Coldcard
- **Source**: `crates/gui/src/app.rs` (`ms_seed`); `crates/signer/src/device.rs` (`Request::DeviceKey` with `exports`, `export_key`).
- **Found by**: Claude, auditing v1.1.2..v1.2.0 (2026-12-31).
- **Finding**: For a multisig key from "Coldcard (USB, file)" the app sends every export file it finds on the drives, and the signer then never asks the device. An old file left on a stick, without the account asked for, ends with "no key for m/… in it: export that account number too", with the Coldcard connected by USB; one of another Coldcard or passphrase gives its key instead (see also `SECURITY.md` S29).
- **Defensive Improvement**: Ask which is meant, as the single-key wizard does with its two buttons, and send `exports` only when the file is chosen.

### C34 — An account from an export is neither shown nor ticked unless the ones before it have history
- **Source**: `crates/gui/src/lookup.rs` (`found`, `missing`, `run`, `Found::shown`); `crates/gui/src/app.rs` (`wizard_scan_more`).
- **Found by**: Astra (`docs/audit/2026-12-30/astra.md`); checked by Claude against the code (2026-12-31).
- **Finding**: Only account 0 of each type is looked up at first, a later one only after the one before it has history, and the list shows account 0 and used accounts. That suits a seed, but an export holds what the user chose on the device: with account 1 alone, the signer says two accounts were read and the list is empty, whatever they hold. With accounts 0 and 1, an unused account 0 hides account 1. Both the file and the QR exports go this way, and the text under "for more accounts" asks for exactly such an export. No key or coin changes; the wallet cannot be made with those accounts.
- **Defensive Improvement**: Look up, and show, every account an export holds. A device read by cable must stay as it is, as it returns five of each type.

### C35 — A multisig takes an imported key too deep for a Keycard or TAPSIGNER to sign with
- **Source**: `crates/core/src/multisig.rs` (`device_signs_below`); `crates/gui/src/app.rs` (`ms_place`, `not_tangem`); `crates/hw-keycard/src/card.rs` (`MAX_STEPS`); `crates/hw-cktap/src/card.rs` (`MAX_PATH`).
- **Found by**: Astra (`docs/audit/2026-12-30/astra.md`); checked by Claude against the code (2026-12-31).
- **Finding**: Only Tangem is left out for a key path its cards cannot reach. A Keycard derives 10 steps, so a key 9 deep has addresses 11 deep that it refuses to sign for; a TAPSIGNER has 8 hardened steps at most (the latter found while checking). Reading the key from the card refuses it, but that check is optional for an imported key. A wallet that needs this signature cannot reach its threshold with that device. The standard BIP48 path is 4 deep.
- **Defensive Improvement**: Have `device_signs_below` know these limits too, and refuse the choice with the reason.

### C36 — Legacy accounts are not asked for from a device read by cable or NFC
- **Source**: `crates/signer/src/device.rs` (`device_accounts`); `crates/gui/src/lookup.rs` (`missing`); `crates/gui/ui/wizards.slint` (the devices' facts).
- **Found by**: Astra (`docs/audit/2026-12-30/astra.md`); checked by Claude against the code (2026-12-31).
- **Finding**: The signer asks for Native SegWit, Nested SegWit and Taproot only, and asking for more accounts extends only the types already there. So discovery shows no Legacy history, although the wizard lists Legacy for Trezor, Ledger, TAPSIGNER, Keycard and Coldcard, and their drivers take the type. Older than 1.2.0: v1.1.2 asked for the same three.
- **Defensive Improvement**: Ask for `P2pkh` as well, after checking that each driver passes over, without failing, a type its device lacks.

### C37 — After a failed file read the wizard keeps the Coldcard read before
- **Source**: `crates/gui/src/app.rs` (`wizard_scan_file`, `wizard_reset_seed`); `crates/gui/ui/wizards.slint` (`can-next`).
- **Found by**: Astra (`docs/audit/2026-12-30/astra.md`); checked by Claude against the code (2026-12-31).
- **Finding**: A successful read sets `seed_ok`. If "Read its file from a memory card" then finds no export, or those of several wallets, only the status line changes: Next stays enabled and leads to the earlier device's accounts. The signer still shows that fingerprint and its addresses before the wallet is made.
- **Defensive Improvement**: Drop what was read and clear `seed_ok` before looking for files, as `wizard_scan_device` does.

### C38 — The transaction file window stays open when its review is gone
- **Source**: `crates/gui/src/app.rs` (`review_broadcast`, `close_session`, `close_tx_file`).
- **Found by**: Astra (`docs/audit/2026-12-30/astra.md`); checked by Claude against the code (2026-12-31).
- **Finding**: A successful broadcast and closing the reviewed wallet drop the review without closing the "Save to a drive" window. Its buttons then do nothing.
- **Defensive Improvement**: Call `close_tx_file` in both places.

## Send

### C33 — On macOS a click beside "Max" ticks it
- **Source**: `crates/gui/ui/send.slint` (the "Max" `CheckBox`); `crates/gui/src/a11y.rs` (`send_checkboxes_are_as_wide_as_they_look`); `crates/gui/build.rs` (the style follows the system); `packaging/build/check.sh`.
- **Found by**: Gemini (the test failing with the Cupertino style, `docs/audit/2026-12-30/gemini.md`); the cause, Claude while checking it.
- **Finding**: With the Cupertino style, which macOS builds use, the "Max" checkbox takes the space it shares with the empty rectangle after it: it is 265 px wide in the test's window, against 54 px with the Fluent style. A checkbox takes clicks on all its width, so a click in the empty space beside "Max" sets "send everything". The amount field and the signer's review then show it. The test catches this, but the tests are built in a Linux container, with Fluent. It is older than 1.2.0 (`send.slint` is as in v1.1.2). Measured in that container with `GALLIUM_STYLE=cupertino`, not on a Mac.
- **Defensive Improvement**: Give the checkbox `horizontal-stretch: 0` (tried: 44 px with Cupertino, 54 with Fluent, the test passes with both), and run this test with both styles.

## Building Transactions

### C29 — Final scripts in a signed answer are not held to `SIGHASH_ALL`
- **Source**: `crates/core/src/device.rs` (`check_signatures`, `take_signatures`, `final_ok`, `drop_bad`); `crates/core/src/verify.rs` (`verify_input`, `signs_all`); `crates/signer/src/device.rs` (`device_signed`); `crates/hw-qr/src/lib.rs` (`signed`).
- **Found by**: Claude, auditing v1.1.2..v1.2.0 (2026-12-31).
- **Finding**: `check_signatures` looks at `partial_sigs` and `tap_key_sig` only. `take_signatures` also copies `final_script_sig`, `final_script_witness` and `tap_script_sigs` from a device's answer, unchecked. Where an answer goes through `merge` (a Coldcard Q's finished transaction, a file from a drive), `final_ok` drops a final script that does not verify, but `verify_input` accepts any sighash type, and `signs_all` is not asked. So a signature that leaves outputs open to change can be taken and handed to the app. Making one needs the key, so it takes a device that misbehaves, which could as well sign another transaction.
- **Defensive Improvement**: In `final_ok`, for the kinds it verifies, require `signs_all` too; have `device_signed` run the same test on final scripts and refuse `tap_script_sigs`, which Gallium's wallets never need.

## Secrets in Memory

## Tooling & Compiler Settings

### C7 — Release profile omits overflow checks
- **Source**: Workspace `Cargo.toml` (`[profile.release]`).
- **Found by**: Muse (§3.4), Gemini (§3).
- **Finding**: The release profile does not set `overflow-checks = true`, so integer arithmetic wraps silently in release builds (indexing stays bounds-checked either way).
- **Defensive Improvement**: Enable `overflow-checks = true` under `[profile.release]`, turning an accidental wrap into a panic instead of a wrong value.

### C26 — A fuzz target that does not build passes
- **Source**: `fuzz/run.sh`.
- **Found by**: Claude (2026-12-29).
- **Finding**: What `cargo fuzz run` ends with is dropped (`|| true`); only inputs left in `artifacts/<target>/` make the script fail. A target that does not compile, or cannot start, prints its error and `make fuzz` still ends with 0.
- **Defensive Improvement**: Build the target first (`cargo fuzz build`), outside of `|| true`, so that `set -e` stops there.
