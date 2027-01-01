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

## Wizard

### C39 — The depth limit of a Keycard is not applied to Keycard Shell
- **Source**: `crates/core/src/multisig.rs` (`device_signs_below`); `crates/hw-keycard/src/card.rs` (`MAX_STEPS`).
- **Found by**: Claude, fixing C35 (2026-12-31).
- **Finding**: A Keycard derives 10 steps, so the wizard does not take one for an imported key more than 8 deep. Keycard Shell, which signs with a Keycard put into it, is taken for any depth. What the Shell's firmware does with a deeper path has not been read or tried.
- **Defensive Improvement**: Read the limit in the firmware, or try it on `make shell-sim`; if it is the card's, have `device_signs_below` know it.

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

## Windows of the app

### C44 — Open windows remember their wallet by its place among the tabs
- **Source**: `crates/gui/src/app.rs` (`open_tx`: `let session = self.active`; the `session: usize` of the review and of speeding up; the closing of a wallet, `self.sessions.remove(i)`).
- **Found by**: Claude, adding a label to the History menu (2027-01-01).
- **Finding**: Closing a wallet moves the ones after it one place down. A review of the closed wallet itself is closed with it; a review of a later one, and every transaction window, stays open with the old number. From then on it means the next wallet, or none: a label saved in such a transaction window goes into another wallet's file, with the transaction's ID, and a review asks another wallet to sign, or does nothing. Read in the code, not tried. What is signed is still decided by the signer, which shows its own review.
- **Defensive Improvement**: Keep the wallet itself (a `Weak` reference, as `open_label` does) or its file name instead of the number, and close a wallet's windows with it; with a test that closes the first of two wallets while a window of the second is open.

### C45 — The transaction window says "in mempool" and "yes (RBF)" where neither helps
- **Source**: `crates/gui/src/app.rs` (`open_tx`, the fields "Status" and "Replaceable").
- **Found by**: "Replaceable", Astra (`docs/reviews/2027-01-01/astra-impressions-9.md`); "Status", Claude while checking it (2027-01-01).
- **Finding**: Any transaction without a block is said to be "unconfirmed, in mempool", also one that was replaced, cancelled or conflicted, or that no server has; History tells these apart. "Replaceable" is only whether the transaction signals BIP125 (`is_explicitly_rbf`): it stays "yes (RBF)" after the payment confirmed, when nothing can replace it, and can be "no" where "Increase fee…" is offered (`Wallet::bump_options` does not ask for the signal).
- **Defensive Improvement**: Take the status from `models::status`, and call the other what it is, "Signals RBF", among the technical details.
