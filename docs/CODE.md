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

## Building Transactions

## Secrets in Memory

## Tooling & Compiler Settings

### C7 — Release profile omits overflow checks
- **Source**: Workspace `Cargo.toml` (`[profile.release]`).
- **Found by**: Muse (§3.4), Gemini (§3).
- **Finding**: The release profile does not set `overflow-checks = true`, so integer arithmetic wraps silently in release builds (indexing stays bounds-checked either way).
- **Defensive Improvement**: Enable `overflow-checks = true` under `[profile.release]`, turning an accidental wrap into a panic instead of a wrong value.
