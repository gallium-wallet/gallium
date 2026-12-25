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
- **Found by**: Muse (`docs/ANALYSIS-2026-12-21-muse.md` §3.1), Gemini (`docs/ANALYSIS-2026-12-21-gemini.md` §2.3); the call-matching gap, Claude while checking them.
- **Finding**: A worker thread's result is boxed as `dyn Any` and handed to whatever flow is current if it is a `Step::Working` (or `Step::Hardware`) step; its closure then downcasts with `.expect("work result type")` / `.expect("driver result type")`. Nothing ties the result to the call that started the job. Today the types always match, because a working flow is never replaced while its job runs: `rejected` keeps it, and a new device call gets `ErrorCode::Busy`. A change that lets a flow be replaced mid-job would panic the signer's event loop, or, with the same `T`, deliver one call's result to another.
- **Defensive Improvement**: Carry the call id with the result and check it against the flow, and handle a failed downcast with `finish(call, failed(…), None)` instead of `expect`.

## Building Transactions

### C20 — A fee rate that is not a number passes the minimum check
- **Source**: `crates/core/src/builder.rs` (`Wallet::build`), `crates/core/src/sweep.rs` (`build`).
- **Found by**: Claude, during the Bitcoin rules audit (`BITCOIN.md`).
- **Finding**: Both refuse a rate with `fee_rate < 1.0`, which is false for NaN; the fee then becomes 0 (`NaN as u64`). Checked with a test: `build` returned a draft with a fee of 0 sat. Today's callers do not pass NaN: the Send page's rate is a control from 1 to 300, a sweep's is the server's estimate through `.max(1.0)`.
- **Defensive Improvement**: Accept only `fee_rate.is_finite() && fee_rate >= 1.0`, which refuses NaN and infinity and changes nothing for other values.

## Secrets in Memory

## Tooling & Compiler Settings

### C7 — Release profile omits overflow checks
- **Source**: Workspace `Cargo.toml` (`[profile.release]`).
- **Found by**: Muse (§3.4), Gemini (§3).
- **Finding**: The release profile does not set `overflow-checks = true`, so integer arithmetic wraps silently in release builds (indexing stays bounds-checked either way).
- **Defensive Improvement**: Enable `overflow-checks = true` under `[profile.release]`, turning an accidental wrap into a panic instead of a wrong value.

### C21 — The signer's screenshots after the Bluetooth window repeat it
- **Source**: `crates/signer/src/shot.rs` (`run`, `bluetooth`).
- **Found by**: Claude, while rendering a new page.
- **Finding**: `run` draws the numbered scenarios, then the `gallium-bluetooth` window, and then shows the signer's window again for the named shots; all shots share one `MinimalSoftwareWindow`. The named ones compared (multisig, NFC, on device, policy refusal, a Bluetooth step) came out identical, all of the Bluetooth window; with the `bluetooth` call left out the page looked at was drawn right. Only pictures from `make shots` are affected, not the program.
- **Defensive Improvement**: Draw the Bluetooth window last, after the signer's own shots, as `settings` and `approvals` are.
