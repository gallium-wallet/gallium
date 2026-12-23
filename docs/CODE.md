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

## Secrets in Memory

### C19 — Reading a saved key leaves copies in freed heap memory
- **Source**: `crates/core/src/secrets.rs` (`Secrets::from_data`: `Xpriv::from_str`, `PrivateKey::from_wif`); `base58ck`, used by `bitcoin` 0.32 for both.
- **Found by**: Claude (2026-12-23, while fixing C15).
- **Finding**: Decoding an `xprv` puts the raw key in heap buffers that are freed without being wiped: measured with an allocator that looks at each freed block, two blocks per decode still held the master key. It happens each time a wallet's secrets are opened, so also for each use of the session-encrypted form. The blocks keep the key until the allocator hands them out again. Other libraries that handle secrets as plain strings (the GUI toolkit's text fields) free them the same way.
- **Defensive Improvement**: In the signer, a global allocator that wipes every block when it is freed (or moved by `realloc`), which covers the libraries too; it needs a few lines of `unsafe`, in `crates/harden`. Its cost has to be measured.

## Tooling & Compiler Settings

### C7 — Release profile omits overflow checks
- **Source**: Workspace `Cargo.toml` (`[profile.release]`).
- **Found by**: Muse (§3.4), Gemini (§3).
- **Finding**: The release profile does not set `overflow-checks = true`, so integer arithmetic wraps silently in release builds (indexing stays bounds-checked either way).
- **Defensive Improvement**: Enable `overflow-checks = true` under `[profile.release]`, turning an accidental wrap into a panic instead of a wrong value.
