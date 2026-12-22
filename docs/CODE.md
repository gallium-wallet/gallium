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

## FFI & Unsafe Code

### C8 — Camera row offsets are unchecked arithmetic in `unsafe`
- **Source**: `crates/camera/src/macos.rs` (`luma`), `crates/camera/src/vision.rs` (`Pixels::of`).
- **Found by**: Muse (§2.1), Gemini (§1.1).
- **Finding**: Each row is reached with `base.add(y * stride)`, `stride` being CoreVideo's bytes-per-row. That it stays inside the buffer rests on CoreVideo's layout (`y < h`, buffer at least `h × stride`); the code checks `stride >= w` and `w, h <= 8192` but neither bounds `stride` nor checks the multiplication.
- **Defensive Improvement**: Compute each offset with `y.checked_mul(stride)` and return `None` on overflow; keep one slice per row (a single `stride × h` slice over the plane would assume a padded last row, which nothing guarantees).

### C9 — `CVPixelBuffer` lock and unlock are paired by hand
- **Source**: `crates/camera/src/macos.rs` (`luma`), `crates/camera/src/vision.rs` (`Pixels::of`).
- **Found by**: Gemini (§1.2).
- **Finding**: `CVPixelBufferLockBaseAddress` and `CVPixelBufferUnlockBaseAddress` are separate calls; `luma` gets the pairing right by putting its early returns inside a closure, `Pixels::of` by having none. A later edit that adds a return between them leaves the buffer locked.
- **Defensive Improvement**: A guard type whose `Drop` unlocks.

### C10 — Windows AppData path: scan bounded only by the API's NUL
- **Source**: `crates/harden/src/windows.rs` (`roaming_app_data`).
- **Found by**: Muse (§2.4), Gemini (§1.6).
- **Finding**: The length scan `(0..).take_while(|&i| unsafe { *p.add(i) } != 0)` has no upper limit; it relies on `SHGetKnownFolderPath` returning a NUL-terminated string on success (it runs only when `hr >= 0`).
- **Defensive Improvement**: Return early on `hr < 0` (still freeing `p`), then cap the scan (32 768 UTF-16 units, the longest Windows path).

### C13 — Waiting for a card makes and drops PC/SC contexts every 200 ms
- **Source**: `crates/nfc/src/lib.rs` (`find`, `Context::new`, `Drop for Context`).
- **Found by**: Claude, from three crash reports of the author's run on 2026-12-22.
- **Finding**: While the smart card service refuses (`SCardEstablishContext` failing with "no service", or listing readers failing), `find` establishes a new context on every 200 ms poll, and drops (releases) the context after a failed listing. In that run the sandboxed signer, then without the smartcard entitlement (fixed in 2d72b49), crashed each time inside the PCSC framework's XPC callback (`__transact_block_invoke_3` → `object_getClass`, `EXC_BREAKPOINT`, after `_dispatch_mach_cancel_invoke`), right after starting to wait. Whether the churn or a single call triggers it was not isolated: one unsandboxed-style call under `sandbox-exec` (`--nfc`) returned "no NFC reader" without crashing.
- **Defensive Improvement**: Keep one context for the whole wait and back off (e.g. 2 s) after the service refuses, instead of establishing and releasing at the polling rate; never release a context while a call on it may still be running.

## Process & Error Handling

### C11 — macOS child state: any `waitpid` error counts as exited; no `Drop`
- **Source**: `crates/harden/src/spawn.rs` (`Process::exited`, `Process::kill`, `Inner::Raw`).
- **Found by**: Muse (§2.3), Gemini (§1.4).
- **Finding**: `exited` sets `done = r == *pid || r < 0`, so any error from `waitpid` marks the child gone, which is right only for `ECHILD` (the only error a valid `WNOHANG` call on our own child gives). `Process` has no `Drop`; that the child is killed and reaped rests on its one caller, `SignerProcess`'s `Drop` (`crates/pipe/src/lib.rs`).
- **Defensive Improvement**: Set `done` on `r == *pid` or `ECHILD` only; give `Process` a `Drop` that calls `kill`.

### C12 — `fcntl` results ignored when making the signer's pipes
- **Source**: `crates/harden/src/spawn.rs` (`pipe`, macOS).
- **Found by**: Muse (§2.4), Gemini (§1.5).
- **Finding**: Both `fcntl(F_SETFD, FD_CLOEXEC)` return values are discarded. It cannot fail on a pipe just opened, and the signer itself is started with `POSIX_SPAWN_CLOEXEC_DEFAULT`, but the code does not say so by checking.
- **Defensive Improvement**: Check both results and return `io::Error::last_os_error()` on failure.

### C6 — Worker results reach the current flow by kind, not by call
- **Source**: `crates/signer/src/device.rs` (`Device::work`, `Device::on_device`).
- **Found by**: Muse (`docs/ANALYSIS-2026-12-21-muse.md` §3.1), Gemini (`docs/ANALYSIS-2026-12-21-gemini.md` §2.3); the call-matching gap, Claude while checking them.
- **Finding**: A worker thread's result is boxed as `dyn Any` and handed to whatever flow is current if it is a `Step::Working` (or `Step::Hardware`) step; its closure then downcasts with `.expect("work result type")` / `.expect("driver result type")`. Nothing ties the result to the call that started the job. Today the types always match, because a working flow is never replaced while its job runs: `rejected` keeps it, and a new device call gets `ErrorCode::Busy`. A change that lets a flow be replaced mid-job would panic the signer's event loop, or, with the same `T`, deliver one call's result to another.
- **Defensive Improvement**: Carry the call id with the result and check it against the flow, and handle a failed downcast with `finish(call, failed(…), None)` instead of `expect`.

## Tooling & Compiler Settings

### C7 — Release profile omits overflow checks
- **Source**: Workspace `Cargo.toml` (`[profile.release]`).
- **Found by**: Muse (§3.4), Gemini (§3).
- **Finding**: The release profile does not set `overflow-checks = true`, so integer arithmetic wraps silently in release builds (indexing stays bounds-checked either way).
- **Defensive Improvement**: Enable `overflow-checks = true` under `[profile.release]`, turning an accidental wrap into a panic instead of a wrong value.
