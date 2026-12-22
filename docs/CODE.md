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

## Process & Error Handling

### C14 — A panic in a device worker leaves the signer waiting silently
- **Source**: `crates/signer/src/device.rs` (`Device::on_worker`: `std::thread::spawn(move || { … job(&ui) … })`).
- **Found by**: Claude (2026-12-22, while answering the author about the NFC crash).
- **Finding**: A driver call runs on a plain thread; if the driver (or a vendor library it calls) panics, the thread ends without sending a result, and the signer keeps showing the device's last page ("Talking to …", "Hold … on the reader") until the user presses ✕, which answers the app "rejected on the signer". Nothing says that the driver failed. (A crash in foreign code, such as Apple's PCSC framework, ends the whole signer instead; the app then fails the call with "the signer closed (the signer exited)" and starts a new signer.)
- **Defensive Improvement**: Run `job` under `std::panic::catch_unwind` and turn a panic into `gallium_hw::Error::Device("… failed unexpectedly")`, so the call ends with that message; the result goes back through `invoke_from_event_loop` as now.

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

## Secrets in Memory

### C15 — BIP32 derivation leaves unwiped copies of parent keys; chain codes cleared by plain writes
- **Source**: `crates/core/src/keys.rs` (`Keychain::private_key`), `crates/core/src/secrets.rs` (`wipe`, `Secrets::absorb`), `crates/core/src/electrum.rs`, `crates/core/src/device.rs`, `crates/core/src/persist.rs`, `crates/core/src/wallet.rs`, `crates/signer/src/wallets.rs`: every `Xpriv::derive_priv` call outside tests; `bitcoin` 0.32 `bip32::Xpriv::derive_priv`.
- **Found by**: Claude (2026-12-22, while answering the author about `non_secure_erase`; `absorb` while checking a Gemini review of `Keychain::private_key`).
- **Finding**: `SecretKey::non_secure_erase` (`secp256k1` 0.29) overwrites the key with a fixed valid key by `ptr::write_volatile` followed by a `SeqCst` compiler fence, so that write is not optimized away. But it reaches only the value it is called on. `derive_priv` copies the master (`let mut sk: Xpriv = *self`) and overwrites `sk` with each child in turn (`sk = sk.ckd_priv(…)`), so the master's copy and every ancestor, including the hardened account key, are dropped without being wiped. Callers wipe only the leaf's `private_key` and leave its chain code. `wipe` clears `chain_code` with a plain assignment just before the `Secrets` are dropped, a dead store the compiler may remove (`electrum.rs` does the same to `self.master`). `Secrets::absorb` moves keys out of `other` without wiping where they were: `other.master.take()` leaves the key's bytes in place (only the `Option` becomes `None`, so `other`'s `Drop` skips it), and `append` copies `more` and `imported` into `self`'s buffers and frees `other`'s unwiped.
- **Defensive Improvement**: One helper in `secrets.rs` that derives step by step with `ckd_priv`, wiping each parent (`non_secure_erase` and the chain code) once its child exists, used in place of `derive_priv` wherever a private key is derived; in `absorb`, wipe `other`'s keys after moving them (copy each key out, wipe it in place with `wipe` or `non_secure_erase`, then set `None` or clear the vector); and clear chain codes with `zeroize` (or `ptr::write_volatile`) instead of a plain assignment. Copies the compiler makes in registers or on the stack stay out of reach, as `secrets.rs` says.

## Tooling & Compiler Settings

### C7 — Release profile omits overflow checks
- **Source**: Workspace `Cargo.toml` (`[profile.release]`).
- **Found by**: Muse (§3.4), Gemini (§3).
- **Finding**: The release profile does not set `overflow-checks = true`, so integer arithmetic wraps silently in release builds (indexing stays bounds-checked either way).
- **Defensive Improvement**: Enable `overflow-checks = true` under `[profile.release]`, turning an accidental wrap into a panic instead of a wrong value.
