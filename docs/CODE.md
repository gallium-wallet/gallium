# Gallium — Code Quality & Robustness Findings

**Rule for this file: code-level quality, robustness, and defensive programming findings taken directly from the source code (cite the file and function). No security vulnerabilities or broken sandbox boundaries (those belong in `SECURITY.md`). Each entry states the Source, Finding, and Defensive Improvement. An entry stays until the code fixes it; then remove it in the fixing commit.**

---

## 1. Memory Safety & FFI Hygiene

### C1 — Raw pointer arithmetic in camera pixel buffer copying
- **Source**: `crates/camera/src/macos.rs` (`luma`), `crates/camera/src/vision.rs` (`Pixels::of`).
- **Finding**: Frame copying iterates over rows `0..h` and performs unchecked raw pointer offsetting `base.add(y * stride)` inside `unsafe` blocks. If `y * stride` overflows or exceeds allocation bounds in release mode, pointer wrapping occurs.
- **Defensive Improvement**: Validate total buffer size (`stride.checked_mul(h)`) once, create a single slice via `std::slice::from_raw_parts`, and extract rows using safe slice chunking (`chunks_exact(stride).take(h)` and `copy_from_slice`), removing all raw pointer arithmetic and `copy_nonoverlapping` from the loop.

### C2 — Missing FFI panic barrier on Objective-C delegate callback
- **Source**: `crates/camera/src/macos.rs` (`Sink::did_output`).
- **Finding**: `did_output` is an `extern "C"` Objective-C delegate method invoked by AVFoundation on a background libdispatch queue. Inside the callback, `luma()` allocates memory (`Vec::with_capacity`). An unexpected panic or unwinding event across the Objective-C / FFI boundary is undefined behavior in Rust and results in an immediate hard process abort.
- **Defensive Improvement**: Enclose the callback logic in `std::panic::catch_unwind(AssertUnwindSafe(|| { ... }))` to discard the frame safely on panic rather than crashing the process.

### C3 — Manual `CVPixelBuffer` locking lacks RAII guard
- **Source**: `crates/camera/src/macos.rs` (`luma`), `crates/camera/src/vision.rs` (`Pixels::of`).
- **Finding**: `CVPixelBufferLockBaseAddress` and `CVPixelBufferUnlockBaseAddress` are invoked manually around buffer access. If an early return, memory allocation failure, or error occurs inside the critical section, the buffer remains locked indefinitely.
- **Defensive Improvement**: Wrap locked pixel buffer handles in an RAII guard struct implementing `Drop` that automatically calls `CVPixelBufferUnlockBaseAddress`.

### C4 — Unbounded UTF-16 scan for Windows AppData path
- **Source**: `crates/harden/src/windows.rs` (`roaming_app_data`).
- **Finding**: The string length scan `(0..).take_while(|&i| unsafe { *p.add(i) } != 0).count()` assumes `p` is strictly NUL-terminated. If the system API returns a non-terminated or corrupt buffer, the scan reads past allocation bounds into unmapped memory.
- **Defensive Improvement**: Place a sane upper bound on the scan range, e.g. `(0..32_768).take_while(...)`.

---

## 2. Process & Error Handling

### C5 — `waitpid` error handling marks child done on transient error
- **Source**: `crates/harden/src/spawn.rs` (`Process::exited`).
- **Finding**: `*done = r == *pid || r < 0` marks the child as terminated on any negative return from `waitpid`. If `waitpid` fails with a transient error (such as `EINTR`), the process is permanently flagged as `done = true`. Consequently, `exited()` falsely reports true, and a subsequent call to `kill()` skips terminating and reaping the child.
- **Defensive Improvement**: Only set `*done = true` if `r == *pid` or `(r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))`.

### C6 — Production `downcast::<T>().expect(...)` on signer GUI event loop
- **Source**: `crates/signer/src/device.rs` (lines 776, 4936).
- **Finding**: Downcasting results from `Box<dyn Any>` worker closures directly uses `.expect(...)` inside callbacks queued on `slint::invoke_from_event_loop`. A type mismatch aborts the entire signer UI event loop.
- **Defensive Improvement**: Match on `r.downcast::<T>()` and route errors to `finish(call, failed("internal worker type mismatch"), None)` instead of panicking.

---

## 3. Tooling & Compiler Settings

### C7 — Release profile omits overflow checks
- **Source**: Workspace `Cargo.toml` (`[profile.release]`).
- **Finding**: Release profile does not enable `overflow-checks = true`. Integer arithmetic wraps silently in production builds.
- **Defensive Improvement**: Enable `overflow-checks = true` under `[profile.release]` to convert accidental arithmetic wraps into explicit panics rather than silent logic or buffer indexing errors.
