# Gemini Report — Source Code Analysis of Weak Spots and Unsafe Techniques

**Date:** December 21, 2026  
**Target:** Gallium workspace (`crates/*`, `vendor/*`)  
**Scope:** Read-only source code audit focusing on weak spots, memory safety, `unsafe` keyword hygiene, unsafe coding patterns in safe Rust, and defensive remediation.

---

## Executive Summary

Gallium maintains a disciplined baseline: the workspace root `Cargo.toml` enforces `#![forbid(unsafe_code)]`, and only two internal crates contain hand-written `unsafe` blocks:
- `gallium-harden`: platform-specific process sandboxing, privilege drop, process spawning, and mitigation enforcement (`crates/harden`).
- `gallium-camera`: AVFoundation, CoreVideo, and Apple Vision FFI bindings for macOS camera QR-code capture (`crates/camera`).

Two additional crates (`crates/gui` and `crates/signer`) downgrade the workspace lint to `unsafe_code = "deny"` exclusively to allow Slint-generated UI code to compile.

Despite good intentions and prevalent `SAFETY:` comments, the audit identified several concrete areas where `unsafe` code can trigger undefined behavior (UB) or resource leaks, and where safe code employs risky patterns that can cause memory corruption, denial of service (DoS), or UI thread aborts.

Key findings include:
1. **Raw Pointer Arithmetic & Unbounded Strides (`crates/camera`)**: Unchecked `base.add(y * stride)` in camera frame extraction can wrap or access memory out of bounds. This entire loop can be rewritten in **100% safe Rust** using safe slice chunking.
2. **Missing FFI Panic Barriers (`crates/camera`)**: Objective-C delegate callback `did_output` executed on a libdispatch queue unwinds across an `extern "C"` boundary if a panic occurs, triggering immediate process termination or undefined behavior.
3. **Flawed `waitpid` Error Handling & Process Zombie Leakage (`crates/harden`)**: A negative return from `waitpid` (such as `EINTR`) prematurely marks a child process as `done = true`, permanently preventing `kill()` from reaping or terminating it.
4. **Unbounded Argon2 Parameters in Deserialized Vaults (`crates/store`)**: Memory cost (`m_kib`) and time cost (`t`) are read from unauthenticated vault JSON headers without upper bounds, permitting trivial heap exhaustion (OOM panic) or thread-freezing DoS.
5. **Unchecked Indexing on Persisted and Untrusted Structures (`crates/core`, `crates/chain`)**: Keychains, PSBT inputs, and block headers are indexed with raw `[...]` syntax, turning malformed wallet files or network inputs into panics.

---

## 1. Deep Dive: `unsafe` Code Audit and Safe Replacements

### 1.1 `crates/camera/src/macos.rs` & `vision.rs`: Pointer Arithmetic vs. Safe Slices

#### Location: `crates/camera/src/macos.rs:277-285` (`luma`)
```rust
let stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
if base.is_null() || w == 0 || h == 0 || stride < w || w > 8192 || h > 8192 {
    return None;
}
let mut out = Vec::with_capacity(w * h);
for y in 0..h {
    out.extend_from_slice(std::slice::from_raw_parts(base.add(y * stride), w));
}
```

#### Location: `crates/camera/src/vision.rs:88-97` (`Pixels::of`)
```rust
let base = CVPixelBufferGetBaseAddress(pb) as *mut u8;
let stride = CVPixelBufferGetBytesPerRow(pb);
let ok = !base.is_null()
    && stride >= w
    && CVPixelBufferGetWidth(pb) == w
    && CVPixelBufferGetHeight(pb) == h;
if ok {
    for (y, row) in f.luma.chunks_exact(w).take(h).enumerate() {
        std::ptr::copy_nonoverlapping(row.as_ptr(), base.add(y * stride), w);
    }
}
```

#### Weakness:
1. `stride` is validated with `stride >= w`, but has no upper bound check and no overflow check on `y * stride`.
2. Under Rust's memory model, `pointer::add(offset)` requires that `offset` in bytes does not exceed `isize::MAX` and does not cross allocation boundaries. If an unexpected or corrupt stride is returned from CoreVideo, integer overflow wraps in release mode (or panics in debug), producing invalid pointers passed to `from_raw_parts` or `copy_nonoverlapping`.
3. Doing pointer arithmetic inside a loop on every row is error-prone.

#### How it could be made better (Safe Rust Transformation):
Instead of doing manual pointer offsetting for every row, validate the total buffer length once, create a single slice, and perform the entire row extraction/copying using safe, idiomatic slice methods:

**In `macos.rs`:**
```rust
let total_bytes = stride.checked_mul(h)?;
if total_bytes > isize::MAX as usize {
    return None;
}
// SAFETY: Checked that total_bytes does not overflow and stays within the locked plane.
let plane_slice = unsafe { std::slice::from_raw_parts(base, total_bytes) };

let mut out = Vec::with_capacity(w * h);
for row in plane_slice.chunks_exact(stride).take(h) {
    out.extend_from_slice(&row[..w]); // 100% safe sub-slice
}
```

**In `vision.rs`:**
```rust
let total_bytes = stride.checked_mul(h)?;
if total_bytes > isize::MAX as usize {
    return None;
}
// SAFETY: Base address is valid for total_bytes during the locked duration.
let dest_buffer = unsafe { std::slice::from_raw_parts_mut(base, total_bytes) };

for (src_row, dst_row) in f.luma.chunks_exact(w).zip(dest_buffer.chunks_exact_mut(stride)) {
    dst_row[..w].copy_from_slice(src_row); // 100% safe copy
}
```
This eliminates `base.add()`, raw pointer manipulation, and `copy_nonoverlapping` from the loops entirely.

---

### 1.2 `crates/camera/src/vision.rs` & `macos.rs`: Missing RAII Lock Guards

#### Location: `crates/camera/src/vision.rs:83-100` and `crates/camera/src/macos.rs:265-294`
In both files, pixel buffers are locked with `CVPixelBufferLockBaseAddress` and manually unlocked with `CVPixelBufferUnlockBaseAddress`:
```rust
if CVPixelBufferLockBaseAddress(pb, flags) != 0 {
    return None;
}
// ... copy operations ...
CVPixelBufferUnlockBaseAddress(pb, flags);
```

#### Weakness:
If any allocation fails or any panic occurs inside the critical section (e.g. `Vec::with_capacity` exhaustion or an unexpected unwind), `CVPixelBufferUnlockBaseAddress` is never called.

#### How it could be made better:
Introduce an RAII guard struct:
```rust
struct PixelBufferLock {
    pb: *mut std::ffi::c_void,
    flags: u64,
}

impl PixelBufferLock {
    fn lock(pb: *mut std::ffi::c_void, flags: u64) -> Option<Self> {
        // SAFETY: CVPixelBufferLockBaseAddress takes a valid CVPixelBufferRef.
        let rc = unsafe { CVPixelBufferLockBaseAddress(pb, flags) };
        if rc == 0 { Some(Self { pb, flags }) } else { None }
    }
}

impl Drop for PixelBufferLock {
    fn drop(&mut self) {
        // SAFETY: Buffer was successfully locked in `lock()`.
        unsafe { CVPixelBufferUnlockBaseAddress(self.pb, self.flags) };
    }
}
```
Holding `_lock` guarantees automatic unlocking on any early return, error, or unwind.

---

### 1.3 `crates/camera/src/macos.rs`: FFI Callback Unwinding & Raw Dispatch Queue

#### Location: `crates/camera/src/macos.rs:234-243` (`Sink::did_output`)
```rust
#[unsafe(method(captureOutput:didOutputSampleBuffer:fromConnection:))]
fn did_output(&self, _output: *mut AnyObject, sample: *mut c_void, _conn: *mut AnyObject) {
    if let Some(f) = luma(sample) {
        let latest = self.ivars();
        let seq = latest.seq.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut slot) = latest.frame.lock() {
            *slot = Some(Frame { seq, ..f });
        }
    }
}
```

#### Weakness:
`did_output` is an Objective-C delegate method invoked by AVFoundation's background queue. Inside `did_output`, `luma(sample)` allocates a `Vec<u8>` of size `w * h`. If a panic occurs (e.g. allocation failure), unwinding across the Objective-C / GCD runtime boundary is undefined behavior in Rust and typically results in an immediate, undiagnosed process abort.

#### How it could be made better:
Wrap the delegate callback body in `std::panic::catch_unwind`:
```rust
#[unsafe(method(captureOutput:didOutputSampleBuffer:fromConnection:))]
fn did_output(&self, _output: *mut AnyObject, sample: *mut c_void, _conn: *mut AnyObject) {
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if let Some(f) = luma(sample) {
            let latest = self.ivars();
            let seq = latest.seq.fetch_add(1, Ordering::Relaxed) + 1;
            if let Ok(mut slot) = latest.frame.lock() {
                *slot = Some(Frame { seq, ..f });
            }
        }
    }));
}
```

#### Location: `crates/camera/src/macos.rs:364-370, 397` (GCD Queue Management)
```rust
let queue = dispatch_queue_create(c"org.gallium.camera".as_ptr(), std::ptr::null_mut());
// ...
if !ok {
    dispatch_release(queue);
    return Err(...);
}
// ...
unsafe { dispatch_release(self.queue) };
```
`dispatch_queue_create` can return a null pointer under memory pressure. Passing `NULL` to `setSampleBufferDelegate` or `dispatch_release` crashes (`EXC_BAD_INSTRUCTION`). Furthermore, managing `dispatch_release` manually across early error returns is error-prone.
*Remediation:* Check `NonNull::new(queue)` immediately upon creation and wrap the pointer in an RAII struct implementing `Drop`.

---

### 1.4 `crates/harden/src/spawn.rs`: Premature Zombie State on `EINTR` & Missing Process Cleanup

#### Location: `crates/harden/src/spawn.rs:87-95, 108-118`
```rust
#[cfg(target_os = "macos")]
Inner::Raw { pid, done } => {
    if !*done {
        let mut status = 0;
        // SAFETY: waitpid on our own child, WNOHANG: never blocks.
        let r = unsafe { libc::waitpid(*pid, &mut status, libc::WNOHANG) };
        *done = r == *pid || r < 0;
    }
    *done
}
```

#### Weakness:
`*done = r == *pid || r < 0;`
If `waitpid` returns `-1`, `errno` may be `EINTR` (call interrupted by a signal). Setting `*done = true` on `r < 0` without checking that `errno == ECHILD` falsely marks the process as dead. Consequently:
1. `exited()` returns `true` even though the child is still executing.
2. A subsequent call to `kill()` sees `*done == true` and skips `libc::kill(*pid, libc::SIGKILL)` and `libc::waitpid`, leaving the child running or permanently zombified.
3. Furthermore, `Process` has no `Drop` implementation for `Inner::Raw`. If a `Process` is dropped without explicitly invoking `.kill()`, the child process is orphaned.

#### How it could be made better:
1. Only mark `done = true` if `r == *pid` or `(r < 0 && errno == libc::ECHILD)`:
```rust
if !*done {
    let mut status = 0;
    let r = unsafe { libc::waitpid(*pid, &mut status, libc::WNOHANG) };
    if r == *pid {
        *done = true;
    } else if r < 0 {
        let err = std::io::Error::last_os_error().raw_os_error();
        if err == Some(libc::ECHILD) {
            *done = true;
        }
    }
}
```
2. Implement `Drop for Process` to ensure children are cleanly reaped when dropped:
```rust
impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
    }
}
```

---

### 1.5 `crates/harden/src/spawn.rs`: Ignored `fcntl` Error Codes & Pipe Leakage

#### Location: `crates/harden/src/spawn.rs:188-192`
```rust
unsafe {
    libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
    libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
}
```

#### Weakness:
The return codes of `libc::fcntl` are completely discarded. If `fcntl` fails, the pipe ends will lack `FD_CLOEXEC`. Under multi-threaded execution, if another thread spawns a process concurrently before `posix_spawn`, these descriptors will silently leak into other children, violating isolation invariants.

#### How it could be made better:
Check the return values of `fcntl`:
```rust
if unsafe { libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC) } < 0 
    || unsafe { libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC) } < 0 
{
    return Err(io::Error::last_os_error());
}
```

---

### 1.6 `crates/harden/src/windows.rs`: Unchecked HRESULT Before Pointer Access

#### Location: `crates/harden/src/windows.rs:92-104`
```rust
let hr =
    unsafe { SHGetKnownFolderPath(&FOLDERID_RoamingAppData, 0, std::ptr::null_mut(), &mut p) };
if p.is_null() {
    return None;
}
let path = (hr >= 0).then(|| {
    // SAFETY: on success `p` is a NUL-terminated UTF-16 string.
    let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    let wide = unsafe { std::slice::from_raw_parts(p, len) };
    PathBuf::from(OsString::from_wide(wide))
});
unsafe { CoTaskMemFree(p as *const c_void) };
```

#### Weakness:
1. `p` is checked for null, but `hr < 0` (HRESULT failure) is not checked before processing. If `SHGetKnownFolderPath` fails and leaves `p` uninitialized or non-null, `CoTaskMemFree` could be called on an invalid pointer.
2. The scan `(0..).take_while(|&i| unsafe { *p.add(i) } != 0)` is completely unbounded. If the buffer is not NUL-terminated due to system corruption, it scans past allocation boundaries into unmapped memory, resulting in an access violation / segfault.

#### How it could be made better:
Validate `hr >= 0` first, and place an upper bound on the UTF-16 scan:
```rust
if hr < 0 || p.is_null() {
    return None;
}
const MAX_SCAN: usize = 32_768; // Sane max Windows path length
let len = (0..MAX_SCAN).take_while(|&i| unsafe { *p.add(i) } != 0).count();
let wide = unsafe { std::slice::from_raw_parts(p, len) };
let path = PathBuf::from(OsString::from_wide(wide));
unsafe { CoTaskMemFree(p.cast()) };
if path.is_absolute() { Some(path) } else { None }
```

---

### 1.7 `crates/harden/src/linux.rs`: BPF Architecture and Cast Assumptions

#### Location: `crates/harden/src/linux.rs:110-113`
```rust
let mut filter = program();
let prog = libc::sock_fprog {
    len: filter.len() as u16,
    filter: filter.as_mut_ptr(),
};
```
- `filter.len() as u16` is an unchecked cast. If `filter.len()` ever exceeded `u16::MAX`, it would silently truncate. Use `u16::try_from(filter.len()).map_err(...)`.
- `const OFF_ARG0: u32 = 16;` assumes a 64-bit little-endian target layout for `struct seccomp_data`. If compiled for a big-endian architecture (e.g. big-endian aarch64 or s390x), `domain` would be at offset 20, causing the socket filter to inspect the wrong half of the argument word.

---

## 2. Weak Spots and Unsafe Techniques in Safe Code

### 2.1 HIGH: Denial of Service via Unbounded Argon2 KDF Parameters

#### Location: `crates/store/src/vault.rs:81-86` and `crates/store/src/lib.rs:127-135`
```rust
// vault.rs:
let params = KdfParams {
    m_kib: *m_kib,
    t: *t,
    p: *p,
};
let k = Key32::derive(password, b64(salt)?, params)?;

// lib.rs:
pub fn derive(password: &str, salt: [u8; 16], params: KdfParams) -> Result<Key32, StoreError> {
    let p = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    Ok(Key32 { key, salt, params })
}
```

#### Mechanism & Impact:
`m_kib` (memory in KiB), `t` (iterations), and `p` (parallelism) are parsed directly from unauthenticated JSON in the wallet or vault header before any password verification occurs.
- If an adversary supplies a wallet file with `m_kib: 33554432` (32 GiB), Argon2 will attempt to allocate 32 GiB of RAM. Rust's memory allocator will panic or abort the process on allocation failure.
- If an adversary sets `t: 1000000`, the process will lock up a CPU core running hashing loops for hours.
- This allows a malicious or corrupted `.gallium` file to crash the application or cause an irreversible denial of service when opened or listed.

#### Remediation:
Enforce strict upper and lower sanity bounds before passing parameters to `Argon2`:
```rust
const MAX_M_KIB: u32 = 1024 * 1024; // 1 GiB max
const MAX_T: u32 = 10;              // 10 passes max
const MAX_P: u32 = 16;              // 16 lanes max

if params.m_kib > MAX_M_KIB || params.t > MAX_T || params.p > MAX_P || params.m_kib < 8 * params.p {
    return Err(StoreError::Format);
}
```

---

### 2.2 MEDIUM: Unchecked Indexing on Untrusted or Persisted Data

Direct array/vector indexing (`vec[idx]`) bypasses bounds checks and causes an immediate thread panic if out of range. Several locations index using values sourced from files or external messages:

1. **`crates/core/src/wallet.rs:652, 671, 693, 796, 806`**:
   ```rust
   self.keychains[a.keychain as usize]
   ```
   If a saved wallet JSON contains a modified or out-of-range `keychain` integer on an address, attempting to load or query the wallet triggers a panic instead of returning an error.
   *Remediation:* Use `self.keychains.get(a.keychain as usize).ok_or(...)`.

2. **`crates/core/src/persist.rs:353-354, 402-403` (`derive_to` loop count)**:
   ```rust
   self.derive_to(id, false, k.derived[0]);
   self.derive_to(id, true, k.derived[1]);
   ```
   `k.derived` is taken from wallet data without an upper bound. If `k.derived[0]` is `10_000_000`, `derive_to` executes ten million secp256k1 point derivations synchronously, causing memory exhaustion and freezing the application.
   *Remediation:* Bound derivation counts at restore time:
   ```rust
   const MAX_DERIVED: u32 = 100_000;
   if k.derived[0] > MAX_DERIVED || k.derived[1] > MAX_DERIVED {
       return Err(corrupt("derived index exceeds safety limit"));
   }
   ```

3. **`crates/core/src/device.rs:351-352, 489, 601` (PSBT Input Indexing)**:
   ```rust
   for i in 0..tx.input.len() {
       let prev = prevout(psbt, i)?;
       let input = &psbt.inputs[i]; // <--- Unchecked
   ```
   `tx` is `psbt.unsigned_tx`. While standard BIP 174 requires `psbt.inputs.len() == psbt.unsigned_tx.input.len()`, a malformed, truncated, or adversarial PSBT where `psbt.inputs.len() < tx.input.len()` will trigger a panic in the signer during transaction review.
   *Remediation:* Use `psbt.inputs.get(i).ok_or(DeviceError::MalformedPsbt)?`.

4. **`crates/chain/src/electrum.rs:1164`**:
   ```rust
   self.old_headers.insert(h, headers[(h - from) as usize]);
   ```
   Indices into `headers` assume that `h >= from` and `(h - from) < headers.len()`. Use `.get()` to avoid crashing the Electrum thread on malformed server replies.

---

### 2.3 MEDIUM: Fragile Production `expect()` / `unwrap()` Calls

Panics in release binaries cause sudden application exits or lock poisoning. The following production sites should be converted to structured errors:

1. **Signer Hardware Worker Downcast (`crates/signer/src/device.rs:776, 4936`)**:
   ```rust
   let r = *r.downcast::<T>().expect("work result type");
   ```
   ```rust
   let r = *r.downcast::<Result<T, gallium_hw::Error>>().expect("driver result type");
   ```
   These calls run inside `slint::invoke_from_event_loop` on the GUI event loop thread. If a future refactoring or state mismatch results in an unexpected type in the `Box<dyn Any>`, the signer process aborts instantly.
   *Remediation:* Match on `r.downcast::<...>()` and call `d.finish(call, failed("internal type mismatch"), None)` on failure.

2. **Electrum Response Batching (`crates/chain/src/electrum.rs:602, 612`)**:
   ```rust
   out.push(self.answers.remove(&i).expect("checked above"));
   ```
   ```rust
   Ok(self.call_many(&[(method, params)])?.pop().expect("one answer"))
   ```
   Relies on the invariant that `take_answer` populated every ID in the range. If a buggy or hostile Electrum server sends unexpected JSON-RPC responses, the backend thread panics, dropping chain connectivity for the wallet.

3. **Core Crypto Helpers (`crates/core/src/device.rs:750, 782, 789, 818, 836`)**:
   `expect` calls on signature conversion and script pushing inside functions that already return `Result<_, DeviceError>`. Using `?` keeps the functions completely panic-free.

---

### 2.4 Cryptographic Material & Secret Zeroization Hygiene

1. **`SecretsData` Derives `Clone` on Plain `String`s (`crates/core/src/secrets.rs:53-60`)**:
   `SecretsData` implements custom `Drop` to zeroize its fields, but derives `Clone`. Any time `SecretsData` is cloned (such as during wallet export or vault resealing), heap-allocated copies of mnemonics and xprvs are created. When the clone is reallocated or moved, temporary heap copies may be left unzeroed in memory.
   *Remediation:* Use `zeroize::Zeroizing<String>` for secret string fields rather than relying on custom `Drop` over plain `String`.

2. **Unzeroed `ChainCode` in Account Derivation (`crates/core/src/wallet.rs:426-432`)**:
   ```rust
   let mut account = master.derive_priv(&self.secp, &path)?;
   let xpub = Xpub::from_priv(&self.secp, &account);
   account.private_key.non_secure_erase();
   ```
   `account.private_key` is erased, but `account.chain_code` is retained until `account` goes out of scope. In BIP32, knowledge of an account's chain code combined with an unhardened child private key allows mathematical recovery of the account private key. `account.chain_code = ChainCode::from([0u8; 32]);` should be set alongside `private_key.non_secure_erase()`.

3. **`Keychain::private_key` Returns Plain `PrivateKey` (`crates/core/src/keys.rs:164-172`)**:
   `bitcoin::PrivateKey` does not implement `ZeroizeOnDrop`. In `keys.rs`, the derived key `k` is returned by value. Callers must remember to manually call `k.inner.non_secure_erase()`. If a caller drops `k` normally, the secret key persists in memory.
   *Remediation:* Wrap returned private keys in `zeroize::Zeroizing<PrivateKey>`.

---

## 3. Tooling and Compiler Lints

1. **Lint Downgrade in `crates/gui` and `crates/signer`**:
   Workspace `Cargo.toml` specifies `unsafe_code = "forbid"`, but `crates/gui/Cargo.toml:42` and `crates/signer/Cargo.toml:56` downgrade this to `unsafe_code = "deny"` to allow Slint's macro expansions. Because `deny` can be locally bypassed by `#[allow(unsafe_code)]`, add a CI check or build script verification ensuring that no `#[allow(unsafe_code)]` attributes exist in hand-written source code outside `build.rs`.

2. **Release Profile Lacks Overflow Checks**:
   `Cargo.toml:47-51` specifies release options without `overflow-checks = true`. As a result, integer arithmetic wraps silently in production. Given that hardware wallets, camera strides, and Bitcoin transaction calculations involve size arithmetic, enabling `overflow-checks = true` in the release profile prevents silent arithmetic wrapping from turning into out-of-bounds memory accesses.

---

## 4. Priority Remediation Roadmap

| Priority | Area | File | Recommendation |
|:---|:---|:---|:---|
| **P1** | Memory Safety | `crates/camera/src/macos.rs` & `vision.rs` | Replace raw pointer arithmetic (`base.add(y * stride)`) with checked slice length verification and safe `chunks_exact()` iteration. |
| **P1** | Denial of Service | `crates/store/src/vault.rs` | Enforce strict upper bounds on Argon2 `m_kib` (≤ 1 GiB) and `t` (≤ 10) before key derivation to prevent OOM / CPU exhaustion. |
| **P2** | Process Leakage | `crates/harden/src/spawn.rs` | Fix `waitpid` error check (do not set `done = true` on transient errors like `EINTR`); implement `Drop for Process` to prevent zombie leakage. |
| **P2** | Stability / Crash | `crates/signer/src/device.rs` | Replace `downcast::<T>().expect(...)` on the GUI event loop with error handling to avoid aborting the signer process. |
| **P2** | FFI Safety | `crates/camera/src/macos.rs` | Wrap GCD delegate callback `did_output` in `catch_unwind` to prevent unwinding into the Objective-C runtime. |
| **P3** | Robustness | `crates/core/src/wallet.rs` & `device.rs` | Replace direct indexing `self.keychains[...]` and `psbt.inputs[...]` with `.get()` to gracefully handle corrupted or adversarial inputs. |
| **P3** | FFI Cleanup | `crates/harden/src/windows.rs` | Check `hr >= 0` before examining `p`; cap UTF-16 NUL scan to prevent reading past buffer end. |
| **P3** | Cryptographic Hygiene | `crates/core/src/wallet.rs` & `keys.rs` | Zeroize `account.chain_code` on derivation; wrap derived `PrivateKey`s in `Zeroizing`. |
