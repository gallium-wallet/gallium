# Bionic report — weak spots and unsafe techniques

Date: 2026-12-21. Audit of the source as it stands (read-only; no file
other than this one was created or modified). This is a code-review
report, not a replacement for `docs/SECURITY.md` / `docs/THREATS.md`:
findings below are about *technique* (unsafe code, panics, unchecked
casts/indexing, secret handling) and only flag security impact where the
code itself shows it. Line numbers are as audited.

## Verdict in one paragraph

The baseline is unusually good: the workspace forbids `unsafe`, and in
practice only two crates contain any — `gallium-harden` (OS sandboxing,
`crates/harden/Cargo.toml:18-20`) and `gallium-camera` (AVFoundation /
Vision FFI, `crates/camera/Cargo.toml:17-19`). Almost every unsafe block
carries a `SAFETY:` comment, length-bounds the buffer it touches, and
uses `Retained`/`NonNull` ownership wrappers instead of raw pointers
where possible. The dangerous material is concentrated in (a) two
unbounded `bytes-per-row` strides used as raw-pointer arithmetic in the
camera crate, (b) one `dlsym`+`transmute` in the macOS signer spawn
path, and (c) a large tail of production `unwrap()`/`expect()` /
unchecked indexing that turns malformed input (or a poisoned lock, or a
bad persisted file) into a panic instead of an error. No `transmute`
except that one, no `from_raw_parts` except in the two places audited
below, no `TODO`/`unreachable!` outside examples/tests except one in
`crates/hw-trezor/src/thp.rs:259`.

## Method

`grep` for `unsafe`, `extern`, raw pointers, `transmute`, `unwrap`/
`expect`/`panic!`/`unreachable!`, `as` casts, indexing and slicing,
`zeroize`/`Secret*`, then read the unsafe crates in full
(`harden/{lib,unix,linux,macos,windows,spawn}.rs`,
`camera/{lib,macos,vision}.rs`) and spot-read the untrusted-input
parsers (`pipe/frame.rs`, `hw-ledger/link.rs`, `hw-trezor/v1.rs`,
`chain/spv.rs`, `chain/electrum.rs`, `core/persist.rs`,
`core/wallet.rs`, `core/secrets.rs`, `store/lib.rs`) and the production
`unwrap`/`expect` sites. Tests, `examples/`, `fuzz/` and the
`#[cfg(feature = "fuzz")]` scripted Electrum harness are noted as such
and not counted as production risks. `cargo clippy`/`cargo test` were
**not** run (read-only audit; and `packaging/build/check.sh` runs them
in a Docker container, not on this host).

## 1. Real `unsafe` — the inventory

| Crate | What it wraps | Assessment |
|---|---|---|
| `gallium-harden` | `libc::prctl`, `setrlimit`/`getrlimit`, `getpwuid_r`, `posix_spawn*`, `ptrace(PT_DENY_ATTACH)`, `sandbox_init`, `csops`, Windows mitigation / `SHGetKnownFolderPath` | Mostly sound. Issues in §2.1–§2.4. |
| `gallium-camera` | AVFoundation/CoreMedia/CoreVideo/Vision via `msg_send!` and hand-declared `extern "C"` statics/functions | Mostly sound. Issues in §2.5–§2.8. |
| everything else | — | No `unsafe` at all. `gui`/`signer` downgrade the workspace `forbid` to `deny` (`crates/gui/Cargo.toml:40-42`, `crates/signer/Cargo.toml:56`) only so Slint's generated code (which contains `#[allow(unsafe_code)]`) can compile. See §4.1. |

## 2. Unsafe findings

### 2.1 HIGH — Unbounded stride in raw-pointer arithmetic (camera)

`crates/camera/src/macos.rs:263-289` (`luma`) and
`crates/camera/src/vision.rs:64-83` (`Pixels::of`).

Both validate `stride >= w` (and `w, h <= 8192`) but never bound
`stride` from above, then do:

```rust
std::slice::from_raw_parts(base.add(y * stride), w)   // macos.rs:287
std::ptr::copy_nonoverlapping(row.as_ptr(), base.add(y * stride), w) // vision.rs:79
```

`y * stride` is unchecked `usize` arithmetic. If a device (or a
malicious/compromised camera driver, or a future format) reports a
stride near `usize::MAX`, the multiplication overflows — a panic in
debug, a wrapped address in release — and the subsequent
`from_raw_parts`/`add` reads/writes outside the pixel buffer: undefined
behavior in *safe-looking* code downstream. The same class of bug is
excluded for `w * h` only because `w, h` are capped at 8192 first; the
stride cap was missed.

*Fix:* bound the stride before use, e.g. reject `stride > h * w`-style
sanity limits (a bi-planar plane cannot need more than a few rows of
padding), or compute `y.checked_mul(stride).and_then(|o| base.checked_add(o))`
and bail to `None` on overflow. The caller already treats `None` as
"skip this frame".

### 2.2 MEDIUM — `dlsym` result transmuted to a function pointer (signer spawn)

`crates/harden/src/spawn.rs:154-171` (`disclaim`). The
`responsibility_spawnattrs_setdisclaim` symbol is looked up at runtime
and cast with `std::mem::transmute::<*mut c_void, Disclaim>(p)` with no
version/signature check beyond a comment ("has this signature since
macOS 10.14"). If the symbol is ever replaced by one with a different
signature, the call is UB; the comment also conflates "dlsym only looks
the name up" with the safety of the subsequent call. This is the only
`transmute` in the whole tree.

*Fix:* keep the `transmute` (there is no safe alternative — it is the
documented way to resolve a non-SDK symbol) but isolate it in one
`unsafe fn` with a precise `SAFETY:` argument (symbol name, since-when,
expected signature, RTLD_DEFAULT search order) and treat the call as
best-effort: a signature mismatch is not detectable, so at minimum
document that a wrong-signature symbol would be catastrophic and
re-verify against each supported macOS release. Acceptable as-is only
because the symbol is stable system API; do not copy the pattern.

### 2.3 MEDIUM — macOS `Process` (Raw) never reaps on drop; `waitpid` state is one-shot

`crates/harden/src/spawn.rs:28-35, 82-130`. `Inner::Raw { pid, done }`
has no `Drop` impl. If a caller drops a `Process` without calling
`kill()`/`exited()`, the child becomes a zombie until the parent exits.
Worse, `exited()` sets `done = r == *pid || r < 0` (`spawn.rs:91-95`):
a transient `waitpid` error (e.g. `EINTR`) marks the process "done"
forever, so a later `kill()` skips `SIGKILL` + reap and the child can
leak/zombify. The `kill()` SAFETY comment ("still unreaped … so the
pid cannot have been reused") is only true if `done` was set by a real
reap.

*Fix:* implement `Drop` that calls `kill()` (SIGKILL + blocking
`waitpid`), and only set `done` on `r == *pid` (reaped) or a definite
`ECHILD`; retry on `EINTR`.

### 2.4 LOW/MEDIUM — Assorted harden FFI gaps

- `crates/harden/src/spawn.rs:183-190` (`pipe()`): return values of the
  two `fcntl(F_SETFD, FD_CLOEXEC)` calls are ignored. If they fail, the
  parent's pipe ends leak into *other* children spawned later — not a
  crash, but the "only the named descriptors reach the child" invariant
  (`CLOEXEC_DEFAULT`) is silently broken.
- `crates/harden/src/spawn.rs:218-225`: `*_NSGetEnviron()` is
  dereferenced with no null check. The symbol is guaranteed non-null
  per libSystem, so this is a latent assumption, not a live bug; a
  null-check or `libc::environ` would remove it.
- `crates/harden/src/windows.rs:93-104` (`roaming_app_data`): the
  UTF-16 scan `(0..).take_while(|&i| unsafe { *p.add(i) } != 0)` is
  unbounded — it relies entirely on `SHGetKnownFolderPath` returning a
  NUL-terminated string. The `hr` check happens *after* this loop in
  the closure, so on a failure return with a non-null `p` the scan runs
  before the result is validated. Check `hr >= 0` and `!p.is_null()`
  first, and cap the scan at a sane maximum (e.g. 32 KiB).
- `crates/harden/src/linux.rs:133-156` (`seccomp`): `len: filter.len() as u16`
  is an unchecked truncation (harmless today — the program is ~12
  instructions — but `as u16` on a `Vec` length is exactly the cast
  that rots). Also `OFF_ARG0` assumes little-endian `seccomp_data`
  layout (commented as such); the arch check pins the *instruction set*
  but not endianness, so a big-endian aarch64 target would get a wrong
  `AF_UNIX` test. Use `u16::try_from(filter.len())?` and gate the
  arg-load on `cfg(target_endian = "little")` or use the correct
  offset per endianness.
- `crates/harden/src/macos.rs:130-146` (`team_id`): `len` from the
  header is used as `buf.get(8..len.min(buf.len()))` — safe because
  `Slice::get` returns `None` for an out-of-range/reversed range, but
  the `< 8` case is only implicitly handled. An explicit `len >= 8`
  guard makes the invariant obvious and cheap.
- `crates/harden/src/macos.rs:30-43` (`sandbox_init` / `csops` /
  `ptrace`): hand-declared FFI signatures for deprecated/libSystem
  symbols. `sandbox_init`'s flags/return contract is only verified by
  comment. Acceptable; prefer `libc`'s declarations where they exist
  (`ptrace`, `csops` are in `libc` already — only `sandbox_*` needs
  the hand declaration).

## 3. Unsafe-equivalents in safe code

Safe Rust can still panic, abort, or index out of bounds. These are
the spots where a hostile or corrupted input reaches an unchecked
operation.

### 3.1 MEDIUM — Production `unwrap()`/`expect()` on untrusted or fallible input

~55 production sites (excluding tests/examples/fuzz). The dangerous
subset — input-dependent or lock-dependent, not "impossible by
construction":

- `crates/chain/src/electrum.rs:602` — `self.answers.remove(&i).expect("checked above")`
  and `:612` `.expect("one answer")` in the live session code. If the
  "checked above" invariant is ever broken by a misbehaving server's
  reply batching, the Electrum thread panics (the app then loses its
  chain connection; the thread's panic is at least contained, but the
  user sees a dead backend instead of a reconnect).
- `crates/core/src/wallet.rs:346, 360, 381, 387, 404-405, 519, 808`
  and `crates/core/src/device.rs:750, 782, 789, 818, 836` —
  `expect` on `Mnemonic::from_entropy`, `SecretKey` derivation,
  `PushBytesBuf::try_from` of a signature. Arguably "cannot fail given
  the length just computed", but each is a panic in the signer if a
  refactor changes the length. Prefer `?` into the existing
  `Result`/`RestoreError` (most of these are already inside `fn -> Result`).
- `crates/core/src/persist.rs:265, 270` — `Reader::u32/u64` use
  `try_into().expect("4/8 bytes")` after `take(n)` has already
  guaranteed the length. Safe today, but the `expect` is pure
  redundancy: `take(4)?.try_into().ok_or_else(corrupt)` — or keep it
  and accept the panic as unreachable. Low risk, easy cleanup.
- `crates/signer/src/device.rs:776, 4936` — `downcast::<T>().expect("driver result type")`.
  A type mismatch between the closure that spawns the worker and the
  callback that consumes its result is a programming error, but it
  panics on the UI thread (Slint event loop) rather than surfacing an
  error. Match on the downcast and call `finish(..., failed(...))`.
- `crates/signer/src/device.rs:4719` — `qr.expect("a QR device")`.
- `crates/hw-ledger/src/link.rs:78` and `crates/hw-trezor/src/v1.rs:69`
  — `expect("set above")` on the reassembly state machine. Provably
  set on every path that reaches the line (verified by reading both
  functions), but a one-line `if let Some(...)` removes a whole class
  of "someone edits one branch" panics.
- `crates/hw-trezor/src/thp.rs:259` — `unreachable!("THP client")` in
  a `Wire` match. Same class: correct today, panics if a third wire
  variant is added without updating this match (the compiler will
  force exhaustiveness, so this one is self-healing — keep it).

The bulk of the remainder are GUI dialog constructors
(`crates/gui/src/app.rs` — 13 `.expect("dialog")` sites, e.g.
`:1337, 2818, 4004`), `thread::spawn` failures
(`crates/pipe/src/lib.rs:671, 730`, `crates/chain/src/multi.rs:168`,
`crates/gui/src/lookup.rs:240`), and screenshot tooling
(`crates/*/src/shot.rs`, `crates/signer/src/main.rs:858-863`). A panic
there aborts the UI or the whole process (release profile unwinds by
default, so a panic in `main`'s event loop exits the app). These are
availability risks, not memory-safety risks — but in the signer a
panic during signing is a lost session, and in the GUI a panic in a
`Mutex::lock().expect(...)` (e.g. `crates/chain/src/electrum.rs:1679-1739`
is fuzz-harness only, but the pattern recurs) is a poisoned-lock
cascade: one panic permanently poisons the lock and every subsequent
`expect` panics too. Prefer `unwrap_or_else(|p| p.into_inner())` —
already used correctly in `crates/harden/src/lib.rs:63-75` and
`crates/usb/src/lib.rs:37`.

### 3.2 MEDIUM — Unchecked indexing into persisted / server-supplied data

- `crates/core/src/persist.rs:353-354, 402-403` — `k.derived[0]` /
  `k.derived[1]` on a `[u32; 2]` from a wallet file. Safe only because
  serde guarantees the array length; if `KeychainData` ever gains a
  `#[serde(default)]` on `derived`, a missing field deserializes to
  `[0; 2]` — still safe — but the code reads as if the values were
  validated. They are not range-checked: `derive_to(id, _, k.derived[0])`
  with a huge count derives an unbounded number of addresses (DoS /
  hang on a corrupted file). Cap `derived` counts at restore.
- `crates/core/src/wallet.rs:652, 671, 693, 796, 806` —
  `self.keychains[a.keychain as usize]` / `self.keychains[kc as usize]`
  with the id coming from persisted data. A hand-edited wallet file
  with `keychain: 999` panics on open instead of erroring. The
  `as usize` also silently wraps on 32-bit targets if `keychain` is a
  negative-looking `u32` — use `self.keychains.get(id as usize)`.
- `crates/chain/src/electrum.rs:1164` — `headers[(h - from) as usize]`
  after `link_to_anchor` succeeds. Verified safe *given* that
  `link_to_anchor` proves the returned headers are contiguous and
  end at an anchor — but the safety is entirely in that proof, and the
  index itself has no guard. One `headers.get((h - from) as usize)` or
  an explicit `debug_assert` + `get` makes the dependency local.
- `crates/chain/src/multi.rs:101` — `h[i], h[i+1], h[i+2], h[i+3]` on a
  hash slice; safe only if the caller guarantees `len >= 4` and the
  loop steps by 4. Read the loop before trusting it; a `chunks_exact(4)`
  would be self-evidently safe.
- `crates/core/src/device.rs:351-352` — `psbt.unsigned_tx.input[i]` and
  `psbt.inputs[i]` (the neighbouring `parent.output.get(...)` at :359 and
  :710 is safe; these two raw indexings assume `i` is a valid input index
  from the PSBT being signed).
  The signer is supposed to verify the PSBT before signing; if `i`
  comes from an untrusted PSBT and the lengths disagree, this panics
  in the signer. Use `.get(i).ok_or(DeviceError::…)` and return an
  error — signing code must never panic on attacker-controlled input.
- `crates/hw-ledger/src/lib.rs:205` — `d[1] as usize` then
  `d.get(2..2 + n)` — the `get` is safe (verified). Good pattern;
  replicate it in the `d[0]`-style sites above.
- `crates/chain/src/spv.rs:64-75` (`Checkpoint::decode`) — length
  checked first (`b.len() < 84`, multiple-of-32 check) so the
  `try_into().expect(...)` calls are unreachable-failures. Fine, but
  the same `expect` style would be wrong without those guards; the
  guards are the fix, keep them adjacent.

### 3.3 LOW — Unchecked `as` casts (spot-checked, none confirmed exploitable)

`crates/core/src/persist.rs:274, 284, 397, 467` (`u32 as usize`,
`threshold as usize` — the `as usize` on a `u32` is safe on 64-bit and
the `threshold` is validated by `Policy::new` immediately after, so the
cast itself is benign); `crates/core/src/multisig.rs:92, 101, 105`
(`change as u32`, `threshold as i64`, `keys.len() as i64` — `len()` as
`i64` is fine on any realistic input; `threshold` is a small `usize`);
`crates/gui/src/app.rs:6946` `SecretKey::from_slice(b).expect("key")`
— checked via `expect`, not a cast, but on a 32-byte buffer from a
file, a wrong length panics instead of erroring (see §3.1).
A workspace-wide `clippy::cast_possible_truncation` pass would flag
dozens of these; most are fine, but the audit found no `clippy.toml`
or cast lints enabled — only `-D warnings` on the default set
(`packaging/build/check.sh`). Worth enabling `cast_possible_truncation`
/ `cast_sign_loss` as `warn` and triaging, rather than leaving casts
to convention.

### 3.4 LOW — Release-profile arithmetic

No `overflow-checks = true` in the release profile (`Cargo.toml:47-55`),
so integer overflow wraps silently in production. The code is mostly
careful (`checked_add`/`checked_sub` in `crates/core/src/device.rs:487, 550`,
`is_multiple_of` guards, `Vec::with_capacity(n.min(10_000))` in
`crates/core/src/persist.rs:293`), but the camera stride overflow in
§2.1 is precisely the kind of bug that only *wraps* (and thus becomes
UB) in release. Setting `overflow-checks = true` for release would
convert every remaining overflow into a panic — worse for a signer
than a wrap in some cases, better in others; the right fix is
checked arithmetic at the boundaries (device/server/file data), which
is what §2.1/§3.2 recommend. Note `debug = "line-tables-only"` in dev
also disables the overflow checks' backtrace quality slightly — not a
security issue.

## 4. Process / build weak spots

### 4.1 `forbid` → `deny` downgrade in `gui`/`signer`

`Cargo.toml:45` sets `unsafe_code = "forbid"` workspace-wide, but
`crates/gui/Cargo.toml:42` and `crates/signer/Cargo.toml:56` override
it to `deny` so Slint-generated code (which uses `#[allow(unsafe_code)]`)
can compile. `deny` — unlike `forbid` — *can* be overridden by a local
`#[allow(unsafe_code)]` in hand-written code, and clippy would not
stop it. The intent ("only generated code is unsafe") is enforced by
convention and by this audit's grep, not by the compiler. Mitigation
that keeps the Slint build working: leave `deny`, but add a CI grep
(`grep -rn 'allow(unsafe_code)' crates/*/src`) excluding `build.rs` /
generated output, or scope the `allow` to the generated module only.
Same reasoning applies to `harden`/`camera` (they legitimately need
`unsafe`, so `deny`+`unsafe_op_in_unsafe_fn = "deny"` is the right
setting there).

### 4.2 No fuzz coverage for the two unsafe crates or the persist restore path

`fuzz/fuzz_targets/` covers `psbt`, `wallet_data`, `watch_text`,
`spv`, `slip39`, `electrum`, `ur`, `pipe_*`, `chain_events` — a good
set. Missing: anything driving `crates/camera` (impossible headlessly,
acceptable) and anything driving `crates/harden` (acceptable — OS
calls), but more importantly the *pure* functions that parse
device/server bytes are only partially covered: `hw-ledger/link.rs`
`Reassembly::push` and `hw-trezor/v1.rs` `Reader::push` have unit
tests but no fuzz target. These are the exact functions that trust
`u16`/`u32` length prefixes from a bus; a 10-minute fuzz run with
random report sequences would be cheap insurance for §3.2-style
panics.

### 4.3 `Secrets` / `SecretsData` zeroization is best-effort and leaky by design

`crates/core/src/secrets.rs`: `Secrets::drop` wipes `Xpriv`s via
`non_secure_erase()` + zeroed chain code and `imported` inner keys, and
`SecretsData` zeroes its `String`s on drop — good. But `SecretsData`
is `Clone` and its fields are plain `String`s, so every `to_data()` /
`from_data()` round-trip leaves a non-zeroizing copy alive in the
caller until *it* drops; `Xpriv::to_string()` / `PrivateKey::to_wif()`
transiently materialize secrets in `String` buffers that are never
zeroized until the enclosing `SecretsData` drops. The module doc says
this honestly ("Wiping is best effort"). The remaining risk is the
usual one: secrets in `String`s in the GUI layer, and `Debug` for
`SecretsData` is correctly redacted (`secrets.rs:66-70`) — keep it
that way. `crates/signer/src/wallets.rs:674, 702` also erases derived
`Xpriv` copies promptly — good. Not a bug; record as "accepted
exposure window, do not widen".

### 4.4 Pipe framing is the model to copy

`crates/pipe/src/frame.rs` is the best-defended parser in the tree:
64 MiB cap, allocation grows only as bytes arrive, no resync after
error. The hardware parsers (`hw-ledger/link.rs`, `hw-trezor/v1.rs`)
follow the same pattern (length caps, sequence checks). Whatever
`unwrap` cleanup is done elsewhere, keep this style as the template.

## 5. What is good (do not regress)

- `unsafe_code = "forbid"` at workspace level; only two crates exempt,
  each with a written rationale in its `Cargo.toml`.
- `SAFETY:` comments on essentially every unsafe block, stating the
  invariant (pointer validity, lifetime, out-pointer shape).
- `NonNull`/`Retained` ownership for the CoreVideo / Objective-C
  buffers; `Drop` implementations that release exactly once
  (`camera/vision.rs:86-91`, `camera/macos.rs:391-403`).
- Length-capped reassembly in both hardware link layers; sequence
  checks in `hw-ledger/link.rs:63-65`; status-word split only after a
  minimum-length check (`link.rs:96-105`).
- `Reader::take` bounds-checking in `core/persist.rs:250-261` (all
  length-prefixed reads go through it) and `Vec::with_capacity(n.min(10_000))`.
- Secrets kept apart from the wallet, wiped on drop, `Debug` redacted;
  wallet files written temp+sync+rename with `.bak` (`store/lib.rs`
  docs) and Argon2id + XChaCha20-Poly1305 with header as AAD.
- Clippy runs with `-D warnings` over the whole workspace
  (`packaging/build/check.sh`), including the macOS-only crates via
  `cargo-zigbuild`.

## Priority summary

1. **Fix §2.1** (camera stride bounds / checked pointer arithmetic) —
   the only finding that is memory-unsafe in practice.
2. **Fix §2.3** (Raw `Process` drop/reap, `EINTR` handling) and
   **§2.4** (fcntl checks, Windows `hr`-before-scan, seccomp `u16`
   conversion) — small, contained, in the sandbox crate that protects
   the signer.
3. **Convert the §3.1/§3.2 panics on untrusted input** (`device.rs`
   input indexing, `wallet.rs` keychain indexing, electrum
   `expect("checked above")`, signer downcasts) to `?`/`.get()` errors.
4. **Enforce §4.1** with a grep/CI check; **add fuzz targets** for the
   two hardware reassembly parsers (§4.2); enable cast lints as
   warnings (§3.3).

No other files were modified. Findings were verified against the
source at the cited lines; where a site was checked and found safe
(e.g. `hw-ledger` `d.get(2..2+n)`, `spv` decode guards, `Coin::txout`
via `.get` validation in `electrum.rs:1543-1544`), that is stated rather
than re-flagged.