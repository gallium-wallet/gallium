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

### C17 — A stopped wallet writer goes unnoticed; success is shown before the write
- **Source**: `crates/signer/src/device.rs` (`spawn_writer`; the `let _ = d.writer.send(…)` calls after a password change and after importing or making keys).
- **Found by**: Claude (2026-12-23, while fixing C16).
- **Finding**: Wallet files are written by one thread for the whole session. If a write panicked, that thread would end: its call would get no answer, and later writes would fail to be queued. An ordinary save reports that ("writer stopped"), but these calls ignore it, so the app waits without an answer. They also show their result page (such as "Password set.") when the write is queued, not when it is done: a write that fails is told to the app only. No input known to cause such a panic.
- **Defensive Improvement**: Run each write under `caught` and answer a panic with `failed(…)`, so the thread lives on; end the call with an error when `send` fails; show the result page once the write has succeeded.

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
