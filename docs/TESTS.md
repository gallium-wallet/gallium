# Gallium — Test suites, coverage and gaps

**Rule for this file: it states only facts found in the source code, Cargo manifests, the Makefile, and build scripts.** No test results reported by people, no plans. When tests are added, modified, or removed, or when what is covered changes, update this file in the same commit.

Real-hardware runs reported by people are in `HARDWARE.md`.

---

## 1. Unit tests (`make check`: `packaging/build/check.sh` in the build container)

`#[test]` functions in the workspace: **197**, 2 of them `#[ignore]` (they need the network).

| Crate | Tests | Ignored | What they cover |
|---|---|---|---|
| `crates/core` | 48 | 0 | Spending and fee policy limits, the 24-hour limit, mixing prevention, sweep of compressed/uncompressed keys, huge gap limits and address counts refused on restore, setup files (their `Derivation: m/…` lines) and BSMS, address freezing, cosigner PSBT read back as the draft, forged spends of our coins refused, private keys refused without echo, descriptors, compartments, hardware review from public keys and signatures, own transactions surviving a server drop, message signing, cancel, RBF and CPFP, watched addresses, SLIP-132 prefixes, multisig partial signatures, snapshot round trip. |
| `crates/signer` | 28 | 0 | The devices-off file read (device and feature ids only, camera and NFC included; the TAPSIGNER is an NFC device); settings amounts and dates, own receive addresses named in a review (not taken as change), entropy pool mixed with the system's, SLIP-39 word list and reference vectors, seed entry with decoys and completion, PSBT QR parts, the security phrase made once then kept, encrypted / watch-only / multisig / keys wallet files, updates that cannot change keys, vault v1 migration and resealing, key files. |
| `crates/chain` | 26 | 0 | Electrum script hashes, lookups and unspent checks; decoy generation (fetched, never reported) and split routing; SPV checkpoint, header rules, block 170 merkle branch; SOCKS5 parsing and TLS through it; a certificate no CA vouches for waiting for a decision (shown once, trusted, rejected, forgotten, asked again once expired, accepted expired when trusted so), names from certificates shown without control characters and cut, unreadable certificates, a whole certificate's details (names, alternative names, key, fingerprints matching) and PEM round trip; forged headers refused, unproven confirmations reported unconfirmed and a proof failing twice against the same header reported as a false claim, once; demo chain histories and two wallets sharing it. |
| `crates/hw-trezor` | 19 | 0 | Transaction inputs/outputs/paths, OP_RETURN, txid byte order, SLIP-132 keys, device failures, THP pairing (CPace, 6-digit code, Elligator2 vectors, low-order keys refused), protobuf packing, v1 wire framing and length limits, device properties. |
| `crates/pipe` | 15 | 0 | Hello first, version and app-name checks, second hello and old call ids refused, frame round trip and stable wire format, truncated and oversized frames, malformed bodies, rule-breaking calls and garbage ending the session, clean close, end of stream when the signer's pipe closes. |
| `crates/gui` | 17 | 2 | Certificates pinned by earlier versions kept as trusted, lasting certificate decisions loaded, SHA-256 grouped for display; balance chart steps and axes, bounded rendering of many transactions, script/account lookup, list selection, formatting, old settings getting the test servers, servers turned off kept but not used, pasted transactions. *Ignored:* `lookup::tests::real_server` (needs `GALLIUM_SERVER`), `settings::tests::default_servers_answer` (connects to every default server). |
| `crates/store` | 7 | 0 | File names, plain and encrypted round trips and failures, Argon2 parameters above the limit refused, a password change leaving no `.bak`, key files, reading v1, vault slots (too many, or too costly, refused). |
| `crates/hw-qr` | 8 | 0 | `crypto-account` export, PSBT round trip through UR parts, hostile codes, ColdCard-style JSON, Envoy export, Passport's multisig key export (SLIP-132 and plain keys, both script types, another account, Coldcard's spelling) and what it refuses (wrong script type, network, depth or path, no `xfp`, single-sig exports, private keys), a setup file round trip through `bytes` parts. |
| `crates/hw-ledger` | 4 | 0 | APDU frame round trip, status word split, out-of-order reports refused, standard accounts. |
| `crates/hw` | 3 | 0 | Standard paths, review as one key, multisig signatures checked. |
| `crates/hw-bitbox` | 2 | 0 | Supported script types, pairing file round trip. |
| `crates/hw-cktap` | 8 | 0 | A real SATSCARD's status (firmware 1.0.3, an indefinite-length map) read, product, slots, version and birth; card replies read strictly (not a map, data after it, a key twice, an indefinite map without its break, too deep, a number as key, too many items; floats and tagged values passed over, text in chunks joined) and requests written; the card ident against Coinkite's `card_pubkey_to_ident` for one key, base32; our nonces never one byte repeated; the wrong-code message; paths split as the card takes them (hardened part, at most two normal steps). |
| `crates/hw-tangem` | 17 | 0 | TLV written and read back (one-byte and three-byte lengths, empty values), read strictly (cut lengths and values), a tag twice kept in order, text shown without its NUL; APDUs with extended lengths as Tangem's SDK sends them, the default access code's hash, paths four bytes a step, firmware versions read from their names, HD wallets only from 4.39 with the card's setting; CRC-A against ISO/IEC 14443-3, PBKDF2-HMAC-SHA256 against a published vector and Python's `hashlib`, AES-256-CBC against NIST SP 800-38A, sessions sealed and opened (wrong key, a changed byte refused). Against `mock.rs` (a card in memory written from the same reading of the SDK, so it checks the plumbing, not the reading): card read, its key proven, wallets listed one per reply and seven per reply, keys derived to a path and equal to BIP32 from the wallet's master key, twelve digests signed in two commands and each signature checked, another key's signature refused; the same in a Fast session and in a Strong one (Fast refused first); in the clear `READ` answering with any code and saying a code is set (and not, on a card without one), the next command refusing the default code, the right one then taken in a Strong session asked for; a wrong access code, then the right one in a session; a wrong passcode, then the right one; security delays sat out and given up; an unread card, a missing wallet, HD off, firmware 8.59 and 3.29, another applet refused. The driver against `mock.rs` with a scripted signer: accounts after a wrong access code (asked again), taproot left out, each account key, path and origin as BIP32 gives them; a PSBT of two native segwit inputs signed and every signature checked, again with a passcode set (a wrong one first); another wallet's PSBT refused, a key the PSBT names that the card does not give at its path refused, a card with HD off refused, the access code given up (cancelled), no address shown; a message whose signature recovers the key at its path; a multisig key at a hardened path, a normal path refused. |
| `crates/nfc` | 3 | 0 | Short and extended APDUs (Le too), reader name lists (PC/SC multi-strings) and names shown without control characters, replies printed without their data. |
| `crates/harden` | 4 | 0 | Config folder from the OS account, self-check reports Off without `lock_down`; Linux only: the seccomp program's jumps stay inside it, and in a child process the filter allows `AF_UNIX` sockets but refuses internet sockets and `exec`. |
| `crates/camera` | 1 | 0 | macOS only: Apple Vision reads a UR QR code drawn into a synthetic 1280×720 gray frame. |
| `crates/usb` | 0 | 0 | None. |

`check.sh` also runs clippy on `gallium-hw-cktap` with its `emulator` feature (and example), on the macOS target for the crates with macOS backends (`camera`, `usb`, `nfc`, the drivers, the signer), and on the demo build (`gallium-gui/demo`, `gallium-signer/demo`, `gallium-hw-ledger/emulator`, which builds the Speculos example). `check.sh` runs in a Linux container, so the macOS-only tests (`crates/camera`) do not run there; the Linux-only seccomp tests do.

---

## 2. Hardware simulators and emulators

Each runs in Docker with a fixed test seed; the drivers' answers are checked against keys worked out from the same seed.

| Target | Command | Simulator | What is exercised |
|---|---|---|---|
| **BitBox02** | `make sim` (`packaging/build/bitbox-sim.sh`, `crates/hw-bitbox/examples/simulator.rs`) | BitBox02 firmware simulator v9.29.0 for Linux (`debian:bookworm-slim`); it confirms every screen itself | Accounts, a second session paired without a code, an address on the screen, a signed message, a signed PSBT; a 2-of-3 of each multisig kind (P2WSH, P2SH-P2WSH) with the simulator as one key: its key, registration on first use, an address on its screen, a transaction with multisig change that it signs and another key completes. |
| **Trezor** | `make trezor-sim [MODELS=…]` (`packaging/build/trezor-sim.sh`, `crates/hw-trezor/examples/emulator.rs`) | Trezor emulators T1B1 v1.15.0, T2T1 / T3B1 / T3T1 / T3W1 v2.13.2; for the Safe 7 (T3W1) also Tropic Square's secure element model (tvl 2.5) | Accounts, an address shown, a signed message and a transaction with one input of each kind; the THP pairing kept, sessions kept (the passphrase asked once) and asked again after a refusal; a 2-of-3 of each multisig kind with the emulator as one key; screens confirmed through the debug link, including the Safe 7's pairing code and the Model One's PIN grid. |
| **Ledger** | `make ledger-sim` (`packaging/build/ledger.sh sim`, `crates/hw-ledger/examples/speculos.rs`) | Speculos, Nano S Plus, Bitcoin Test app 2.4.2 built from source at its tag | Accounts, an address shown, a signed message and a transaction with one input of each kind; a 2-of-3 of each multisig kind with the Ledger as one key: its key, an address shown, a transaction with multisig change that it signs and another key completes; screens confirmed through Speculos's HTTP API. |
| **TAPSIGNER, SATSCARD** | `make cktap-sim` (`packaging/build/cktap-sim.sh`, `crates/hw-cktap/examples/emulator.rs`) | Coinkite's card emulator `emulator/ecard.py` (coinkite-tap-proto, pinned by commit and SHA-256 in `packaging/cktap-emu/Dockerfile`), as a TAPSIGNER and then as a SATSCARD, over a Unix socket (`hw-cktap` feature `emulator` unwraps the APDUs); its code 123456; its factory root read from its log | TAPSIGNER: a card whose certificates lead to another root refused; accounts (a wrong code first, asked again; taproot left out), depth and parent fingerprint (two accounts of one type share it); a multisig key; a PSBT with two native and one nested segwit input signed and every signature checked; another wallet's PSBT refused; a message whose signature recovers the key; no address shown. SATSCARD: read without the code (the active slot's address checked), unsealed with a wrong code first, the key giving that address, read again (slot unsealed, next unused), the unsealed key taken again without unsealing, nothing left to unseal refused. The emulator signs `check` with 33 zero bytes for an unused active slot where the protocol adds nothing; only with `emulator` does the session do the same. |
| **Ledger (demo)** | `make ledger-emulator` / `make ledger-emulator-stop` (`packaging/build/ledger.sh`) | Speculos with the mainnet Bitcoin app: APDU port 9999, screen at `http://127.0.0.1:5000` | Not a test: for `gallium --demo --ledger-emulator 9999` in a demo build (`make macos DEMO=1`). |

---

## 3. Fuzzing (`make fuzz [FUZZ=target] [FUZZ_SECONDS=n]`)

`packaging/build/fuzz.sh` runs `fuzz/run.sh` in the build container: it writes the seed corpus (`fuzz/src/bin/seed_corpus.rs`: real frames, PSBTs, saved wallets, descriptors, transactions, headers, shares, certificates), then runs each `cargo-fuzz` target for `FUZZ_SECONDS` (default 60), failing if a target leaves a crash input in `fuzz/artifacts/<target>/`.

| Target | Input |
|---|---|
| `pipe_signer` | What the signer reads from the app: frames, calls, session rules. |
| `pipe_app` | What the app reads from the signer. |
| `psbt` | A PSBT from the app, reviewed and signed as the signer does (single-key wallet, and a 2-of-3 multisig holding two keys), then finalized as the app does after combining. |
| `ur` | UR codes (animated QR parts) and the account exports, multisig keys and PSBTs inside them; a multisig key read must be a BIP48 key (`48'/coin'/account'/1'` or `2'`) of its network, depth 4. |
| `spv` | Block headers and checkpoints from a server. |
| `slip39` | Shamir shares as typed on the signer. |
| `cert` | A server's TLS certificate read for the user (any bytes): names stay short and free of control characters, problems listed once and in order, self-signed only when issuer is subject; shown in full, every line bounded and free of control characters, the number of lines bounded; PEM framed. |
| `electrum` | A whole Electrum session against a server that lies wherever the fuzzer chooses (wrong ids, errors, junk lines, forged headers and proofs, impossible histories, closed connections); a false proof is reported only with checked headers and only for the server's own transactions. |
| `electrum_oneshot` | A server's answers to the one-shot lookups: accounts a seed has used, and the coins of a sweep. |
| `chain_events` | Transactions from a server applied to a wallet, as unconfirmed and confirmed, with parents. |
| `wallet_data` | Wallet data as the signer receives it in a save and as both sides read it from a file: parsed, rebuilt, saved again. |
| `watch_text` | Pasted watch items, descriptors (multisig too) and multisig keys. |
| `tangem` | A Tangem card's replies, made up (each a length, TLV, a byte naming the status word, `NeedPause` and `NeedEncryption` among them): TLV read strictly, a session's reply opened, the card named (`identify`) and read closely (`inspect`), then after `READ` the wallets list, a derivation, two `Sign` commands' worth (only signatures that verify come back) or `AttestCardKey`, without a panic; everything shown printable and short. |
| `cktap` | A Coinkite card's replies, made up (each a length, CBOR, a status word): selecting it and the SATSCARD and TAPSIGNER commands (read, derivation check, certificates, unseal, dump with and without the code, derive, xpub, sign, wait) run without a panic; the version, addresses and errors shown are printable and short, the ident 23 characters. |

---

## 4. Not covered by automated tests

1. **`crates/usb`**: no tests; device discovery and transport run only against real devices or the simulators in §2.
2. **PC/SC (`crates/nfc`)**: only APDU encoding and name handling are tested; reader discovery, waiting for a card, transactions and `transmit` (`sys.rs` bindings on each system, pcsc-lite loaded at run time) run only with a real reader. The emulator runs in §2 skip PC/SC. Two examples are run by hand on a Mac (built for `aarch64-apple-darwin`, signed with or without the entitlement, run under `sandbox-exec`): `wait [SECONDS]` waits for a card as the signer does, `probe [ROUNDS] [MS]` lists the readers in a loop.
3. **Sandboxes outside Linux**: no test checks that the macOS Seatbelt profile (`SIGNER_PROFILE`) refuses sockets or `exec`, or that the Windows mitigation policies are set. (At run time the signer's self-check, `gallium_harden::self_check`, tests what holds; that is not an automated test.)
4. **Camera capture (`crates/camera`)**: `luma` (the luma plane copied out of a `CVPixelBuffer`, row stride removed) and the capture session have no tests; the one test starts from a `Frame` already in memory.
5. **Signer process (`crates/pipe`)**: the tests use in-memory pipes; none starts a real signer process (`SignerProcess`) or kills one during a call.
6. **User interface (`crates/gui`, `crates/signer`)**: no tests drive the windows. `make shots` (`packaging/build/shots.sh`) renders every window headlessly to `dist/shots` and `dist/signer-shots`; nothing asserts on the images.
7. **Live network**: `lookup::tests::real_server` and `settings::tests::default_servers_answer` are `#[ignore]`d.
8. **Passport**: no emulator. The signer's QR flows (accounts, multisig key, setup shown, signing, Verify Address) are not run by any test; only the parsers and UR parts in `crates/hw-qr` are.
9. **Tangem**: no emulator; `crates/hw-tangem` runs against `mock.rs` only (§1), which follows the same reading of Tangem's SDK as the code, so the byte layouts themselves are checked only on a real card.
