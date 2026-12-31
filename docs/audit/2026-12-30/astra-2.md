# Gallium — Astra’s review of the fixes after v1.2.0

Reviewed 14 issues against `85ebc6c..afd0009`, including the callers of the changed functions. Source references are to `afd0009`. The original functional fixes are in place. Two additional wizard defects are recorded below.

## Results

| Issue | Assessment | Evidence in the implementation |
|---|---|---|
| S29 | Narrowed; remains open | `crates/signer/src/device.rs`: `export_accounts` supplies `FROM_FILE` to the read result and records `from_file` on the held device. `create_from_seed` uses `device_intro` to identify the app-supplied file and ask for address comparison. The user still needs to compare addresses. |
| B19 | Fixed for Generic JSON | `crates/hw-qr/src/ur.rs`: `export_accounts` skips `P2tr`. The file and Coldcard Q text and BBQr JSON routes share this function. |
| C34 | Fixed | `crates/gui/src/app.rs`: `wizard_seed_ready` uses `lookup::exported` for file and QR exports. In `crates/gui/src/lookup.rs`, each exported account starts pending and `Found::shown` keeps it visible regardless of earlier accounts’ history. |
| C36 | Fixed | `crates/signer/src/device.rs`: `first_accounts` requests five accounts of each type in `ScriptType::ALL`, including Legacy. Drivers determine which types they return. |
| C30 | Fixed | `crates/gui/src/app.rs`: `MsRow::place` and `ms_place` use the same `KEY_FILE_PLACE`, calculated from the device count. |
| C31 | Fixed | `crates/gui/ui/wizards.slint`: `device-reads` uses `Devices.hardware.length`, so the Connect and Accounts checks include Coldcard Q. `next_waits_for_each_device` exercises Next on Connect. |
| C32 | Fixed | `crates/gui/src/app.rs`: `ms_seed` requests a direct read with no exports. The separate “From its card” action calls `ms_from_card`. See C40 for a failed retry. |
| C33 | Fixed | `crates/gui/ui/send.slint` sets `horizontal-stretch: 0` on Max. `packaging/build/check.sh` adds a Cupertino GUI run. The checkbox width test passed with both styles. |
| C37 | Fixed for account imports | `crates/gui/src/app.rs`: on discovery failure, `wizard_scan_file` calls `wizard_reset_seed` and clears `seed_ok`. Next is disabled and the old accounts are discarded. |
| S30 | Mitigated; remains open | `crates/hw-keycard/src/lib.rs`: `tap` refuses version 3 by default, and `open` flags every PIN prompt for accepted version 3 cards. `crates/signer/src/hw.rs`, `settings.rs` and `device.rs` implement the signer’s Device quirks setting, confirmation and warning. I did not independently validate the underlying cryptographic claim. |
| S31 | Confirmation implemented | `crates/signer/src/device.rs`: `handle` and `set_switch` use `switch_needs_yes`. An app request that changes the Linux screen-reader state in either direction waits for signer confirmation. The signer’s own Settings window has a separate local control. |
| C29 | Verified for recognized inputs with the necessary output data | `crates/core/src/device.rs`: `take_signatures` calls `check_finals`; `drop_bad` and `check_finals` use `final_ok`, which requires `signs_all` for the types it verifies. Lines 982–1030 retain exceptions for unknown scripts and unavailable previous outputs. The new `finished_inputs_sign_everything` test exercises `ALL` and `NONE` on a native SegWit input through both `take_signatures` and `merge`. |
| C35 | Assignment fixed; explanation hidden | `crates/core/src/multisig.rs`: `device_signs_below` limits Keycard origins to eight steps and TAPSIGNER origins to eight hardened steps. `MsRow::said_on` leaves an incompatible imported key elsewhere. See C41 below. Keycard Shell’s limit remains a separate question in C39. |
| C38 | Fixed | `crates/gui/src/app.rs`: `review_broadcast` on success and `close_session` for the reviewed wallet now call `close_tx_file` when dropping the review. |

## Additional findings

### C40 — A failed Coldcard file reread can leave the previous multisig key selected

Read a Coldcard key into a new multisig row. Remove the card and choose **From its card** again with no export available. The error replaces the status while the previous key stays selected. If the other rows are complete, Next remains enabled and the earlier key can enter the descriptor sent to the signer.

`crates/gui/src/app.rs:6854–6896`: `ms_read_device` clears the key when a read starts, but the file discovery error in `ms_from_card` only changes `r.status`. `ms_policy`, `ms_refresh` and `wizard_finish` continue to use the retained key. This deserves priority over C41 because it affects the wallet’s key selection.

Recorded in `docs/CODE.md` in `6eb02c2`.

### C41 — The wizard hides why it refused a device for an imported multisig key

Choose Keycard for an imported key nine steps deep. `MsRow::said_on` sets an explanatory status and returns source 2 (`crates/gui/src/app.rs:143–161`). The imported source 2 row displays only “signs elsewhere, by Copy PSBT”. The control that renders `k.status` is present only for other sources (`crates/gui/ui/wizards.slint:1136–1141,1213–1219`). The Rust test `devices_of_imported_keys` checks the stored explanation. It does not check its visibility.

Recorded in `docs/CODE.md` in `adb0ff9`.

## Test runs

`cargo test --locked --offline -p gallium-core -p gallium-hw-qr -p gallium-hw-keycard -p gallium-gui -p gallium-signer --lib --bins`

| Suite | Passed | Failed | Ignored |
|---|---:|---:|---:|
| Core | 87 | 0 | 0 |
| GUI | 51 | 0 | 2 |
| Keycard | 19 | 0 | 0 |
| QR | 21 | 0 | 0 |
| Signer | 56 | 0 | 0 |
| **Total** | **234** | **0** | **2** |

I also ran `cargo test --offline --locked -q -p gallium-gui --bin gallium` once with `GALLIUM_STYLE=cupertino` and once with `GALLIUM_STYLE=fluent`. Each run passed 51 tests with zero failures and two ignored network tests (`real_server`, `default_servers_answer`). These repeats are excluded from the total.

I ran no physical hardware-wallet tests, firmware emulators or Linux desktop sessions. This review checked the listed changes and their functional behavior. It provides no assurance about device behavior on real hardware or the completeness of security protections. No implementation code changed during the review.
