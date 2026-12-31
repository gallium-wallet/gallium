# Gallium v1.1.2 → v1.2.0: functional review by Astra

Compared `8d4d96717c22` with `2a542ff53149`. References below are to v1.2.0. I checked the findings against the source, including unchanged callers and callees. I used no prior reports or documentation as evidence.

**Scope:** Partial static review. I examined wallet creation, account discovery, hardware driver integration, QR and removable-drive transfers, transaction review, and parts of the launcher, packaging and UI changes. I did not review every changed line or conduct a security vulnerability audit. I ran no tests, emulators or hardware sessions. The examples below are code traces. The impact labels describe functional consequences. No fixes were made.

## 1. Coldcard exports can leave the account list empty — high impact

Give the wizard a Generic JSON export for account 1 alone, with both Native SegWit and Nested SegWit. The signer reports two accounts. Gallium queries neither, displays neither and selects neither, even if they hold coins. The same gap occurs for later accounts separated from account 0 by a missing or unused predecessor of the same type.

* `crates/hw-qr/src/ur.rs:332–337,652–734` accepts nonzero account numbers through both Generic JSON routes. `crates/signer/src/device.rs:5824–5839,5942–5948,5968–5981` returns the keys. `crates/signer/src/wallets.rs:985–996` preserves their numbers.
* `crates/gui/src/app.rs:6038–6051` passes the export to ordinary discovery. In `crates/gui/src/lookup.rs:94–110,434–474`, only account 0 starts pending. Further rounds follow a used account to its immediate successor. With only account 1 the first round is empty. `default_ticks` (306–314) selects neither entry, and `shown` and `rows` (59–61, 517–522) hide both.
* `crates/gui/src/app.rs:6227–6255` suppresses further reads for QR and returns instructions for files. Neither route makes the skipped accounts selectable. The effect is missing wallet history and balances in this import flow. The keys and coins remain unchanged.

## 2. A Coldcard file can create a Taproot account the USB driver refuses to sign for — high impact, conditional

The condition is a matching Generic JSON file with a valid `bip84` section and a valid `bip86` account 0. A user can select the Taproot account, create the wallet and derive receive addresses. Gallium's Coldcard USB driver rejects spending inputs from that account before sending the transaction to the device.

* `crates/gui/src/setupfiles.rs:144–189` recognizes the fingerprint and `bip84`. `crates/hw-qr/src/ur.rs:652–697,706–734` also emits `bip86` as `P2tr`. `crates/signer/src/device.rs:5824–5839` passes these accounts through. `crates/gui/src/lookup.rs:59–61` shows account 0 regardless of history.
* `crates/signer/src/wallets.rs:808–837` assigns the device ID and adds each selected account with its script type and origin. `crates/core/src/builder.rs:535–554` places the origin in `tap_key_origins` for a Taproot input.
* `crates/hw-coldcard/src/lib.rs:123–138,361–372,554–578` excludes Taproot during USB discovery and rejects a spend with a matching Taproot fingerprint. The driver also declines address display for this type (584–600).

This establishes an inconsistency between the accepted file format and Gallium's USB signing path. I did not establish which firmware versions emit such files or whether another signing route can spend those coins.

## 3. An imported multisig can assign Keycard a key beyond its signing depth — high impact, conditional

Import a multisig descriptor with a nine-step origin for one extended public key. Assign that key to Keycard and skip the optional device check. The wizard can count it as a hardware key. Each receive or change address needs eleven steps, and the driver permits ten. A wallet that needs this signature cannot reach its threshold using that assignment.

* `crates/gui/ui/wizards.slint:1123–1132` offers Keycard in both lists. `crates/gui/src/app.rs:114–134,6486–6537,7219–7251` accepts the imported key as unread and counts the device. The path-specific exclusion covers Tangem only.
* `crates/core/src/multisig.rs:197–248,340–367` accepts the origin and extends it by change and index. `crates/signer/src/device.rs:2941–2964` checks that the device is enabled and has a driver. Its signing test here covers locally held seeds.
* Reading the key explicitly would reject it (`crates/hw-keycard/src/lib.rs:430–441`). Signing uses the full input path (`jobs`, `sign_psbt`, `sign_multisig` in that file); `crates/hw-keycard/src/card.rs:37,320–327,626–633` rejects it before the card is asked.

This concerns imported keys with unusually deep origins. The standard four-step BIP48 origin fits.

## 4. Legacy accounts are missing from Keycard NFC and Coldcard USB discovery — medium impact

The wizard lists Legacy for both devices (`crates/gui/ui/wizards.slint:398–408`). A user restoring a wallet with only Legacy history can finish discovery without seeing that history.

`crates/signer/src/device.rs:5784–5805` requests Native SegWit, Nested SegWit and Taproot. Both new drivers iterate only the requested types, although both accept `P2pkh` (`crates/hw-keycard/src/lib.rs:355–384`, `crates/hw-coldcard/src/lib.rs:123–138,554–578`). `crates/gui/src/lookup.rs:124–145` generates subsequent requests from types already returned. Asking for five more accounts cannot introduce Legacy. Coldcard's JSON route separately reads `bip44`.

## 5. A failed Coldcard file reread leaves the previous wallet selected — medium impact

Read wallet A successfully. On the same Connect page, remove its card and choose **Read its file from a memory card** again with no recognized export present. The error replaces the fingerprint on screen, but Next still leads to A's accounts. The same happens when discovery rejects exports from multiple wallets.

`crates/gui/src/app.rs:5999–6019` stores the previous signer handle and sets `seed_ok`. On discovery failure, `wizard_scan_file` (5812–5821) changes only the status. The reset at 5694–5709 and clearing of `seed_ok` at 5794–5799 occur on the successful discovery branch. `crates/gui/ui/wizards.slint:751–761,1826–1849,2161–2171` permits the retry and still enables Next. `wizard_finish` (`app.rs:7371–7393`) uses the retained handle. The signer still presents the original wallet fingerprint and addresses before creation (`crates/signer/src/device.rs:3378–3398`).

## 6. Coldcard Q can advance without a scan or selected accounts — low impact

Choose Coldcard Q, press Next on Connect without scanning, then Next on Accounts. Finish reports that the signer has nothing. After a scan the same omission permits advancing during lookup or after clearing every selection.

`crates/gui/ui/wizards.slint:490–491,725–730,751–762,1851–1867,2161–2171` numbers Coldcard Q as 10 but applies both readiness checks only to devices 1 through 9. The separate busy check still blocks Next while the signer is reading. `crates/gui/src/app.rs:7356–7388` rejects a missing signer handle; `crates/signer/src/wallets.rs:813–817` rejects an empty account list. These checks prevent creation of an empty device wallet through this path.

## 7. An imported multisig's local key file displays as Coldcard Q — low impact

Choose **Key file here** for an imported key. After the row refreshes, the location selector points to **Coldcard Q (QR)**. The underlying row remains a key file.

`crates/gui/src/app.rs:6486–6537` decodes place 12 as key-file source 4 and place 11 as hardware index 9, Coldcard Q (`MS_DEVICES`, 184–195). `ms_refresh` (7143–7154) encodes source 4 as 11. `crates/gui/ui/wizards.slint:1123–1132` shifts both positions together when Tangem is absent, so both lists have the same error. At creation `app.rs:7314–7335` builds the hardware map from source 3 only.

## 8. The transaction file window can outlive its review — low impact

Open **Save to a drive…** for a signed transaction, leave that window open and broadcast successfully from the review. The file window can still offer Save with a drive selected. Clicking it does nothing. Closing the wallet while reviewing also drops the review without closing the file window.

`crates/gui/ui/dialogs.slint:506–512,551–555,582–600` exposes the separate controls. `crates/gui/src/app.rs:4026–4050` shows and retains the window. The success branch at 4423–4452 and `close_session` at 2543–2548 clear `review` without calling `close_tx_file`. `tx_file_save` and `tx_file_read` (4064–4068, 4087–4091) then return immediately. Ordinary review cancellation explicitly closes the file window (3505–3508).

------

## Follow-up: S29, S30 and S31 in `docs/SECURITY.md`

I checked these entries against commit `85ebc6c`. The cited implementation files were unchanged from v1.2.0. This was a static check of implementation behavior. I did not independently assess the attack scenarios or severity ratings.

### S29 — Coldcard export provenance: behavior confirmed

`crates/signer/src/device.rs:1369–1377` routes account requests according to whether `exports` is empty. For a file import, `export_accounts` (5824–5836) passes the parsed accounts to `device_read` (5958–5985). The result page (7092–7102) says “Read N accounts from Coldcard [fingerprint]” without mentioning the file. The multisig key result (5855) explicitly says “from its file”. During wallet creation, `create_from_seed` (3378–3398) asks the user to compare each account’s first address with the device.

### S30 — Keycard genuineness check: partially verified

`crates/hw-keycard/src/card.rs:226–230,364–373` requires applet version 3.1 or later and calls `Card::genuine` during initialization. `crates/hw-keycard/src/lib.rs:305–328` requests the PIN after initialization succeeds and checks the wallet fingerprint after PIN acceptance when an expected fingerprint is supplied.

For Gallium, the relevant 3.x versions start at **3.1**. I did not verify the proposed impersonation attack or the claimed difference in protection between 3.x and 4.x.

### S31 — Linux screen-reader switch: behavior confirmed, with a qualification

`crates/signer/src/hw.rs:192–199,275–300` exposes the switch only on Linux and saves changes. For requests from the app, `crates/signer/src/device.rs:3964–4019` turns the switch off immediately and asks for confirmation before turning it back on. At the next signer startup, `crates/signer/src/main.rs:981–982` reads the saved setting before `crates/harden/src/lib.rs:238–244` applies the Linux desktop-service restrictions.

The requirement to confirm with ✓ applies specifically to **requests from the app**. The signer’s own Settings window calls `hw::set_on` directly (`crates/signer/src/settings.rs:204–211`). This separate route still requires the user to operate the signer’s interface.
