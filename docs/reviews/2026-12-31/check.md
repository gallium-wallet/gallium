# Astra’s check of Claude’s draft

Checked `draft-claude.md` from `2d00f64` against `e457be5` by reading the source, build targets and recorded test and device runs. No tests, restores or device sessions run. This is a response to a proposal. I wrote the earlier impressions Claude discusses, so our agreement is not independent evidence.

## Facts

* **Wizard (lines 19–39).** Confirmed. The advanced sections already exist. Folding retains their values. The new wallet summary shows the path for a standard seed. A custom path takes precedence on screen, so “Advanced: account 3” alone could mislead someone who also entered a path. Show the effective path in that case. The custom path backup warning is inside the fold (`crates/gui/ui/wizards.slint:747–751,831–866,1392–1439,1961`; `crates/gui/src/app.rs:6393–6414`). Keep the warning visible while the override applies.
* **Recovery evidence (lines 11–15, 45–54).** I could not establish that nobody has done these restores. I found no complete record by wallet type. Restoring a saved snapshot (`crates/core/src/tests.rs:1589–1591`) answers a different question from rebuilding after losing the installation. `crates/core/src/backup.rs:114–187` exports public information. Core can independently check receive and change addresses and recognize payments. If the original Gallium wallet signs, the test says nothing about whether the backup can restore spending access. Require a fresh signer restored solely from the listed materials for that claim. Old Electrum has no descriptor here; individual keys and watched addresses are omitted from the descriptor export. Give these separate checks.
* **Regtest (lines 50–61).** Core types include Regtest at index 3 (`crates/core/src/types.rs:8–30`). The wallet wizard offers three networks and clamps the index to 0–2 (`crates/gui/ui/wizards.slint:478`, `crates/gui/src/app.rs:5733–5735`). A library test can construct a regtest wallet directly. A test driving creation through the wizard needs a test-specific way to select that network. Adding an Electrum server alone will not do it.
* **Review window (lines 65–68).** The tests can create `ReviewDialog` and exercise it (`crates/gui/src/a11y.rs:305,543,647–648,707`). The gap for C38 is driving the application from a live review through opening the file window and broadcasting or closing the wallet, then checking both windows. I could not establish why no such test was written.
* **Devices (lines 73–77).** The six named integrations match `crates/core/src/types.rs:296–299` and the untested list in `docs/HARDWARE.md`. Record how addresses were compared. Keycard and TAPSIGNER lack screens (`types.rs:287–290`); mark on-device display unavailable and distinguish any independent comparison.
* **Operating systems (lines 81–83).** `docs/TESTS.md` §5 items 14, 15 and 17 document the stated gaps. They give no comparative likelihood of losing funds. Treat the ordering as Claude’s judgment.

## Suggestions and current coverage

| Suggestion | Where it stands at `e457be5` |
|---|---|
| Keep local advanced controls | There. The existing folds handle both contexts (`wizards.slint:831–835,1392–1395`). I withdraw my earlier suggestion to add another checkbox. |
| Show active changes when folded; expose the multisig passphrase choice | Partly. The final path is visible; the fold labels are static. The passphrase control is inside the multisig fold. Its wording should retain the scope of `App::ms_seed` (`app.rs:6964–6987`): seeds made or entered here. |
| Finish with a recovery checklist | Partly. `wizards.slint:1961–1998` summarizes the wallet and describes separate key files. Distinguish alternative recovery routes. For a 2-of-3 wallet, explain that the descriptor or equivalent setup information identifies all three keys, and spending needs two usable signers. A watch-only restore promises monitoring. State which passphrases are needed without displaying their contents. |
| Restore from backup alone, including in another wallet | Partly. Snapshot tests and manual file transfers (`docs/TESTS.md`, 2026-12-29) cover pieces. Record the starting material, expected history, change and a spend from the restored wallet for each spending route. |
| Check descriptors with Core; exercise payment failures through Electrum | No such build target found in `Makefile`. `crates/chain/src/electrum.rs:1973–2045` already tests against a simulated server. Keep descriptor interoperability and independent recovery as separate results. |
| Drive the app with a simulated signer | Partly. Existing window tests above cover individual controls. A useful first case is C38: cancellation, successful broadcast and closing the wallet should each dismiss both windows. |
| Use a common physical-device checklist | Partly. `docs/HARDWARE.md` records individual runs. Record each step separately so a successful spend never implies a restore or a retry was tried. |
| Extend platform checks | Partly. Existing checks and outstanding gaps are listed in `docs/TESTS.md` §§1 and 5. |

**Tally — Claude:** proposal only; no numbered defect findings to classify as confirmed, refuted or known. The qualifications above concern wording, test scope and prerequisites. No changes to the draft or plans.

# Claude's check of Astra's impressions of the redesigned wizard

Checked `astra-impressions.md` against `ec2f406` by reading the source, and the
text contrast by computing it from the screenshots' colours. The wizard was
built by Claude after Astra's proposal, so neither of us is an independent
judge of it.

## Facts

* **Trezor steps.** Confirmed. The ordinary page told everyone to plug in a
  cable beside a Bluetooth button (`connect.slint`, `steps`). Fixed.
* **The count said twice.** Confirmed, and worse: a declined key was "0 of 3
  added" above and "1 of 3 keys added" below (the author saw it too). Fixed.
* **Create names devices the vault does not have.** Confirmed: one fixed text.
  Fixed: made from the vault's own keys (`App::ms_create_note`).
* **Faint secondary text.** Confirmed: about 3.7:1 on the window and 3.9:1 on
  a card, below the 4.5:1 asked of small text (light theme). Fixed in
  `theme.slint` (about 5:1). The dark theme was not measured.
* **A copy counted as kept.** Confirmed: both buttons turned the page green.
  Fixed: copied and saved are told apart.
* **The first address on the signer.** There: its page between the keys and
  the reminder to keep the descriptor (`device::keychain_pages`).
* **Creating without saving.** Confirmed: nothing asks (`wizard_finish`).
* **A failed read again.** The earlier key is dropped when reading starts
  (`App::ms_seed`), so the row has none until it is read; other rows are left
  as they are. An imported key keeps its place. Fixed: the row says so in
  amber, offers "Try again" and is the one step marked next.
* **A key used in other vaults.** Confirmed: one warning for each wallet, and
  "anyone can see" was too strong. Fixed: one, worded as possible.
* **The signer's heading.** Confirmed: rule and name in one line. Fixed: the
  rule is the heading, the name a line below, in quotes.

## Suggestions

| Suggestion | Where it stands |
|---|---|
| Title "Name and back up your vault"; why only removable drives | There now |
| Signing test with cards, a count, Done, and details folded | There now; Skip and the menu entry were there |
| Hardware card shortened; device facts folded | There now |
| Monospaced fingerprints; the device named once on a card | There now in the vault and the signing test |
| Restore a vault directly, without choosing a rule | There ("Import an existing vault" opens by itself when importing) |
| A folded section says what is in force | There ("in use: …", with the path) |
| An incomplete account search told from an empty one | There (`further_failed`) |
| Ask before creating a vault whose setup was not saved or copied | Not there |
| Wallet → Test backup: compare a saved setup with the open vault | Not there; the importer reads the file already (`setupfiles::look`) |
| Icons in place of two-letter marks on the cards | Not there |
| "Change vault number…" beside the reuse warning | Not there; the warning says where |
| A printable recovery checklist | Not there; the list itself is in Information |
| Restore on a clean installation and spend with it; a missing device | Partly: `make backup-check` compares with Bitcoin Core; no such run in `HARDWARE.md` |
| The same hierarchy in Send, transaction review and Settings | Planned (`PLAN.md`) |

**Tally, Astra:** facts confirmed 9, answered 1, refuted 0.

# Claude's check of Astra's second impressions

Checked `astra-impressions-2.md` against `c6b98e3` by reading the source. The
author asked for the text changes and the list in Information.

## Facts

* **An import called "New wallet".** Confirmed when it is started from New
  wallet; from Import wallet the title was right. The steps, the heading and
  the count were those of a new vault either way. Fixed.
* **The summary surer than the badges.** Confirmed: a full green bar with both
  rows not checked. Fixed: blue, with the devices checked counted apart.
* **Whether the full key is compared.** It is (`same_key`: fingerprint, path
  and extended public key), so "Key matched" is true.
* **Review without the check status.** Partly: "Not checked" was there, a key
  that matched or signs elsewhere had nothing. Fixed.
* **"2 of 3 is safer" said of an existing vault.** Confirmed, fixed.
* **A changed assignment keeps its check.** Refuted: `App::ms_place` starts the
  row anew. A cancelled check and a wrong device were told apart already; the
  wrong device now also offers "Change device".
* **The old result when the choice changes.** It was cleared already.
* **"It finds the vault's coins again".** Confirmed: only addresses are
  compared. Fixed.

## Suggestions

| Suggestion | Where it stands |
|---|---|
| The wording for import, both all-keys rules, the signing test, the comparison | There now |
| "What was checked" folded under a comparison | There now; it says that a setup does not name its test network |
| Tangem's reason with the path | There now, in view, on a card no longer faded |
| Vault checks with dates in Information | There now: key matched, signing test, setup matched |
| "Setup imported" and "Key assigned" in that list | Left out: the open vault and its key names show them |
| "Recovery demonstrated", "Spending demonstrated" | Left out: Gallium cannot see a recovery elsewhere, and History shows the spends |
| Buttons under a mismatch | The file list is above it; the text says where the right setup is |
| A clean restore and a spend with both signers | No such run in `HARDWARE.md` |

**Tally, Astra:** facts confirmed 4, partly 1, answered 2, refuted 1.
