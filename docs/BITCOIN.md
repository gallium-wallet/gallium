# Gallium — Bitcoin rules

**Rule for this file: where the code departs from Bitcoin's rules or
standards (consensus, relay policy, BIPs and SLIPs), uses a path or
script other wallets do not, can cost the user coins, or only just holds.
Each entry is checked against the code (cite the file and function) and
the standard it names. Numbered `B<n>` (numbers are never reused),
grouped by area; each gives Source, Rule, Finding and Consequence, and no
remediation (fixes are the author's ideas, in `IDEAS.md`). An entry stays
until the code changes it; then remove it in that commit.** What a
compromised app can do is in `SECURITY.md`, fragile code in `CODE.md`;
here they are only linked.

Severity: **high** coins can be lost for good; **medium** coins or a
payment get stuck, are not found, or go out twice, under a stated
condition; **low** a departure with no loss of coins by itself.

First audit: 2026-12-25, by Claude, of the code at 7a63f90. "Measured"
means run in a throwaway test on that day; everything else was read. No
real device was used. It had 22 findings: B1 to B20, and S17 and S18 in
`SECURITY.md`. Version 1.0.6 fixes 19 of them; B18 and S18 are narrowed,
and B17 (Electrum's own paths) was dropped by the author. S18 (how far
along change goes) is no longer counted as an issue: what is left of it is
part of what the design accepts (`ARCHITECTURE.md`, "What the trust model
accepts").

Keys, transactions, PSBTs, signature hashes and signatures are handled by
[rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin) (`bitcoin`
0.32) with libsecp256k1, Bitcoin Core's signature library. What is
Gallium's own on top of it (descriptors, coin selection, fees, change,
imports) is what most findings are about.

## Summary

| | What | Severity |
|---|---|---|
| B18 | Multisig key account not raised for a new multisig | low |
| B19 | A Coldcard export's Taproot account can receive, not be spent | medium |

## Derivation paths

### B18 — Multisig key account not raised for a new multisig (low)

- **Source**: `crates/gui/src/app.rs` (`ms_path`, `ms_shared_keys`);
  `crates/gui/ui/wizards.slint` (`account`, 0 at first);
  `crates/core/src/multisig.rs` (`device_path`).
- **Rule**: BIP87, "Account": the wallet must increment the account before
  it sends a new key record to a coordinator. BIP48 has no such rule.
- **Finding**: the wizard starts every multisig at account 0 ("Vault
  number"). It warns when a key is also in another multisig that is open
  at the time; one that is closed is not known to it. Tangem's keys are at
  the BIP87 path `m/87'/coin'/account'` (its cards derive five steps at
  most), all others at BIP48.
- **Consequence**: two multisigs of one Tangem card share its key unless
  the user changes the number, also across P2WSH and P2SH-P2WSH: linkable
  on the chain once spent. In a multisig with a Tangem key the cosigners'
  paths differ in form, so a restore needs the descriptor, not a
  convention.

## Scripts and signing

### B19 — A Coldcard export's Taproot account can receive, not be spent (medium)

- **Source**: `crates/hw-qr/src/ur.rs` (`coldcard_json`, `accounts`,
  `export_accounts`); `crates/signer/src/device.rs` (`export_accounts`,
  `qr_accounts`); `crates/hw-coldcard/src/lib.rs` (`format`, `sign`).
- **Rule**: a wallet hands out an address only for coins it can spend
  again (BIP86 for the path; no rule covers the device).
- **Finding**: the Generic JSON's `bip86` section becomes a Taproot
  account like the others, from a memory card or by QR code, and can be
  ticked in the wizard. Gallium's Coldcard driver leaves Taproot out when
  it reads by cable and refuses to sign it, saying the firmware does not
  spend from it (as the wizard does). Not established: which firmware
  writes `bip86` into the file. Found by Astra, checked against the code.
- **Consequence**: coins received by such an account cannot be spent with
  that Coldcard by Gallium; if its firmware refuses them too, only the
  seed restored elsewhere spends them.

## Checked and found to follow the rules

Read in the code, not a statement about any device:

- **Paths**: BIP44, 49, 84 and 86 for standard accounts, BIP48 for
  multisig keys, with coin type 0 on mainnet and 1 elsewhere
  (`gallium_hw::account_path`, `core::multisig::bip48_path`).
- **Scripts**: Gallium makes only P2PKH, P2SH-P2WPKH, P2WPKH, P2TR (key
  path, BIP86 tweak) and sorted (BIP67) P2WSH and P2SH-P2WSH multisig of 2
  to 15 keys. No bare or legacy P2SH multisig, no `OP_RETURN`, no taproot
  scripts. Uncompressed keys are refused for segwit.
- **Signatures**: `ALL` (taproot: `DEFAULT` or `ALL`) only; a PSBT asking
  for another sighash type is refused, as BIP174 has it
  (`core::device::check_sighash`), and so is such a partial or taproot
  key-path signature from a device (`core::device::check_signatures`).
  Signatures from elsewhere are verified before they are combined or
  finalized, and left out if they do not verify (`core::device::merge`).
  The sighash type of an already final script is not looked at (`CODE.md`
  C29). Multisig signatures in script order with the empty first element.
- **Amounts**: outside taproot every input needs its whole parent
  transaction, whose id is checked (`core::device::prevout`), so a false
  amount cannot hide a fee. Dust limits are Bitcoin Core's
  (`minimal_non_dust`).
- **Replacement**: BIP125 signalling, and a replacement pays more in rate
  and in total (`core::bump`).
- **Lock time**: the current height, against fee sniping. On mainnet that
  is the end of the checked header chain, so a server cannot push it into
  the future; on test networks it is the server's word.
- **Formats**: descriptor checksums, SLIP-132 prefixes, SLIP-39 shares,
  BIP137 message headers.
- **Mined coins**: spent from their 100th confirmation on
  (`core::types::mature`).
- **Size**: no transaction above the 400 000 weight units nodes pass on
  (`core::types::MAX_STANDARD_VBYTES`).
- **PSBT**: a finalized input keeps its UTXO, its final script and witness
  and unknown fields only, as BIP174 has it (`core::device::clear_final`).
