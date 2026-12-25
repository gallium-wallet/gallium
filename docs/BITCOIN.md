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
real device was used.

## Summary

| | What | Severity |
|---|---|---|
| `SECURITY.md` S17 | TAPSIGNER and Tangem sign with any sighash type the app asks for | high |
| `SECURITY.md` S18 | Change to any path of ours passes as change | medium |
| B1 | Multisig descriptors for one chain or one key are read as two chains | medium |
| B2 | Coldcard setup file without `Format` read as P2WSH | medium |
| B3 | Receive addresses past the gap limit, without a warning | medium |
| B4 | Signed but unsent payments use up change addresses | medium |
| B5 | A payment the server took but did not confirm is not recorded | medium |
| B6 | Accounts from number 5 on are not looked for | medium |
| B7 | Custom paths: script type guessed, hardening not checked | medium |
| B8 | Immature coinbase coins are spent | low |
| B9 | Transactions above the standard weight | low |
| B10 | Fee just under 1 sat/vB with 253 or more taproot inputs | low |
| B11 | Sweep fee is the server's, without a limit or warning | medium |
| B12 | A bad cosigner signature is finalized | medium |
| B13 | PSBT sighash type ignored; fields left after finalizing | low |
| B14 | A refused `bitcoin:` link can still be paid | medium |
| B15 | `+` in a `bitcoin:` link read as a space | low |
| B16 | BSMS records without their last lines accepted | low |
| B17 | Electrum's paths and keys | low |
| B18 | Multisig key account not raised for a new multisig | low |
| B19 | Addresses of future witness versions paid without a warning | low |
| B20 | Private keys of another network imported | low |

## Derivation paths

### B3 — Receive addresses past the gap limit, without a warning (medium)

- **Source**: `crates/gui/src/app.rs` (`App::recv_new`, `App::sweep_sign`);
  `crates/core/src/wallet.rs` (`Wallet::reveal`); `crates/gui/src/lookup.rs`.
- **Rule**: BIP44, "Address gap limit": wallet software should warn when
  the user is trying to exceed the gap limit (20) on an external chain.
- **Finding**: every request for a new address hands out the next one,
  with no count of the unused ones before it and no warning. Each attempt
  to sweep to a wallet reveals one more, also when it is then refused or
  fails. The gap limit appears only as a line in the wallet's
  information.
- **Consequence**: a payment to an address after 20 unused ones is seen by
  this wallet file, but not after restoring from the seed, in Gallium or
  elsewhere, until the gap limit is raised there.

### B4 — Signed but unsent payments use up change addresses (medium)

- **Source**: `crates/core/src/sign.rs` (`Wallet::finish_signed`);
  `crates/gui/src/app.rs` (`review_add`); `crates/core/src/builder.rs`
  (`MAX_CHANGE_OUTPUTS`).
- **Rule**: BIP44's gap limit of 20, which restoring wallets also use on
  the change chain.
- **Finding**: change addresses count as used once the payment is signed,
  not once it is sent. Measured: three signed payments with the change
  split in eight, none sent, put the next change at index 24. With one
  change output it takes 20 abandoned payments.
- **Consequence**: change sent there is not found when the seed is
  restored with a gap limit of 20. It holds only because people rarely
  abandon signed payments.

### B6 — Accounts from number 5 on are not looked for (medium)

- **Source**: `crates/signer/src/device.rs` (`LOOKUP_ACCOUNTS` = 5);
  `crates/gui/src/lookup.rs`.
- **Rule**: BIP44, "Account discovery": go on until an account without
  history.
- **Finding**: the signer sends accounts 0 to 4 of each type. When all
  five have history the search stops there and does not say so.
- **Consequence**: a restored wallet with more accounts shows too small a
  balance; the user must know to add the others.

### B7 — Custom paths: script type guessed, hardening not checked (medium)

- **Source**: `crates/gui/src/lookup.rs` (`path_type`);
  `crates/gui/src/app.rs` (`wizard_accounts`);
  `crates/signer/src/wallets.rs` (`parse_path`);
  `crates/core/src/wallet.rs` (`add_account_path`).
- **Rule**: BIP43/44/49/84/86 (the purpose names the script type, the
  first three steps are hardened); BIP32, "Implications".
- **Finding**: any path is taken. For a typed seed the type is guessed
  from the first number, and everything but 44, 49 and 86 (also 48, 45, or
  a path without a purpose) becomes native segwit. For a new seed the type
  is the one picked, whatever the purpose: taproot at `m/84'/…` is
  possible. The coin type and hardening are not checked. The wizard does
  warn that other wallets will not find a custom path's coins.
- **Consequence**: a restored legacy or taproot account at an unusual path
  shows an empty native segwit wallet. With an unhardened account step,
  the parent's extended public key and one exported private key give the
  parent's private key, and so all accounts below it.

### B17 — Electrum's paths and keys (low)

- **Source**: `crates/core/src/electrum.rs`; `crates/core/src/keys.rs`
  (`KeychainKind::ElectrumOld`); `crates/core/src/device.rs` (`old_step`).
- **Rule**: BIP39, BIP32, BIP44, BIP84, BIP174.
- **Finding**: for compatibility with Electrum, its standard seeds use
  `m/0/n` and `m/1/n` (legacy), its segwit seeds `m/0'/0/n` and
  `m/0'/1/n`, and its 1.x seeds keys that are not BIP32 at all, legacy and
  uncompressed. A new wallet can be made with the first two kinds. For 1.x
  seeds a PSBT's key origin is the master public key's fingerprint with
  `change/index`, and its key is written compressed, though the address
  uses the uncompressed one.
- **Consequence**: these seeds restore only in Electrum and wallets that
  know its seeds. A standard seed's account is the master key itself, with
  no hardened step: its extended public key and one exported private key
  give the whole wallet (B7).

### B18 — Multisig key account not raised for a new multisig (low)

- **Source**: `crates/gui/src/app.rs` (`ms_path`);
  `crates/gui/ui/wizards.slint` (`account`, 0 at first);
  `crates/core/src/multisig.rs` (`device_path`).
- **Rule**: BIP87, "Account": the wallet must increment the account before
  it sends a new key record to a coordinator. BIP48 has no such rule.
- **Finding**: the wizard starts every multisig at account 0. Tangem's
  keys are at the BIP87 path `m/87'/coin'/account'` (its cards derive five
  steps at most), all others at BIP48.
- **Consequence**: two multisigs of one Tangem card share its key unless
  the user changes the account, also across P2WSH and P2SH-P2WSH: linkable
  on the chain once spent. In a multisig with a Tangem key the cosigners'
  paths differ in form, so a restore needs the descriptor, not a
  convention.

## Loss of money

### B1 — Multisig descriptors for one chain or one key are read as two chains (medium)

- **Source**: `crates/core/src/multisig.rs` (`parse_key`);
  `crates/core/src/watch.rs` (`parse_key_expr`).
- **Rule**: BIP380 (without `/*` a key expression is that one key),
  BIP389 (`<0;1>` gives two chains).
- **Finding**: inside a multisig descriptor a key may end in `/<0;1>/*`,
  `/**`, `/0/*`, `/1/*` or nothing, and all are taken as `/<0;1>/*`, also
  when the keys differ in it. So `wsh(sortedmulti(2,[…]xpub,…))`, one
  fixed address, becomes a full wallet of other addresses, and a
  descriptor for change only gets a receive chain. For single keys `/0/*`
  and `/1/*` are widened in the same way; a key without a range is
  refused.
- **Consequence**: Gallium receives, or sends change, on addresses the
  wallet the descriptor came from does not watch. The keys can spend them,
  with the right derivation; for a descriptor without ranges the original
  coins are not shown at all.

### B2 — Coldcard setup file without `Format` read as P2WSH (medium)

- **Source**: `crates/core/src/multisig.rs` (`parse_setup_file`).
- **Rule**: [Coldcard's multisig documentation](https://coldcard.com/docs/multisig/):
  `Format` is optional and defaults to P2SH.
- **Finding**: without a `Format` line the file is taken as P2WSH; with
  `Format: P2SH` it is refused. The prefix of the keys (`Ypub`, `Zpub`),
  which names a script type too, is dropped without comparing.
- **Consequence**: a legacy multisig is imported as another wallet, with
  no balance and addresses its other cosigners do not watch.

### B5 — A payment the server took but did not confirm is not recorded (medium)

- **Source**: `crates/gui/src/app.rs` (`review_broadcast`,
  `sweep_signed`); `crates/chain/src/electrum.rs` and
  `crates/chain/src/multi.rs` (`broadcast`).
- **Rule**: none; a signed transaction that left the wallet can confirm at
  any time.
- **Finding**: the payment is recorded, and its coins taken as spent, only
  after the server answered with its id. No answer in 30 seconds, a lost
  connection or an error leaves "Broadcast failed" and the coins free.
  With several servers the next is then asked, and its "already known"
  error counts as a failure too.
- **Consequence**: the payment may still go through. A user who pays again
  before the wallet sees the first one pays twice if other coins are
  selected (with the same coins only one can confirm).

### B11 — Sweep fee is the server's, without a limit or warning (medium)

- **Source**: `crates/gui/src/app.rs` (`sweep_sign`);
  `crates/chain/src/electrum.rs` (`update_fees`);
  `crates/signer/src/device.rs` (`sign_held`).
- **Rule**: none.
- **Finding**: a sweep takes the server's "normal" estimate, held between
  1 and 10 000 sat/vB, without asking. No wallet policy applies to it, so
  neither the fee limits nor the fee warning do. The fee is shown in the
  app and on the signer's pages.
- **Consequence**: a wrong or dishonest server can make a sweep pay most
  of its coins in fees if the user does not read the fee.

### B14 — A refused `bitcoin:` link can still be paid (medium)

- **Source**: `crates/gui/src/app.rs` (`apply_payment_link`, `parse_addr`
  in `send_recipients`, `send_pay`); `crates/core/src/uri.rs` (`parse`).
- **Rule**: BIP21: a client that does not know a `req-` parameter MUST
  consider the whole URI invalid.
- **Finding**: `parse` refuses such a link (and one with a wrong amount or
  a parameter given twice) and the page shows the error, but the link
  stays in the field. Pay then cuts off `bitcoin:` and everything from `?`
  and pays the address, clearing the error. In a list of several
  recipients links are never parsed: their amounts and `req-` parameters
  are ignored without a word.
- **Consequence**: a payment that leaves out a condition its receiver
  declared required, or of an amount other than the link's.

## Scripts

### B19 — Addresses of future witness versions paid without a warning (low)

- **Source**: `crates/gui/src/app.rs` (`send_recipients`);
  `crates/core/src/builder.rs` (`Wallet::build`).
- **Rule**: BIP173 and BIP350 allow sending to them; under BIP141 a
  witness version without rules can be spent by anyone.
- **Finding**: such an address is taken like any other, and nothing says
  that its version has no rules yet.
- **Consequence**: coins sent there before a soft fork gives the version a
  meaning can be taken by anyone, a miner first.

## What barely holds

### B8 — Immature coinbase coins are spent (low)

- **Source**: `crates/core/src/builder.rs` (`Wallet::build`),
  `crates/core/src/sweep.rs` (`build`); the wallet's coins have no
  coinbase mark.
- **Rule**: consensus: a coinbase output needs 100 confirmations.
- **Finding**: measured: a coinbase output with one confirmation is
  selected, without a warning.
- **Consequence**: servers refuse the transaction until the coin is
  mature. This concerns only who mines to the wallet's address.

### B9 — Transactions above the standard weight (low)

- **Source**: `crates/core/src/builder.rs` (`Wallet::build`),
  `crates/core/src/bump.rs`, `crates/core/src/sweep.rs` (`build`).
- **Rule**: relay policy: at most 400 000 weight units.
- **Finding**: no size limit anywhere. Measured: Max with 1 600 native
  segwit coins gives 434 607 weight units, without a warning.
- **Consequence**: nodes refuse it. The user must work out for themselves
  to choose fewer coins; a sweep cannot be split.

### B10 — Fee just under 1 sat/vB with 253 or more taproot inputs (low)

- **Source**: `crates/core/src/types.rs` (`tx_overhead_vbytes`), used by
  `builder.rs`, `bump.rs` and `sweep.rs`.
- **Rule**: relay policy: nodes with a minimum of 1 sat/vB refuse less.
- **Finding**: the size estimate counts one byte each for the number of
  inputs and outputs; from 253 on it takes three. Taproot's input size is
  exact, so nothing makes up for it. Measured at 1 sat/vB: 252 inputs pay
  14 544 sat for 14 544 vB, 253 pay 14 601 sat for 14 603 vB.
- **Consequence**: such a transaction is 2 sat short at the lowest rate
  only. Other input types are estimated with room to spare.

## BIPs

### B12 — A bad cosigner signature is finalized (medium)

- **Source**: `crates/core/src/device.rs` (`finalize_input`);
  `crates/gui/src/app.rs` (`review_add`).
- **Rule**: BIP174: the finalizer decides whether an input has enough data
  to pass validation, and must not finalize one with a signature of
  another sighash type than the PSBT names.
- **Finding**: signatures from a pasted PSBT are combined and finalized
  without verifying them or their sighash type. The first `m` in key order
  are taken and all partial signatures cleared. Signatures from a device
  connected to the signer are verified (`gallium_hw::check_signatures`).
- **Consequence**: one invalid signature gives a transaction shown as
  signed, which nodes refuse, and the good signatures are gone from that
  review: signing starts again.

### B13 — PSBT sighash type ignored; fields left after finalizing (low)

- **Source**: `crates/core/src/device.rs` (`sign`, `sign_input`,
  `finalize_input`).
- **Rule**: BIP174: a signer that cannot sign with the type named must not
  give a signature; after finalizing, everything but the UTXO and unknown
  fields should be cleared.
- **Finding**: keys on the signer always sign `ALL` (taproot: `DEFAULT`),
  whatever type the PSBT asks for: the safe choice, but not the BIP's. A
  finalized input keeps its scripts, key origins and, for taproot, its
  signature.
- **Consequence**: a strict finalizer elsewhere may refuse the signature;
  a finalized PSBT handed on still shows the keys' paths. The cards do the
  opposite and obey the type: `SECURITY.md` S17.

### B15 — `+` in a `bitcoin:` link read as a space (low)

- **Source**: `crates/core/src/uri.rs` (`percent_decode`).
- **Rule**: BIP21 with RFC 3986: only `%XX` is encoding.
- **Finding**: `+` becomes a space, as in web forms.
- **Consequence**: a label such as "A+B" reads "A B". Addresses are not
  affected.

### B16 — BSMS records without their last lines accepted (low)

- **Source**: `crates/core/src/multisig.rs` (`parse_bsms`).
- **Rule**: BIP129: a descriptor record has four lines, and the signer
  verifies the path restrictions and the first address.
- **Finding**: both are checked when present; a record that ends after the
  descriptor, or after the restrictions, is taken as well.
- **Consequence**: a cut or altered record loses the check that shows it.

### B20 — Private keys of another network imported (low)

- **Source**: `crates/core/src/wallet.rs` (`import_wif`).
- **Rule**: the WIF version byte names the network (0x80 mainnet, 0xEF
  test networks).
- **Finding**: the key's network is replaced by the wallet's, without a
  word: a testnet key goes into a mainnet wallet.
- **Consequence**: no loss by itself: a key made for tests can end up
  receiving real coins.

## Checked and found to follow the rules

Read in the code, not a statement about any device:

- **Paths**: BIP44, 49, 84 and 86 for standard accounts, BIP48 for
  multisig keys, with coin type 0 on mainnet and 1 elsewhere
  (`gallium_hw::account_path`, `core::multisig::bip48_path`).
- **Scripts**: Gallium makes only P2PKH, P2SH-P2WPKH, P2WPKH, P2TR (key
  path, BIP86 tweak) and sorted (BIP67) P2WSH and P2SH-P2WSH multisig of 2
  to 15 keys. No bare or legacy P2SH multisig, no `OP_RETURN`, no taproot
  scripts. Uncompressed keys are refused for segwit.
- **Signatures** with keys on the signer: `ALL` or `DEFAULT` only,
  multisig signatures in script order with the empty first element.
- **Amounts**: outside taproot every input needs its whole parent
  transaction, whose id is checked (`core::device::prevout`), so a false
  amount cannot hide a fee. Dust limits are Bitcoin Core's
  (`minimal_non_dust`).
- **Replacement**: BIP125 signalling, and a replacement pays more in rate
  and in total (`core::bump`), but for the edge in B10.
- **Lock time**: the current height, against fee sniping. On mainnet that
  is the end of the checked header chain, so a server cannot push it into
  the future; on test networks it is the server's word.
- **Formats**: descriptor checksums, SLIP-132 prefixes, SLIP-39 shares,
  BIP137 message headers.
