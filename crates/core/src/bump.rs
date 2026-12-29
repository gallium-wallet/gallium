//! Fee bumping. A transaction of ours that waits too long can be replaced
//! by one paying a higher fee (RBF, BIP 125), or cancelled: replaced by one
//! paying everything back to ourselves. Any unconfirmed transaction with an
//! output of ours can be sped up by a child spending that output with a fee
//! high enough for both (CPFP).
//!
//! Every result is an ordinary [`Draft`]: reviewed, signed on the signer and
//! broadcast like any other spend.

use std::collections::HashSet;

use bitcoin::{ScriptBuf, Txid};

use crate::builder::{Assembly, BuildError, Draft, PlannedOutput, SendPolicy, split_change};
use crate::types::{mature, output_vbytes, tx_overhead_vbytes};
use crate::wallet::{AddrId, Utxo, Wallet};

/// What can be done to speed up an unconfirmed transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BumpOptions {
    /// Every input is ours: it can be replaced (fee bump or cancel).
    pub replace: bool,
    /// It has an unspent output of ours a child can spend.
    pub cpfp: bool,
}

/// How to replace a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replace {
    /// Same payments, higher fee.
    SpeedUp,
    /// No payments: everything back to an address of ours, higher fee.
    Cancel,
}

/// Minimum relay fee rate (sat/vB): what every node asks of the extra fee
/// a replacement pays (BIP 125 rule 4), and of any transaction.
const INCREMENTAL_RATE: f64 = 1.0;

/// An unconfirmed transaction about to be replaced: its inputs (all ours),
/// and what it and its descendants pay.
struct Original {
    txid: Txid,
    inputs: Vec<Utxo>,
    fee: u64,
    vsize: f64,
    /// Fees of the wallet transactions that spend its outputs, which the
    /// replacement removes from the mempool too and must outbid.
    descendants_fee: u64,
    descendants: usize,
    /// Outputs and their descendants' outputs: gone after the replacement.
    doomed: HashSet<Txid>,
    signals_rbf: bool,
}

impl Wallet {
    /// What can be done to speed up `txid` (nothing once it is confirmed or
    /// has lost a double spend).
    pub fn bump_options(&self, txid: &Txid) -> BumpOptions {
        let Some(t) = self.txs.get(txid) else {
            return BumpOptions::default();
        };
        if t.status.height().is_some() || t.conflicted {
            return BumpOptions::default();
        }
        let replace = !t.tx.input.is_empty()
            && t.tx.input.iter().all(|i| {
                self.outputs
                    .get(&i.previous_output)
                    .is_some_and(|&(addr, _)| self.can_build(addr))
            });
        let cpfp = self
            .utxos
            .values()
            .any(|u| u.outpoint.txid == *txid && !u.frozen && self.can_spend(u.addr));
        BumpOptions { replace, cpfp }
    }

    /// The lowest fee rate a replacement of `txid` may pay: above the
    /// original's (BIP 125 rule 6), rounded up to a tenth.
    pub fn min_replace_rate(&self, txid: &Txid) -> Option<f64> {
        let o = self.original(txid).ok()?;
        Some(((o.fee as f64 / o.vsize + INCREMENTAL_RATE) * 10.0).ceil() / 10.0)
    }

    /// The fee rate `txid` pays on its own, if its fee is known.
    pub fn tx_fee_rate(&self, txid: &Txid) -> Option<f64> {
        let s = self.summary(txid)?;
        Some(s.fee? as f64 / s.vsize as f64)
    }

    fn original(&self, txid: &Txid) -> Result<Original, BuildError> {
        let t = self.txs.get(txid).ok_or(BuildError::UnknownTx)?;
        if t.status.height().is_some() {
            return Err(BuildError::AlreadyConfirmed);
        }
        if t.conflicted {
            return Err(BuildError::Replaced);
        }
        let mut inputs = Vec::new();
        for i in &t.tx.input {
            let op = i.previous_output;
            let (addr, _) = *self.outputs.get(&op).ok_or(BuildError::NotOurInput(op))?;
            if !self.can_build(addr) {
                return Err(BuildError::Watched(op));
            }
            let parent = &self.txs[&op.txid];
            inputs.push(Utxo {
                outpoint: op,
                txout: parent.tx.output[op.vout as usize].clone(),
                addr,
                compartment: self.coin_compartment(&op, addr),
                height: parent.status.height(),
                frozen: false,
                external: false,
                coinbase: parent.tx.is_coinbase(),
            });
        }
        if inputs.is_empty() {
            return Err(BuildError::NoCoins);
        }
        let fee = self
            .summary(txid)
            .and_then(|s| s.fee)
            .ok_or(BuildError::UnknownTx)?;

        // Wallet transactions spending its outputs, and theirs, and so on.
        let mut doomed: HashSet<Txid> = HashSet::from([*txid]);
        loop {
            let more: Vec<Txid> = self
                .txs
                .values()
                .filter(|d| !d.conflicted && !doomed.contains(&d.txid))
                .filter(|d| {
                    d.tx.input
                        .iter()
                        .any(|i| doomed.contains(&i.previous_output.txid))
                })
                .map(|d| d.txid)
                .collect();
            if more.is_empty() {
                break;
            }
            doomed.extend(more);
        }
        let descendants_fee = doomed
            .iter()
            .filter(|d| *d != txid)
            .map(|d| self.summary(d).and_then(|s| s.fee).unwrap_or(0))
            .fold(0u64, u64::saturating_add);
        Ok(Original {
            txid: *txid,
            inputs,
            fee,
            vsize: t.tx.vsize() as f64,
            descendants_fee,
            descendants: doomed.len() - 1,
            doomed,
            signals_rbf: t.tx.is_explicitly_rbf(),
        })
    }

    /// Whether an output of the original is change to take the new fee
    /// from: an address of ours on a change chain, or (wallets without
    /// HD accounts) back to one of its own input addresses.
    fn is_change_output(&self, spk: &ScriptBuf, inputs: &[Utxo]) -> Option<AddrId> {
        let a = self.addr_by_spk(spk)?;
        (a.is_change() || inputs.iter().any(|u| u.addr == a.id)).then_some(a.id)
    }

    /// Replaces our unconfirmed transaction `txid` with one paying `fee_rate`
    /// (sat/vB). [`Replace::SpeedUp`] keeps every payment and takes the extra
    /// fee from the change, adding confirmed coins of the same compartment
    /// when the change is not enough. [`Replace::Cancel`] pays everything,
    /// less the fee, back to an address of ours.
    pub fn replace(
        &self,
        txid: &Txid,
        mode: Replace,
        fee_rate: f64,
        policy: SendPolicy,
    ) -> Result<Draft, BuildError> {
        if fee_rate < INCREMENTAL_RATE {
            return Err(BuildError::FeeRate);
        }
        let o = self.original(txid)?;
        let old_rate = o.fee as f64 / o.vsize;
        if fee_rate <= old_rate {
            return Err(BuildError::ReplacementRate(
                self.min_replace_rate(txid).unwrap_or(old_rate + 1.0),
            ));
        }
        let t = &self.txs[txid];

        let mut warnings = Vec::new();
        if !o.signals_rbf {
            warnings.push(
                "The original did not signal RBF. Most nodes (Bitcoin Core 28 and later) accept the replacement anyway; some may not."
                    .into(),
            );
        }
        if o.descendants > 0 {
            warnings.push(format!(
                "{} later transaction{} spending its outputs will be dropped with it and must be sent again.",
                o.descendants,
                if o.descendants == 1 { "" } else { "s" }
            ));
        }

        // Payments kept (none when cancelling) and change slots (address,
        // script) the fee may come out of.
        let mut payments: Vec<PlannedOutput> = Vec::new();
        let mut slots: Vec<(AddrId, ScriptBuf)> = Vec::new();
        for out in &t.tx.output {
            match self.is_change_output(&out.script_pubkey, &o.inputs) {
                Some(addr) => slots.push((addr, out.script_pubkey.clone())),
                None if mode == Replace::SpeedUp => payments.push(PlannedOutput {
                    spk: out.script_pubkey.clone(),
                    amount: out.value.to_sat(),
                    change: None,
                }),
                None => {}
            }
        }
        if mode == Replace::Cancel {
            // Everything goes to one address of ours: the original's first
            // change address, or a fresh one.
            slots.truncate(1);
            if slots.is_empty() {
                slots.push(self.new_change_slot(&o.inputs[0], &mut warnings));
            }
        }

        // The change keeps the compartment its address already has.
        let compartment = slots
            .first()
            .map(|(addr, _)| self.addrs[*addr].compartment)
            .unwrap_or(o.inputs[0].compartment);
        let mut inputs = o.inputs.clone();
        // Further coins: confirmed (BIP 125 rule 2), from the compartments
        // the original already spends (no new links), not created by what
        // is being replaced. Largest first.
        let mut extra: Vec<&Utxo> = self
            .utxos
            .values()
            .filter(|u| !u.frozen && u.height.is_some())
            .filter(|u| mature(u.coinbase, u.height, self.tip.0))
            .filter(|u| o.inputs.iter().any(|i| i.compartment == u.compartment))
            .filter(|u| self.can_spend(u.addr) && !o.doomed.contains(&u.outpoint.txid))
            .collect();
        extra.sort_by_key(|u| std::cmp::Reverse(u.txout.value));
        let mut extra = extra.into_iter();

        let pay_total: u64 = payments.iter().map(|p| p.amount).sum();
        let pay_vb: f64 = payments.iter().map(|p| output_vbytes(&p.spk)).sum();
        loop {
            let segwit = inputs
                .iter()
                .any(|u| self.addrs[u.addr].script_type.is_segwit());
            let in_vb: f64 = inputs.iter().map(|u| self.input_vbytes(u.addr)).sum();
            let in_total: u64 = inputs
                .iter()
                .map(|u| u.txout.value.to_sat())
                .fold(0, u64::saturating_add);
            let vsize_of = |k: usize| {
                tx_overhead_vbytes(segwit, inputs.len(), payments.len() + k)
                    + in_vb
                    + pay_vb
                    + slots
                        .iter()
                        .take(k)
                        .map(|(_, s)| output_vbytes(s))
                        .sum::<f64>()
            };
            // BIP 125: a higher rate than the original, and enough extra
            // fee to pay for relaying the replacement itself.
            let fee_for = |vb: f64| -> u64 {
                let wanted = (vb * fee_rate).ceil() as u64;
                let floor = o.fee + o.descendants_fee + (vb * INCREMENTAL_RATE).ceil() as u64;
                wanted.max(floor)
            };
            let dust = slots
                .first()
                .map(|(_, s)| s.minimal_non_dust().to_sat())
                .unwrap_or(0);
            // The most change outputs that each stay above the dust limit.
            let fits = (1..=slots.len()).rev().find_map(|k| {
                let vb = vsize_of(k);
                let fee = fee_for(vb);
                let change = in_total.checked_sub(pay_total + fee)?;
                (change >= dust * k as u64).then_some((k, fee, change, vb))
            });
            if let Some((k, fee, change, vb)) = fits {
                let mut outputs = payments.clone();
                for ((addr, spk), amount) in slots.iter().zip(split_change(change, k, dust)) {
                    outputs.push(PlannedOutput {
                        spk: spk.clone(),
                        amount,
                        change: Some(*addr),
                    });
                }
                return self.finish_replacement(
                    &o,
                    compartment,
                    inputs,
                    outputs,
                    fee,
                    vb,
                    fee_rate,
                    policy,
                    warnings,
                );
            }
            // No change left: whatever remains above the payments is fee.
            if mode == Replace::SpeedUp {
                let vb = vsize_of(0);
                let fee = fee_for(vb);
                if let Some(rest) = in_total.checked_sub(pay_total + fee) {
                    if rest > 0 {
                        warnings.push(format!(
                            "Change would be dust: {rest} sat is added to the fee."
                        ));
                    }
                    return self.finish_replacement(
                        &o,
                        compartment,
                        inputs,
                        payments.clone(),
                        fee + rest,
                        vb,
                        fee_rate,
                        policy,
                        warnings,
                    );
                }
            }
            match extra.next() {
                Some(u) => {
                    inputs.push(u.clone());
                    if slots.is_empty() {
                        slots.push(self.new_change_slot(u, &mut warnings));
                    }
                }
                None => {
                    let vb = vsize_of(slots.len().min(1));
                    return Err(BuildError::Insufficient {
                        needed: pay_total + fee_for(vb) + dust,
                        available: in_total,
                    });
                }
            }
        }
    }

    /// A change address for a replacement that needs one: a fresh one of
    /// `coin`'s account, else `coin`'s own address (with a warning).
    fn new_change_slot(&self, coin: &Utxo, warnings: &mut Vec<String>) -> (AddrId, ScriptBuf) {
        let id = self.change_keychain(coin).and_then(|kc| {
            self.peek_change(kc, 1, coin.compartment, warnings)
                .first()
                .copied()
        });
        match id {
            Some(id) => (id, self.addrs[id].spk.clone()),
            None => {
                warnings.push(
                    "No HD account in this wallet: change goes back to the first input's address (address reuse)."
                        .into(),
                );
                (coin.addr, self.addrs[coin.addr].spk.clone())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_replacement(
        &self,
        o: &Original,
        compartment: crate::types::CompartmentId,
        inputs: Vec<Utxo>,
        outputs: Vec<PlannedOutput>,
        fee: u64,
        vsize: f64,
        fee_rate: f64,
        policy: SendPolicy,
        warnings: Vec<String>,
    ) -> Result<Draft, BuildError> {
        self.assemble(Assembly {
            inputs,
            outputs,
            fee,
            vsize,
            fee_rate,
            rbf: true,
            compartment,
            policy,
            warnings,
            replaces: Some(o.txid),
            parent: None,
        })
    }

    /// A child spending our unconfirmed outputs of `txid` (those in the
    /// compartment of the largest), paying a fee that brings parent and
    /// child together to `fee_rate` (sat/vB). The child pays one fresh
    /// change address of ours.
    pub fn cpfp(
        &self,
        txid: &Txid,
        fee_rate: f64,
        policy: SendPolicy,
    ) -> Result<Draft, BuildError> {
        if fee_rate < INCREMENTAL_RATE {
            return Err(BuildError::FeeRate);
        }
        let t = self.txs.get(txid).ok_or(BuildError::UnknownTx)?;
        if t.status.height().is_some() {
            return Err(BuildError::AlreadyConfirmed);
        }
        if t.conflicted {
            return Err(BuildError::Replaced);
        }
        let mut coins: Vec<&Utxo> = self
            .utxos
            .values()
            .filter(|u| u.outpoint.txid == *txid && !u.frozen && self.can_spend(u.addr))
            .collect();
        coins.sort_by_key(|u| std::cmp::Reverse(u.txout.value));
        let compartment = coins.first().ok_or(BuildError::NoChildCoin)?.compartment;
        coins.retain(|u| u.compartment == compartment);

        let mut warnings = Vec::new();
        let parent_fee = match self.summary(txid).and_then(|s| s.fee) {
            Some(f) => f,
            None => {
                warnings.push(
                    "The parent's fee is unknown (paid by the sender): it is counted as zero, so the child may pay more than needed."
                        .into(),
                );
                0
            }
        };
        if t.tx.input.iter().any(|i| {
            self.txs
                .get(&i.previous_output.txid)
                .is_some_and(|p| p.status.height().is_none())
        }) {
            warnings.push(
                "The parent itself spends unconfirmed coins: miners weigh those too, so the rate reached may be lower."
                    .into(),
            );
        }
        let parent_vsize = t.tx.vsize() as f64;

        let slot = self.new_change_slot(coins[0], &mut warnings);
        let segwit = coins
            .iter()
            .any(|u| self.addrs[u.addr].script_type.is_segwit());
        let vsize = tx_overhead_vbytes(segwit, coins.len(), 1)
            + coins.iter().map(|u| self.input_vbytes(u.addr)).sum::<f64>()
            + output_vbytes(&slot.1);
        let package = ((parent_vsize + vsize) * fee_rate).ceil() as u64;
        let fee = package
            .saturating_sub(parent_fee)
            .max((vsize * INCREMENTAL_RATE).ceil() as u64);
        let total: u64 = coins
            .iter()
            .map(|u| u.txout.value.to_sat())
            .fold(0, u64::saturating_add);
        let dust = slot.1.minimal_non_dust().to_sat();
        if total < fee + dust {
            return Err(BuildError::Insufficient {
                needed: fee + dust,
                available: total,
            });
        }
        self.assemble(Assembly {
            inputs: coins.into_iter().cloned().collect(),
            outputs: vec![PlannedOutput {
                spk: slot.1,
                amount: total - fee,
                change: Some(slot.0),
            }],
            fee,
            vsize,
            fee_rate,
            rbf: true,
            compartment,
            policy,
            warnings,
            replaces: None,
            parent: Some(*txid),
        })
    }
}

/// Fee rate (sat/vB) of a CPFP child and its parent together.
pub fn package_rate(parent_fee: u64, parent_vsize: f64, child: &Draft) -> f64 {
    (parent_fee + child.fee) as f64 / (parent_vsize + child.vsize)
}
