//! Transaction builder: coin selection inside one compartment, change back to
//! the same compartment, and the flow shown for review before signing.

use bitcoin::absolute::LockTime;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::rand::seq::SliceRandom;
use bitcoin::secp256k1::rand::thread_rng;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};

use crate::keys::{AddrPath, KeychainId};
use crate::types::{
    CompartmentId, MAX_FEE_RATE, MAX_STANDARD_VBYTES, ScriptType, fee_rate_ok, mature,
    no_rules_yet, output_vbytes, tx_overhead_vbytes,
};
use crate::wallet::{AddrId, Flow, FlowItem, Owner, RESTORE_GAP, Utxo, Wallet};

#[derive(Clone, Debug)]
pub enum CoinChoice {
    /// Pick coins automatically from the compartment.
    Auto,
    /// Spend exactly these coins.
    Manual(Vec<OutPoint>),
}

#[derive(Clone, Debug)]
pub struct Recipient {
    pub address: Address,
    /// `None` sends everything left after the other outputs and the fee.
    pub amount: Option<Amount>,
}

#[derive(Clone, Debug)]
pub struct SendRequest {
    pub compartment: CompartmentId,
    pub coins: CoinChoice,
    pub recipients: Vec<Recipient>,
    /// sat/vB
    pub fee_rate: f64,
    pub rbf: bool,
    /// Explicit user override to spend coins from several compartments.
    pub allow_mixing: bool,
    pub policy: SendPolicy,
}

/// User-configurable rules for building transactions.
#[derive(Clone, Copy, Debug)]
pub struct SendPolicy {
    /// Let automatic selection use unconfirmed coins received from others.
    /// Their existence is only the server's word until they confirm.
    pub spend_unconfirmed: bool,
    /// Warn above this fee rate (sat/vB).
    pub warn_fee_rate: f64,
    /// Warn when the fee is above this percentage of the amount sent.
    pub warn_fee_percent: f64,
    /// Split the change into this many outputs (fresh change addresses,
    /// uneven random amounts), so it is not one obvious output. Fewer are
    /// used when the change is too small. 1 to [`MAX_CHANGE_OUTPUTS`].
    pub change_outputs: u32,
}

impl SendPolicy {
    /// Warnings about paying `fee` at `fee_rate` to send `amount` sats.
    pub fn fee_warnings(&self, fee_rate: f64, fee: u64, amount: u64) -> Vec<String> {
        let mut out = Vec::new();
        if fee_rate > self.warn_fee_rate {
            out.push(format!("Very high fee rate: {fee_rate:.1} sat/vB."));
        }
        if amount > 0 && fee as f64 * 100.0 > amount as f64 * self.warn_fee_percent {
            out.push(format!(
                "Fee is {:.1}% of the amount sent.",
                fee as f64 * 100.0 / amount as f64
            ));
        }
        out
    }
}

pub const MAX_CHANGE_OUTPUTS: u32 = 8;

impl Default for SendPolicy {
    fn default() -> Self {
        SendPolicy {
            spend_unconfirmed: false,
            warn_fee_rate: 200.0,
            warn_fee_percent: 10.0,
            change_outputs: 1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Draft {
    pub psbt: Psbt,
    pub prevouts: Vec<TxOut>,
    pub flow: Flow,
    pub fee: u64,
    pub vsize: f64,
    pub fee_rate: f64,
    pub compartment: CompartmentId,
    /// Change outputs: index and address (none, one, or several when the
    /// change is split).
    pub change: Vec<(usize, AddrId)>,
    /// Sum paid to addresses outside this wallet.
    pub external_amount: u64,
    pub mixed: bool,
    pub warnings: Vec<String>,
    /// Fee bump or cancel: the transaction of ours this one replaces.
    pub replaces: Option<Txid>,
    /// CPFP: the unconfirmed transaction this child pays for.
    pub parent: Option<Txid>,
}

/// One output of a transaction being assembled.
#[derive(Clone, Debug)]
pub(crate) struct PlannedOutput {
    pub spk: ScriptBuf,
    pub amount: u64,
    /// Change (to this address of ours), or `None` for a payment.
    pub change: Option<AddrId>,
}

/// Everything [`Wallet::assemble`] needs.
pub(crate) struct Assembly {
    pub inputs: Vec<Utxo>,
    pub outputs: Vec<PlannedOutput>,
    pub fee: u64,
    pub vsize: f64,
    /// The fee rate asked for (warned about when very high).
    pub fee_rate: f64,
    pub rbf: bool,
    pub compartment: CompartmentId,
    pub policy: SendPolicy,
    pub warnings: Vec<String>,
    pub replaces: Option<Txid>,
    pub parent: Option<Txid>,
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("add at least one recipient")]
    NoRecipients,
    #[error("only one recipient can receive \"everything else\"")]
    SeveralMax,
    #[error("{0} sat to {1} is below the dust limit ({2} sat)")]
    Dust(u64, String, u64),
    #[error("no coins selected")]
    NoCoins,
    #[error("coin {0} is not in the wallet (spent already?)")]
    UnknownCoin(OutPoint),
    #[error(
        "coin {0} is an unconfirmed payment from someone else; wait for a confirmation or allow it in Settings"
    )]
    Unconfirmed(OutPoint),
    #[error("coin {0} is newly mined: it can be spent from block {1} on")]
    Immature(OutPoint, u32),
    #[error(
        "the transaction would be too large for the network ({vsize} vB, at most 100000), with {inputs} coins and {outputs} outputs: choose fewer coins in Coins, or pay in several transactions"
    )]
    TooLarge {
        vsize: u64,
        inputs: usize,
        outputs: usize,
    },
    #[error("coin {0} is frozen; unfreeze it first")]
    Frozen(OutPoint),
    #[error("coin {0} is on a watched address: this wallet has no key for it")]
    Watched(OutPoint),
    #[error(
        "coin {0} belongs to another compartment; spending it here would link the two compartments"
    )]
    OtherCompartment(OutPoint),
    #[error("not enough funds: need {needed} sat, {available} sat available")]
    Insufficient { needed: u64, available: u64 },
    #[error("the fee rate must be between 1 and {MAX_FEE_RATE} sat/vB")]
    FeeRate,
    #[error("the amounts add up to more than 21 million BTC")]
    TooMuch,
    #[error("transaction not in this wallet, or its fee is unknown")]
    UnknownTx,
    #[error("the transaction is already confirmed")]
    AlreadyConfirmed,
    #[error("the transaction was already replaced or double-spent")]
    Replaced,
    #[error(
        "input {0} is not a coin of this wallet: only transactions spending this wallet's coins can be replaced"
    )]
    NotOurInput(OutPoint),
    #[error("a replacement must pay more than the original: at least {0:.1} sat/vB")]
    ReplacementRate(f64),
    #[error("no unspent, unfrozen output of this wallet in the transaction for a child to spend")]
    NoChildCoin,
    #[error("could not build the PSBT: {0}")]
    Psbt(String),
}

/// Refuses what nodes do not pass on.
fn size_ok(vsize: f64, inputs: usize, outputs: usize) -> Result<(), BuildError> {
    if vsize > MAX_STANDARD_VBYTES {
        return Err(BuildError::TooLarge {
            vsize: vsize.ceil() as u64,
            inputs,
            outputs,
        });
    }
    Ok(())
}

/// Why a coin of the wallet cannot be spent now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    Frozen,
    /// On a watched address: no key for it here.
    Watched,
    /// Newly mined: can be spent from this block on.
    Immature(u32),
    /// From someone else, and only the server's word until it confirms.
    Unconfirmed,
}

/// What a payment would be: from the same plan as [`Wallet::build`], without
/// the transaction.
#[derive(Clone, Debug)]
pub struct Estimate {
    /// In the order chosen (automatic: confirmed first, then largest).
    pub inputs: Vec<OutPoint>,
    pub total_in: u64,
    /// Paid to others, and to addresses of this wallet (not the change).
    pub to_others: u64,
    pub to_self: u64,
    pub change: u64,
    pub change_outputs: usize,
    pub fee: u64,
    pub vsize: f64,
}

impl Wallet {
    /// Whether a payment may spend this coin now; [`Wallet::build`] goes by
    /// the same answer.
    pub fn unavailable(&self, u: &Utxo, policy: &SendPolicy) -> Option<Unavailable> {
        if u.frozen {
            Some(Unavailable::Frozen)
        } else if !self.can_build(u.addr) {
            Some(Unavailable::Watched)
        } else if !mature(u.coinbase, u.height, self.tip.0) {
            let mined = u.height.unwrap_or(self.tip.0);
            Some(Unavailable::Immature(mined.saturating_add(100)))
        } else if u.height.is_none() && u.external && !policy.spend_unconfirmed {
            Some(Unavailable::Unconfirmed)
        } else {
            None
        }
    }

    /// What `req` would spend, pay and cost. Changes nothing: no address is
    /// given out.
    pub fn estimate(&self, req: &SendRequest) -> Result<Estimate, BuildError> {
        let a = self.plan(req)?;
        size_ok(a.vsize, a.inputs.len(), a.outputs.len())?;
        let sum = |f: &dyn Fn(&PlannedOutput) -> bool| -> u64 {
            a.outputs.iter().filter(|o| f(o)).map(|o| o.amount).sum()
        };
        let ours = |o: &PlannedOutput| self.by_spk.contains_key(&o.spk);
        Ok(Estimate {
            inputs: a.inputs.iter().map(|u| u.outpoint).collect(),
            total_in: a.inputs.iter().map(|u| u.txout.value.to_sat()).sum(),
            to_others: sum(&|o| o.change.is_none() && !ours(o)),
            to_self: sum(&|o| o.change.is_none() && ours(o)),
            change: sum(&|o| o.change.is_some()),
            change_outputs: a.outputs.iter().filter(|o| o.change.is_some()).count(),
            fee: a.fee,
            vsize: a.vsize,
        })
    }

    pub fn build(&self, req: &SendRequest) -> Result<Draft, BuildError> {
        self.assemble(self.plan(req)?)
    }

    /// The coins, amounts, change and fee of a payment.
    fn plan(&self, req: &SendRequest) -> Result<Assembly, BuildError> {
        if req.recipients.is_empty() {
            return Err(BuildError::NoRecipients);
        }
        if req.recipients.iter().filter(|r| r.amount.is_none()).count() > 1 {
            return Err(BuildError::SeveralMax);
        }
        if !fee_rate_ok(req.fee_rate) {
            return Err(BuildError::FeeRate);
        }
        for r in &req.recipients {
            if let Some(a) = r.amount {
                let dust = r.address.script_pubkey().minimal_non_dust();
                if a < dust {
                    return Err(BuildError::Dust(
                        a.to_sat(),
                        r.address.to_string(),
                        dust.to_sat(),
                    ));
                }
            }
        }

        // Candidate coins.
        let mut coins: Vec<&Utxo> = match &req.coins {
            CoinChoice::Manual(ops) => {
                let mut v = Vec::new();
                for op in ops {
                    let u = self.utxos.get(op).ok_or(BuildError::UnknownCoin(*op))?;
                    match self.unavailable(u, &req.policy) {
                        None => {}
                        Some(Unavailable::Frozen) => return Err(BuildError::Frozen(*op)),
                        Some(Unavailable::Watched) => return Err(BuildError::Watched(*op)),
                        Some(Unavailable::Immature(from)) => {
                            return Err(BuildError::Immature(*op, from));
                        }
                        Some(Unavailable::Unconfirmed) => {
                            return Err(BuildError::Unconfirmed(*op));
                        }
                    }
                    if u.compartment != req.compartment && !req.allow_mixing {
                        return Err(BuildError::OtherCompartment(*op));
                    }
                    v.push(u);
                }
                v
            }
            CoinChoice::Auto => {
                let mut v: Vec<&Utxo> = self
                    .utxos
                    .values()
                    .filter(|u| u.compartment == req.compartment)
                    .filter(|u| self.unavailable(u, &req.policy).is_none())
                    .collect();
                // Confirmed first, then largest first.
                // The outpoint decides between equals, so that a review
                // spends the coins its estimate showed.
                v.sort_by_key(|u| {
                    let value = std::cmp::Reverse(u.txout.value);
                    (u.height.is_none(), value, u.outpoint)
                });
                v
            }
        };
        if coins.is_empty() {
            return Err(BuildError::NoCoins);
        }

        let segwit_any = coins
            .iter()
            .any(|u| self.addrs[u.addr].script_type.is_segwit());
        let fixed_out_vb: f64 = req
            .recipients
            .iter()
            .map(|r| output_vbytes(&r.address.script_pubkey()))
            .sum();
        let fixed_amount: u64 = req
            .recipients
            .iter()
            .filter_map(|r| r.amount)
            .try_fold(0u64, |t, a| t.checked_add(a.to_sat()))
            .filter(|t| *t <= Amount::MAX_MONEY.to_sat())
            .ok_or(BuildError::TooMuch)?;
        let send_max = req.recipients.iter().position(|r| r.amount.is_none());

        // Change goes to fresh change addresses of the same script type as
        // the (first) input where possible, owned by the source compartment.
        let wanted = req.policy.change_outputs.clamp(1, MAX_CHANGE_OUTPUTS) as usize;
        let change_kc = self.change_keychain(coins[0]);
        let mut warnings = Vec::new();
        let change_addrs: Vec<AddrId> = change_kc
            .map(|kc| self.peek_change(kc, wanted, req.compartment, &mut warnings))
            .unwrap_or_default();
        // (address, script) of each possible change output.
        let change_slots: Vec<(AddrId, ScriptBuf)> = if change_addrs.is_empty() {
            warnings.push(
                "No HD account in this wallet: change goes back to the first input's address (address reuse)."
                    .into(),
            );
            vec![(coins[0].addr, self.addrs[coins[0].addr].spk.clone())]
        } else {
            change_addrs
                .iter()
                .map(|&id| (id, self.addrs[id].spk.clone()))
                .collect()
        };
        let change_vb = output_vbytes(&change_slots[0].1);
        let change_dust = change_slots[0].1.minimal_non_dust().to_sat();

        // Size with `k` change outputs.
        let vsize_of = |inputs: &[&Utxo], k: usize| -> f64 {
            tx_overhead_vbytes(segwit_any, inputs.len(), req.recipients.len() + k)
                + inputs
                    .iter()
                    .map(|u| self.input_vbytes(u.addr))
                    .sum::<f64>()
                + fixed_out_vb
                + change_vb * k as f64
        };
        let fee_for = |vb: f64| (vb * req.fee_rate).ceil() as u64;

        // Select inputs.
        let selected: Vec<&Utxo> =
            if send_max.is_some() || matches!(req.coins, CoinChoice::Manual(_)) {
                coins
            } else {
                let mut sel = Vec::new();
                let mut total = 0u64;
                for u in coins.drain(..) {
                    sel.push(u);
                    total = total.saturating_add(u.txout.value.to_sat());
                    if total >= fixed_amount + fee_for(vsize_of(&sel, change_slots.len())) {
                        break;
                    }
                }
                sel
            };
        let keyless = selected
            .iter()
            .filter(|u| self.addrs[u.addr].pubkey.is_none() && self.multisig_info(u.addr).is_none())
            .count();
        if keyless > 0 {
            warnings.push(format!(
                "{keyless} input(s) on watched addresses: the PSBT has their coins but no key details. Sign it with the wallet that holds their keys, then Paste signed PSBT."
            ));
        }
        let total_in: u64 = selected
            .iter()
            .map(|u| u.txout.value.to_sat())
            .fold(0, u64::saturating_add);

        // Amounts, change and fee.
        let mut amounts: Vec<u64> = req
            .recipients
            .iter()
            .map(|r| r.amount.map(|a| a.to_sat()).unwrap_or(0))
            .collect();
        let (fee, change_amounts, vsize) = if let Some(i) = send_max {
            let vb = vsize_of(&selected, 0);
            let fee = fee_for(vb);
            let rest = total_in as i64 - fixed_amount as i64 - fee as i64;
            let dust = req.recipients[i]
                .address
                .script_pubkey()
                .minimal_non_dust()
                .to_sat() as i64;
            if rest < dust {
                return Err(BuildError::Insufficient {
                    needed: fixed_amount + fee + dust as u64,
                    available: total_in,
                });
            }
            amounts[i] = rest as u64;
            (fee, Vec::new(), vb)
        } else {
            let vb_nc = vsize_of(&selected, 0);
            let fee_nc = fee_for(vb_nc);
            if total_in < fixed_amount + fee_nc {
                return Err(BuildError::Insufficient {
                    needed: fixed_amount + fee_nc,
                    available: total_in,
                });
            }
            // As many change outputs as wanted and affordable: each must
            // stay above the dust limit once the fee for all of them is paid.
            let fits = (1..=change_slots.len()).rev().find_map(|k| {
                let vb = vsize_of(&selected, k);
                let fee = fee_for(vb);
                let change = total_in as i64 - fixed_amount as i64 - fee as i64;
                (change >= (change_dust * k as u64) as i64).then_some((k, fee, change as u64, vb))
            });
            if let Some((k, fee, change, vb)) = fits {
                if k < wanted {
                    warnings.push(format!(
                        "The change is split into {k} output{} instead of {wanted}: {}.",
                        if k == 1 { "" } else { "s" },
                        if k < change_slots.len() {
                            "too little change for more"
                        } else {
                            "not enough fresh change addresses"
                        }
                    ));
                }
                (fee, split_change(change, k, change_dust), vb)
            } else {
                let fee = total_in - fixed_amount;
                if fee > fee_nc {
                    warnings.push(format!(
                        "Change would be dust: {} sat is added to the fee.",
                        fee - fee_nc
                    ));
                }
                (fee, Vec::new(), vb_nc)
            }
        };

        let mut outs: Vec<PlannedOutput> = req
            .recipients
            .iter()
            .zip(&amounts)
            .map(|(r, &a)| PlannedOutput {
                spk: r.address.script_pubkey(),
                amount: a,
                change: None,
            })
            .collect();
        for (slot, &c) in change_slots.iter().zip(&change_amounts) {
            outs.push(PlannedOutput {
                spk: slot.1.clone(),
                amount: c,
                change: Some(slot.0),
            });
        }
        Ok(Assembly {
            inputs: selected.into_iter().cloned().collect(),
            outputs: outs,
            fee,
            vsize,
            fee_rate: req.fee_rate,
            rbf: req.rbf,
            compartment: req.compartment,
            policy: req.policy,
            warnings,
            replaces: None,
            parent: None,
        })
    }

    /// Turns planned inputs and outputs into a draft: the PSBT with
    /// everything a signer needs, the flow for review, and warnings.
    pub(crate) fn assemble(&self, a: Assembly) -> Result<Draft, BuildError> {
        // Transaction.
        let Assembly {
            mut inputs,
            outputs: mut outs,
            fee,
            vsize,
            fee_rate,
            rbf,
            compartment,
            policy,
            mut warnings,
            replaces,
            parent,
        } = a;
        let sequence = if rbf {
            Sequence::ENABLE_RBF_NO_LOCKTIME
        } else {
            Sequence::ENABLE_LOCKTIME_NO_RBF
        };
        if inputs.is_empty() {
            return Err(BuildError::NoCoins);
        }
        size_ok(vsize, inputs.len(), outs.len())?;
        for o in outs.iter().filter(|o| no_rules_yet(&o.spk)) {
            let to = Address::from_script(&o.spk, self.network())
                .map(|a| a.to_string())
                .unwrap_or_default();
            warnings.push(format!(
                "{to} is of a kind Bitcoin has no rules for yet: anyone could take coins sent there. Check it with who gave it to you."
            ));
        }
        inputs.shuffle(&mut thread_rng());
        outs.shuffle(&mut thread_rng());

        let tx = Transaction {
            version: Version::TWO,
            // Anti fee sniping: only valid from the next block on.
            lock_time: LockTime::from_height(self.tip.0).unwrap_or(LockTime::ZERO),
            input: inputs
                .iter()
                .map(|u| TxIn {
                    previous_output: u.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence,
                    witness: Witness::new(),
                })
                .collect(),
            output: outs
                .iter()
                .map(|o| TxOut {
                    value: Amount::from_sat(o.amount),
                    script_pubkey: o.spk.clone(),
                })
                .collect(),
        };
        let prevouts: Vec<TxOut> = inputs.iter().map(|u| u.txout.clone()).collect();
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| BuildError::Psbt(e.to_string()))?;
        for (i, u) in inputs.iter().enumerate() {
            let a = &self.addrs[u.addr];
            let pin = &mut psbt.inputs[i];
            if a.script_type.is_segwit() {
                pin.witness_utxo = Some(u.txout.clone());
            }
            // Everything a signer without the wallet needs (like a hardware
            // wallet): full parents for amounts, and where each key comes from.
            if let Some((ws, keys)) = self.multisig_info(u.addr) {
                pin.non_witness_utxo = self.txs.get(&u.outpoint.txid).map(|t| t.tx.clone());
                if a.script_type == ScriptType::P2shP2wshMulti {
                    pin.redeem_script = Some(ScriptBuf::new_p2wsh(&ws.wscript_hash()));
                }
                pin.witness_script = Some(ws);
                for (pk, fp, path) in keys {
                    pin.bip32_derivation.insert(pk.inner, (fp, path));
                }
                continue;
            }
            let origin = self.keychains[a.keychain as usize].full_path(a.path);
            // A watched address (watch-only wallet): its coin and parent
            // only; the signer elsewhere knows its key.
            let Some(pubkey) = a.pubkey else {
                pin.non_witness_utxo = self.txs.get(&u.outpoint.txid).map(|t| t.tx.clone());
                continue;
            };
            pin.redeem_script = a.redeem_script();
            if a.script_type != ScriptType::P2tr {
                pin.non_witness_utxo = self.txs.get(&u.outpoint.txid).map(|t| t.tx.clone());
                if let Some(origin) = origin {
                    pin.bip32_derivation.insert(pubkey.inner, origin);
                }
            } else {
                let xonly = pubkey.inner.x_only_public_key().0;
                pin.tap_internal_key = Some(xonly);
                if let Some(origin) = origin {
                    pin.tap_key_origins.insert(xonly, (Vec::new(), origin));
                }
            }
        }

        self.describe_outputs(&mut psbt);

        // Flow for review.
        let net = self.network();
        let mixed = {
            let mut c: Vec<_> = inputs.iter().map(|u| u.compartment).collect();
            c.sort();
            c.dedup();
            c.len() > 1
        };
        let flow_inputs = inputs
            .iter()
            .map(|u| FlowItem {
                address: Some(self.addrs[u.addr].address.to_string()),
                amount: Some(u.txout.value.to_sat()),
                owner: Owner::Mine {
                    addr: u.addr,
                    compartment: u.compartment,
                    change: self.addrs[u.addr].is_change(),
                },
                label: self.addrs[u.addr].label.clone(),
            })
            .collect();
        let mut change = Vec::new();
        let mut external_amount = 0;
        let flow_outputs = outs
            .iter()
            .enumerate()
            .map(|(vout, o)| {
                let (spk, a) = (&o.spk, &o.amount);
                let owner = match o.change {
                    Some(addr) => {
                        change.push((vout, addr));
                        Owner::Mine {
                            addr,
                            compartment,
                            change: true,
                        }
                    }
                    None => match self.by_spk.get(spk) {
                        Some(&addr) => Owner::Mine {
                            addr,
                            compartment: self.addrs[addr].compartment,
                            change: false,
                        },
                        None => {
                            external_amount += a;
                            Owner::External
                        }
                    },
                };
                FlowItem {
                    address: Address::from_script(spk, net).ok().map(|a| a.to_string()),
                    amount: Some(*a),
                    owner,
                    label: String::new(),
                }
            })
            .collect::<Vec<_>>();

        // Warnings.
        let a_comp = compartment;
        if mixed {
            warnings.push(
                "Coins from several compartments are spent together: this links them on-chain."
                    .into(),
            );
        }
        for o in &flow_outputs {
            if let Owner::Mine {
                compartment,
                change: false,
                ..
            } = o.owner
                && compartment != a_comp
            {
                let name = self
                    .compartment(compartment)
                    .map(|c| c.name.as_str())
                    .unwrap_or("?");
                warnings.push(format!(
                    "Pays your own address in compartment \"{name}\": this links the two compartments."
                ));
            }
        }
        if inputs.iter().any(|u| u.height.is_none()) {
            warnings.push("Spends unconfirmed coins.".into());
        }
        warnings.extend(policy.fee_warnings(fee_rate, fee, external_amount));

        Ok(Draft {
            psbt,
            prevouts,
            flow: Flow {
                inputs: flow_inputs,
                outputs: flow_outputs,
                fee: Some(fee),
                vsize,
            },
            fee,
            vsize,
            fee_rate: fee as f64 / vsize,
            compartment,
            change,
            external_amount,
            mixed,
            warnings,
            replaces,
            parent,
        })
    }

    /// Every output paying this wallet (change, or a payment to one of our
    /// own addresses) gets its derivation path (and scripts), so the signer
    /// can prove it is ours instead of calling it someone else's.
    pub fn describe_outputs(&self, psbt: &mut Psbt) {
        for (vout, txout) in psbt.unsigned_tx.output.clone().iter().enumerate() {
            let Some(a) = self.addr_by_spk(&txout.script_pubkey) else {
                continue;
            };
            if let Some((ws, keys)) = self.multisig_info(a.id) {
                let pout = &mut psbt.outputs[vout];
                if a.script_type == ScriptType::P2shP2wshMulti {
                    pout.redeem_script = Some(ScriptBuf::new_p2wsh(&ws.wscript_hash()));
                }
                pout.witness_script = Some(ws);
                for (pk, fp, path) in keys {
                    pout.bip32_derivation.insert(pk.inner, (fp, path));
                }
                continue;
            }
            let (Some(origin), Some(pubkey)) = (
                self.keychains[a.keychain as usize].full_path(a.path),
                a.pubkey,
            ) else {
                continue;
            };
            let pout = &mut psbt.outputs[vout];
            if a.script_type == ScriptType::P2tr {
                let xonly = pubkey.inner.x_only_public_key().0;
                pout.tap_internal_key = Some(xonly);
                pout.tap_key_origins.insert(xonly, (Vec::new(), origin));
            } else {
                pout.redeem_script = a.redeem_script();
                pout.bip32_derivation.insert(pubkey.inner, origin);
            }
        }
    }

    /// Adds what this wallet knows to a PSBT made elsewhere (or from a
    /// bare transaction): the amounts and parents of the coins it spends
    /// and the origins of its keys, where they are missing, so it can be
    /// reviewed and signed. Inputs already final are left alone.
    pub fn fill_psbt(&self, psbt: &mut Psbt) {
        let tx = psbt.unsigned_tx.clone();
        for (i, txin) in tx.input.iter().enumerate() {
            let op = txin.previous_output;
            let pin = &mut psbt.inputs[i];
            if pin.final_script_witness.is_some() || pin.final_script_sig.is_some() {
                // Signed already: only the amount, for the review.
                if pin.witness_utxo.is_none()
                    && let Some(t) = self.txs.get(&op.txid)
                {
                    pin.witness_utxo = t.tx.output.get(op.vout as usize).cloned();
                }
                continue;
            }
            let parent = self.txs.get(&op.txid).map(|t| t.tx.clone());
            let Some(out) = pin
                .witness_utxo
                .clone()
                .or_else(|| parent.as_ref()?.output.get(op.vout as usize).cloned())
            else {
                continue;
            };
            let Some(a) = self.addr_by_spk(&out.script_pubkey) else {
                continue;
            };
            if a.script_type.is_segwit() && pin.witness_utxo.is_none() {
                pin.witness_utxo = Some(out.clone());
            }
            if pin.non_witness_utxo.is_none() && a.script_type != ScriptType::P2tr {
                pin.non_witness_utxo = parent;
            }
            if let Some((ws, keys)) = self.multisig_info(a.id) {
                if a.script_type == ScriptType::P2shP2wshMulti && pin.redeem_script.is_none() {
                    pin.redeem_script = Some(ScriptBuf::new_p2wsh(&ws.wscript_hash()));
                }
                pin.witness_script.get_or_insert(ws);
                for (pk, fp, path) in keys {
                    pin.bip32_derivation.entry(pk.inner).or_insert((fp, path));
                }
                continue;
            }
            if pin.redeem_script.is_none() {
                pin.redeem_script = a.redeem_script();
            }
            let (Some(pubkey), Some(origin)) = (
                a.pubkey,
                self.keychains[a.keychain as usize].full_path(a.path),
            ) else {
                continue;
            };
            if a.script_type == ScriptType::P2tr {
                let xonly = pubkey.inner.x_only_public_key().0;
                pin.tap_internal_key.get_or_insert(xonly);
                pin.tap_key_origins
                    .entry(xonly)
                    .or_insert((Vec::new(), origin));
            } else {
                pin.bip32_derivation.entry(pubkey.inner).or_insert(origin);
            }
        }
    }

    /// A PSBT made elsewhere (a cosigner's), as a draft to review and
    /// sign: every input needs its amount (`witness_utxo` or the previous
    /// transaction), at least one must be this wallet's, and the
    /// transaction may not be one of ours already being replaced.
    pub fn draft_from_psbt(&self, psbt: Psbt) -> Result<Draft, String> {
        self.psbt_draft(psbt, false)
    }

    /// Like [`Wallet::draft_from_psbt`], for looking only: none of its
    /// inputs need be this wallet's, and an input without its amount
    /// shows none (then the fee is unknown too, and `fee` is 0).
    pub fn view_psbt(&self, psbt: Psbt) -> Result<Draft, String> {
        self.psbt_draft(psbt, true)
    }

    fn psbt_draft(&self, psbt: Psbt, view: bool) -> Result<Draft, String> {
        let net = self.network();
        let tx = &psbt.unsigned_tx;
        let mut prevouts = Vec::new();
        let mut known = Vec::new();
        for (txin, inp) in tx.input.iter().zip(&psbt.inputs) {
            let op = txin.previous_output;
            let from_parent = inp
                .non_witness_utxo
                .as_ref()
                .filter(|prev| prev.compute_txid() == op.txid)
                .and_then(|prev| prev.output.get(op.vout as usize).cloned());
            let out = match (&inp.witness_utxo, from_parent) {
                (Some(o), _) => o.clone(),
                (None, Some(o)) => o,
                _ if view => {
                    known.push(false);
                    prevouts.push(TxOut {
                        value: Amount::ZERO,
                        script_pubkey: ScriptBuf::new(),
                    });
                    continue;
                }
                _ => return Err("the PSBT does not say what an input spends (no UTXO)".into()),
            };
            known.push(true);
            prevouts.push(out);
        }
        let mut warnings = vec![
            "Made elsewhere (a cosigner's PSBT): check every output before signing.".to_string(),
        ];
        let mut comps = Vec::new();
        let mut vsize = tx.vsize() as f64;
        let flow_inputs: Vec<FlowItem> = tx
            .input
            .iter()
            .zip(&prevouts)
            .zip(&known)
            .map(|((txin, p), &known)| {
                if !known {
                    return FlowItem {
                        address: None,
                        amount: None,
                        owner: Owner::External,
                        label: format!("{} (amount unknown)", txin.previous_output),
                    };
                }
                let owner = self.owner_of_output(&txin.previous_output, &p.script_pubkey);
                if let Owner::Mine {
                    addr, compartment, ..
                } = owner
                {
                    comps.push(compartment);
                    // The unsigned input counted 41 bytes already.
                    vsize += self.input_vbytes(addr) - 41.0;
                }
                FlowItem {
                    address: Address::from_script(&p.script_pubkey, net)
                        .ok()
                        .map(|a| a.to_string()),
                    amount: Some(p.value.to_sat()),
                    owner,
                    label: String::new(),
                }
            })
            .collect();
        if comps.is_empty() && !view {
            return Err("no input of this wallet: open the wallet whose coins it spends".into());
        }
        if comps.is_empty() {
            warnings = vec!["No open wallet can sign this: shown for looking only.".to_string()];
        } else if comps.len() < tx.input.len() {
            warnings.push("Also spends coins that are not this wallet's.".into());
        }
        let compartment = comps.first().copied().unwrap_or_default();
        let mixed = comps.iter().any(|c| *c != compartment);
        if mixed {
            warnings.push(
                "Coins from several compartments are spent together: this links them on-chain."
                    .into(),
            );
        }
        let mut change = Vec::new();
        let mut external_amount = 0;
        let flow_outputs = tx
            .output
            .iter()
            .enumerate()
            .map(|(vout, o)| {
                let owner = match self.by_spk.get(&o.script_pubkey) {
                    Some(&addr) => {
                        let is_change = self.addrs[addr].is_change();
                        if is_change {
                            change.push((vout, addr));
                        }
                        Owner::Mine {
                            addr,
                            compartment: self.addrs[addr].compartment,
                            change: is_change,
                        }
                    }
                    None => {
                        external_amount += o.value.to_sat();
                        Owner::External
                    }
                };
                FlowItem {
                    address: Address::from_script(&o.script_pubkey, net)
                        .ok()
                        .map(|a| a.to_string()),
                    amount: Some(o.value.to_sat()),
                    owner,
                    label: String::new(),
                }
            })
            .collect::<Vec<_>>();
        let total_in: u64 = prevouts.iter().map(|p| p.value.to_sat()).sum();
        let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        let all_known = known.iter().all(|k| *k);
        let fee = match total_in.checked_sub(total_out) {
            Some(f) if all_known => f,
            _ if view => {
                warnings.push("Some input amounts are unknown: so is the fee.".into());
                0
            }
            _ => return Err("it pays out more than it spends".into()),
        };
        let fee_rate = fee as f64 / vsize;
        if fee_rate > SendPolicy::default().warn_fee_rate {
            warnings.push(format!("Very high fee rate: {fee_rate:.1} sat/vB."));
        }
        Ok(Draft {
            psbt,
            prevouts,
            flow: Flow {
                inputs: flow_inputs,
                outputs: flow_outputs,
                fee: all_known.then_some(fee),
                vsize,
            },
            fee,
            vsize,
            fee_rate,
            compartment,
            change,
            external_amount,
            mixed,
            warnings,
            replaces: None,
            parent: None,
        })
    }

    /// Estimated size of spending a coin of address `addr`, signed. An
    /// uncompressed key (legacy only: an old Electrum seed's, or an
    /// imported one) is 32 bytes longer than the compressed key the
    /// script type's estimate counts.
    pub fn input_vbytes(&self, addr: AddrId) -> f64 {
        let a = &self.addrs[addr];
        match self.keychains[a.keychain as usize].policy() {
            Some(p) => p.input_vbytes(),
            None if a.pubkey.is_some_and(|k| !k.compressed) => a.script_type.input_vbytes() + 32.0,
            None => a.script_type.input_vbytes(),
        }
    }

    /// A multisig address's witness script and every key's origin.
    #[allow(clippy::type_complexity)]
    pub fn multisig_info(
        &self,
        addr: AddrId,
    ) -> Option<(
        ScriptBuf,
        Vec<(
            bitcoin::PublicKey,
            bitcoin::bip32::Fingerprint,
            bitcoin::bip32::DerivationPath,
        )>,
    )> {
        let a = &self.addrs[addr];
        let p = self.keychains[a.keychain as usize].policy()?;
        let AddrPath::Derived { change, index } = a.path else {
            return None;
        };
        Some((
            p.witness_script(&self.secp, change, index)?,
            p.derive(&self.secp, change, index)?,
        ))
    }

    /// Up to `n` change addresses for a payment, fresh ones in order, none
    /// further from the last one the network knows of than a wallet restored
    /// from the seed looks ([`RESTORE_GAP`]). Signed payments that never went
    /// out can use up all of those: then one of them is used again, with a
    /// warning.
    pub(crate) fn peek_change(
        &self,
        kc: KeychainId,
        n: usize,
        compartment: CompartmentId,
        warnings: &mut Vec<String>,
    ) -> Vec<AddrId> {
        let Some(ids) = self.chains.get(&(kc, true)) else {
            return Vec::new();
        };
        let paid: std::collections::HashSet<AddrId> = self
            .txs
            .values()
            .filter(|t| !t.conflicted && !t.server_dropped)
            .flat_map(|t| &t.tx.output)
            .filter_map(|o| self.by_spk.get(&o.script_pubkey).copied())
            .collect();
        let known = ids
            .iter()
            .rposition(|id| paid.contains(id))
            .map_or(0, |i| i + 1);
        let near = || {
            ids.iter()
                .copied()
                .take(known + RESTORE_GAP)
                .filter(|&id| self.addrs[id].tx_count == 0)
        };
        let fresh: Vec<AddrId> = near()
            .filter(|&id| !self.addrs[id].revealed)
            .take(n)
            .collect();
        if !fresh.is_empty() {
            return fresh;
        }
        // The same compartment's first, then the oldest.
        let again = near().min_by_key(|&id| {
            let a = &self.addrs[id];
            (a.compartment != compartment, a.revealed_seq)
        });
        if again.is_some() {
            warnings.push(format!(
                "The next {RESTORE_GAP} change addresses went to payments that were signed but not seen on the network. The change goes to one of them again, so that a wallet restored from the seed finds it."
            ));
        }
        again.into_iter().collect()
    }

    /// The account that receives change for a spend starting with `coin`:
    /// the coin's own account, else the first native segwit account, else any.
    pub(crate) fn change_keychain(&self, coin: &Utxo) -> Option<KeychainId> {
        let a = &self.addrs[coin.addr];
        if matches!(a.path, AddrPath::Derived { .. }) {
            return Some(a.keychain);
        }
        let accounts = self.keychains.iter().filter(|k| k.is_account());
        accounts
            .clone()
            .find(|k| k.script_type() == Some(ScriptType::P2wpkh))
            .or_else(|| accounts.clone().next())
            .map(|k| k.id)
    }
}

/// `total` split into `k` uneven random parts, each at least `dust`.
pub(crate) fn split_change(total: u64, k: usize, dust: u64) -> Vec<u64> {
    use bitcoin::secp256k1::rand::Rng;
    if k <= 1 {
        return vec![total];
    }
    let mut rng = thread_rng();
    // Every part gets the dust minimum; the rest is shared by random weights.
    let spare = total - dust * k as u64;
    let weights: Vec<u64> = (0..k).map(|_| rng.gen_range(100..=300)).collect();
    let sum: u64 = weights.iter().sum();
    let mut parts: Vec<u64> = weights
        .iter()
        .map(|w| dust + (spare as u128 * *w as u128 / sum as u128) as u64)
        .collect();
    let given: u64 = parts.iter().sum();
    parts[k - 1] += total - given;
    parts
}
