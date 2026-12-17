//! Transaction builder: coin selection inside one compartment, change back to
//! the same compartment, and the flow shown for review before signing.

use bitcoin::absolute::LockTime;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::rand::seq::SliceRandom;
use bitcoin::secp256k1::rand::thread_rng;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

use crate::keys::{AddrPath, KeychainId};
use crate::types::{CompartmentId, ScriptType, output_vbytes, tx_overhead_vbytes};
use crate::wallet::{AddrId, Flow, FlowItem, Owner, Utxo, Wallet};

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
}

impl Default for SendPolicy {
    fn default() -> Self {
        SendPolicy {
            spend_unconfirmed: false,
            warn_fee_rate: 200.0,
            warn_fee_percent: 10.0,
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
    /// Change output index and address, if any.
    pub change: Option<(usize, AddrId)>,
    /// Sum paid to addresses outside this wallet.
    pub external_amount: u64,
    pub mixed: bool,
    pub warnings: Vec<String>,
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
    #[error("coin {0} is frozen; unfreeze it first")]
    Frozen(OutPoint),
    #[error(
        "coin {0} belongs to another compartment; spending it here would link the two compartments"
    )]
    OtherCompartment(OutPoint),
    #[error("not enough funds: need {needed} sat, {available} sat available")]
    Insufficient { needed: u64, available: u64 },
    #[error("fee rate must be at least 1 sat/vB")]
    FeeRate,
    #[error("could not build the PSBT: {0}")]
    Psbt(String),
}

impl Wallet {
    pub fn build(&self, req: &SendRequest) -> Result<Draft, BuildError> {
        if req.recipients.is_empty() {
            return Err(BuildError::NoRecipients);
        }
        if req.recipients.iter().filter(|r| r.amount.is_none()).count() > 1 {
            return Err(BuildError::SeveralMax);
        }
        if req.fee_rate < 1.0 {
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
                    if u.frozen {
                        return Err(BuildError::Frozen(*op));
                    }
                    if u.height.is_none() && u.external && !req.policy.spend_unconfirmed {
                        return Err(BuildError::Unconfirmed(*op));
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
                    .filter(|u| u.compartment == req.compartment && !u.frozen)
                    // Unconfirmed payments from others only exist on the server's word.
                    .filter(|u| u.height.is_some() || !u.external || req.policy.spend_unconfirmed)
                    .collect();
                // Confirmed first, then largest first.
                v.sort_by_key(|u| (u.height.is_none(), std::cmp::Reverse(u.txout.value)));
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
            .map(|a| a.to_sat())
            .sum();
        let send_max = req.recipients.iter().position(|r| r.amount.is_none());

        // Change goes to a fresh change address of the same script type as the
        // (first) input where possible, owned by the source compartment.
        let change_kc = self.change_keychain(coins[0]);
        let change_addr = change_kc.and_then(|kc| self.peek_fresh(kc, true));
        let mut warnings = Vec::new();
        let change_spk: ScriptBuf = match change_addr {
            Some(id) => self.addrs[id].spk.clone(),
            None => {
                warnings.push(
                    "No HD account in this wallet: change goes back to the first input's address (address reuse)."
                        .into(),
                );
                self.addrs[coins[0].addr].spk.clone()
            }
        };
        let change_vb = output_vbytes(&change_spk);

        let vsize_of = |inputs: &[&Utxo], with_change: bool| -> f64 {
            tx_overhead_vbytes(segwit_any)
                + inputs
                    .iter()
                    .map(|u| self.addrs[u.addr].script_type.input_vbytes())
                    .sum::<f64>()
                + fixed_out_vb
                + if with_change { change_vb } else { 0.0 }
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
                    total += u.txout.value.to_sat();
                    if total >= fixed_amount + fee_for(vsize_of(&sel, true)) {
                        break;
                    }
                }
                sel
            };
        let total_in: u64 = selected.iter().map(|u| u.txout.value.to_sat()).sum();

        // Amounts, change and fee.
        let mut amounts: Vec<u64> = req
            .recipients
            .iter()
            .map(|r| r.amount.map(|a| a.to_sat()).unwrap_or(0))
            .collect();
        let (fee, change_amount, vsize) = if let Some(i) = send_max {
            let vb = vsize_of(&selected, false);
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
            (fee, None, vb)
        } else {
            let vb_nc = vsize_of(&selected, false);
            let vb_c = vsize_of(&selected, true);
            let fee_nc = fee_for(vb_nc);
            let fee_c = fee_for(vb_c);
            if total_in < fixed_amount + fee_nc {
                return Err(BuildError::Insufficient {
                    needed: fixed_amount + fee_nc,
                    available: total_in,
                });
            }
            let change = total_in as i64 - fixed_amount as i64 - fee_c as i64;
            if change >= change_spk.minimal_non_dust().to_sat() as i64 {
                (fee_c, Some(change as u64), vb_c)
            } else {
                let fee = total_in - fixed_amount;
                if fee > fee_nc {
                    warnings.push(format!(
                        "Change would be dust: {} sat is added to the fee.",
                        fee - fee_nc
                    ));
                }
                (fee, None, vb_nc)
            }
        };

        // Transaction.
        let sequence = if req.rbf {
            Sequence::ENABLE_RBF_NO_LOCKTIME
        } else {
            Sequence::ENABLE_LOCKTIME_NO_RBF
        };
        let mut inputs: Vec<&Utxo> = selected;
        inputs.shuffle(&mut thread_rng());
        // (script, amount, recipient index or None for change)
        let mut outs: Vec<(ScriptBuf, u64, Option<usize>)> = req
            .recipients
            .iter()
            .zip(&amounts)
            .enumerate()
            .map(|(i, (r, &a))| (r.address.script_pubkey(), a, Some(i)))
            .collect();
        if let Some(c) = change_amount {
            outs.push((change_spk.clone(), c, None));
        }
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
                .map(|(spk, a, _)| TxOut {
                    value: Amount::from_sat(*a),
                    script_pubkey: spk.clone(),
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
            let origin = self.keychains[a.keychain as usize].full_path(a.path);
            if a.script_type != ScriptType::P2tr {
                pin.non_witness_utxo = self.txs.get(&u.outpoint.txid).map(|t| t.tx.clone());
                if let Some(origin) = origin {
                    pin.bip32_derivation.insert(a.pubkey.inner, origin);
                }
            } else {
                let xonly = a.pubkey.inner.x_only_public_key().0;
                pin.tap_internal_key = Some(xonly);
                if let Some(origin) = origin {
                    pin.tap_key_origins.insert(xonly, (Vec::new(), origin));
                }
            }
        }

        // Change: its derivation path lets the signer prove it is ours.
        if let Some(addr) = change_addr {
            let a = &self.addrs[addr];
            if let (Some(vout), Some(origin)) = (
                outs.iter().position(|(_, _, rec)| rec.is_none()),
                self.keychains[a.keychain as usize].full_path(a.path),
            ) {
                let pout = &mut psbt.outputs[vout];
                if a.script_type == ScriptType::P2tr {
                    let xonly = a.pubkey.inner.x_only_public_key().0;
                    pout.tap_internal_key = Some(xonly);
                    pout.tap_key_origins.insert(xonly, (Vec::new(), origin));
                } else {
                    pout.bip32_derivation.insert(a.pubkey.inner, origin);
                }
            }
        }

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
        let mut change = None;
        let mut external_amount = 0;
        let flow_outputs = outs
            .iter()
            .enumerate()
            .map(|(vout, (spk, a, rec))| {
                let owner = match rec {
                    None => {
                        let addr = change_addr.unwrap_or(inputs[0].addr);
                        change = Some((vout, addr));
                        Owner::Mine {
                            addr,
                            compartment: req.compartment,
                            change: true,
                        }
                    }
                    Some(_) => match self.by_spk.get(spk) {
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
                && compartment != req.compartment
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
        if req.fee_rate > req.policy.warn_fee_rate {
            warnings.push(format!("Very high fee rate: {:.1} sat/vB.", req.fee_rate));
        }
        if external_amount > 0
            && fee as f64 * 100.0 > external_amount as f64 * req.policy.warn_fee_percent
        {
            warnings.push(format!(
                "Fee is {:.1}% of the amount sent.",
                fee as f64 * 100.0 / external_amount as f64
            ));
        }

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
            compartment: req.compartment,
            change,
            external_amount,
            mixed,
            warnings,
        })
    }

    /// The account that receives change for a spend starting with `coin`:
    /// the coin's own account, else the first native segwit account, else any.
    fn change_keychain(&self, coin: &Utxo) -> Option<KeychainId> {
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
