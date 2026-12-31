//! Sweeping: every coin of some single keys (a brain wallet) to one
//! address, in one transaction, the fee taken from the amount.

use bitcoin::absolute::LockTime;
use bitcoin::psbt::Psbt;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};

use crate::types::{
    MAX_STANDARD_VBYTES, ScriptType, fee_rate_ok, mature, output_vbytes, tx_overhead_vbytes,
};

/// A coin to sweep: its outpoint, whole parent, and the key and script
/// type that spend it.
#[derive(Clone, Debug)]
pub struct SweepCoin {
    pub outpoint: OutPoint,
    pub parent: Transaction,
    pub key: PublicKey,
    pub script_type: ScriptType,
    /// Confirmed in this block.
    pub height: Option<u32>,
}

impl SweepCoin {
    fn value(&self) -> u64 {
        let out = self.parent.output.get(self.outpoint.vout as usize);
        out.map_or(0, |o| o.value.to_sat())
    }

    fn vbytes(&self) -> f64 {
        // An uncompressed key is 32 bytes longer.
        self.script_type.input_vbytes() + if self.key.compressed { 0.0 } else { 32.0 }
    }
}

#[derive(Debug)]
pub struct Sweep {
    pub psbt: Psbt,
    pub total: u64,
    pub fee: u64,
    pub vsize: f64,
    /// Coins left for another sweep: one transaction has no room for them.
    pub left: usize,
    /// Mined coins that cannot be spent yet, left out.
    pub immature: usize,
}

/// One transaction moving `coins` to `to` at `fee_rate` sat/vB
/// (replaceable; anti fee sniping with `tip`): all that can be spent, or the
/// largest ones if they are too many for one transaction.
pub fn build(coins: &[SweepCoin], to: &Address, fee_rate: f64, tip: u32) -> Result<Sweep, String> {
    if coins.is_empty() {
        return Err("nothing to sweep".into());
    }
    if !fee_rate_ok(fee_rate) {
        return Err(crate::builder::BuildError::FeeRate.to_string());
    }
    let spk = to.script_pubkey();
    let mut ready: Vec<&SweepCoin> = coins
        .iter()
        .filter(|c| mature(c.parent.is_coinbase(), c.height, tip))
        .collect();
    let immature = coins.len() - ready.len();
    if ready.is_empty() {
        return Err("these coins were just mined: they can be spent after 100 blocks".into());
    }
    let all = ready.len();
    let mut room = MAX_STANDARD_VBYTES - tx_overhead_vbytes(true, all, 1) - output_vbytes(&spk);
    if ready.iter().map(|c| c.vbytes()).sum::<f64>() > room {
        ready.sort_by_key(|c| std::cmp::Reverse(c.value()));
        ready.retain(|c| {
            room -= c.vbytes();
            room >= 0.0
        });
    }
    let left = all - ready.len();
    let coins = ready;
    let mut total = 0u64;
    let mut prevouts = Vec::new();
    for c in &coins {
        let out = c
            .parent
            .output
            .get(c.outpoint.vout as usize)
            .ok_or("a coin its parent does not have")?;
        if c.parent.compute_txid() != c.outpoint.txid {
            return Err("a parent that does not match its coin".into());
        }
        if !crate::types::amounts_valid(&c.parent) {
            return Err("a coin with an impossible amount".into());
        }
        total = total
            .checked_add(out.value.to_sat())
            .filter(|t| *t <= bitcoin::Amount::MAX_MONEY.to_sat())
            .ok_or("the coins add up to an impossible amount")?;
        prevouts.push(out.clone());
    }
    let segwit = coins.iter().any(|c| c.script_type.is_segwit());
    let vsize = tx_overhead_vbytes(segwit, coins.len(), 1)
        + coins.iter().map(|c| c.vbytes()).sum::<f64>()
        + output_vbytes(&spk);
    let fee = (vsize * fee_rate).ceil() as u64;
    let dust = spk.minimal_non_dust().to_sat();
    if total < fee + dust {
        return Err(format!(
            "{total} sat is too little to sweep: the fee alone is {fee} sat"
        ));
    }
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_height(tip).unwrap_or(LockTime::ZERO),
        input: coins
            .iter()
            .map(|c| TxIn {
                previous_output: c.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(total - fee),
            script_pubkey: spk,
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| e.to_string())?;
    for (i, c) in coins.iter().enumerate() {
        let pin = &mut psbt.inputs[i];
        pin.non_witness_utxo = Some(c.parent.clone());
        if c.script_type.is_segwit() {
            pin.witness_utxo = Some(prevouts[i].clone());
        }
        if c.script_type == ScriptType::P2tr {
            pin.tap_internal_key = Some(c.key.inner.x_only_public_key().0);
        }
    }
    Ok(Sweep {
        psbt,
        total,
        fee,
        vsize,
        left,
        immature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::Secrets;
    use bitcoin::hashes::Hash;

    #[test]
    fn sweeps_compressed_and_uncompressed_keys() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(
            &bitcoin::hashes::sha256::Hash::hash(b"correct horse battery staple").to_byte_array(),
        )
        .unwrap();
        let c = bitcoin::PrivateKey::new(sk, bitcoin::Network::Bitcoin);
        let mut u = c;
        u.compressed = false;
        let net = bitcoin::Network::Bitcoin;
        let mut coins = Vec::new();
        for (n, (k, st)) in [
            (c, ScriptType::P2pkh),
            (u, ScriptType::P2pkh),
            (c, ScriptType::P2wpkh),
        ]
        .into_iter()
        .enumerate()
        {
            let pk = k.public_key(&secp);
            let parent = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(
                        bitcoin::Txid::from_byte_array([n as u8; 32]),
                        0,
                    ),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(30_000),
                    script_pubkey: st.address(&secp, &pk, net).unwrap().script_pubkey(),
                }],
            };
            coins.push(SweepCoin {
                outpoint: OutPoint::new(parent.compute_txid(), 0),
                parent,
                key: pk,
                script_type: st,
                height: Some(800_000),
            });
        }
        let to = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
            .parse::<Address<_>>()
            .unwrap()
            .assume_checked();
        let mut s = build(&coins, &to, 2.0, 900_000).unwrap();
        assert_eq!(s.total, 90_000);
        let mut secrets = Secrets::empty();
        secrets.imported = vec![c, u];
        let r = crate::device::review(&s.psbt, &secrets, net).unwrap();
        assert!(r.inputs.iter().all(|i| i.ours.is_some()));
        assert_eq!(r.fee, s.fee);
        assert_eq!(crate::device::sign(&mut s.psbt, &secrets, net).unwrap(), 3);
        let tx = s.psbt.clone().extract_tx_unchecked_fee_rate();
        tx.verify(|op| {
            coins
                .iter()
                .find(|c| c.outpoint == *op)
                .map(|c| c.parent.output[0].clone())
        })
        .expect("valid");
        assert!((tx.vsize() as f64 - s.vsize).abs() < 4.0);
        assert!(
            build(&coins[..1], &to, 200.0, 0).is_err(),
            "fee above the amount"
        );
        assert!(build(&coins, &to, f64::NAN, 0).is_err());

        // More than fit in one transaction: the largest first, the others
        // counted.
        let mut parent = coins[2].parent.clone();
        let out = parent.output[0].clone();
        parent.output = (0..1_600)
            .map(|n| TxOut {
                value: Amount::from_sat(1_000 + n),
                ..out.clone()
            })
            .collect();
        let txid = parent.compute_txid();
        let many: Vec<SweepCoin> = (0..1_600)
            .map(|n| SweepCoin {
                outpoint: OutPoint::new(txid, n),
                parent: parent.clone(),
                ..coins[2].clone()
            })
            .collect();
        let s = build(&many, &to, 1.0, 900_000).unwrap();
        let n = s.psbt.inputs.len();
        assert!(s.left > 0 && n + s.left == 1_600);
        assert!(s.vsize <= MAX_STANDARD_VBYTES && s.vsize > MAX_STANDARD_VBYTES - 100.0);
        assert_eq!(
            s.total,
            (1_600 - n as u64..1_600).map(|n| 1_000 + n).sum::<u64>()
        );

        // Mined coins wait for 100 confirmations.
        let mut mined = coins[2].clone();
        mined.parent.input[0].previous_output = OutPoint::null();
        mined.outpoint = OutPoint::new(mined.parent.compute_txid(), 0);
        let both = [coins[0].clone(), mined.clone()];
        let s = build(&both, &to, 1.0, 800_098).unwrap();
        assert_eq!((s.immature, s.psbt.inputs.len()), (1, 1));
        assert!(build(&[mined], &to, 1.0, 800_098).is_err());
        assert_eq!(build(&both, &to, 1.0, 800_099).unwrap().immature, 0);
    }
}
