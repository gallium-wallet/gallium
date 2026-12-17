//! Signing from a PSBT alone, the way a hardware wallet does it.
//!
//! The signer process has no wallet, no address list and no network: only
//! the PSBT and its secrets. Everything it shows and signs is worked out
//! here from the PSBT and checked against its own keys:
//!
//! - an input is ours only if a derivation path in the PSBT, with our
//!   master fingerprint, derives to a key whose script is the input's
//!   previous output (or an imported key's script matches);
//! - input amounts come from the full parent transaction, whose txid must
//!   match (required for every non-taproot input; taproot signatures commit
//!   to all amounts);
//! - an output is ours only if its derivation path derives, with our keys,
//!   to exactly that output's script; it is change if that path is on the
//!   internal (`…/1/n`) chain, else a payment to one of our own addresses.

use bitcoin::bip32::{DerivationPath, Fingerprint};
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::psbt::{Input, Psbt};
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{All, Keypair, Message, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{
    Address, CompressedPublicKey, Network, OutPoint, PrivateKey, PublicKey, ScriptBuf, Transaction,
    TxOut, Witness, ecdsa, taproot,
};

use crate::secrets::Secrets;
use crate::types::ScriptType;

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("input {0}: the full parent transaction is missing (needed to know the amount)")]
    MissingParent(usize),
    #[error("input {0}: the parent transaction does not match the input (wrong txid)")]
    ParentMismatch(usize),
    #[error("input {0}: previous output missing")]
    MissingPrevout(usize),
    #[error("outputs add up to more than the inputs")]
    Overspend,
    #[error("signing input {0}: {1}")]
    Sign(usize, String),
}

#[derive(Clone, Debug)]
pub struct ReviewInput {
    pub outpoint: OutPoint,
    pub amount: u64,
    /// Derivation path (or "imported key") if this signer can sign it.
    pub ours: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ReviewOutput {
    pub address: String,
    pub amount: u64,
    /// Derivation path, if this output is proven to pay our own keys.
    pub ours: Option<String>,
    /// Proven ours and on the internal (change) chain.
    pub change: bool,
}

/// What the device shows before signing.
#[derive(Clone, Debug)]
pub struct Review {
    pub inputs: Vec<ReviewInput>,
    pub outputs: Vec<ReviewOutput>,
    pub fee: u64,
    /// Estimated size once signed, for the fee rate.
    pub vsize: f64,
    pub rbf: bool,
}

impl Review {
    /// Amount leaving this signer's keys (outputs not proven ours).
    pub fn sending(&self) -> u64 {
        self.outputs
            .iter()
            .filter(|o| o.ours.is_none())
            .map(|o| o.amount)
            .sum()
    }

    /// Amount paid to our own addresses other than change.
    pub fn to_self(&self) -> u64 {
        self.outputs
            .iter()
            .filter(|o| o.ours.is_some() && !o.change)
            .map(|o| o.amount)
            .sum()
    }

    pub fn foreign_inputs(&self) -> usize {
        self.inputs.iter().filter(|i| i.ours.is_none()).count()
    }
}

fn master_fp(secp: &Secp256k1<All>, s: &Secrets) -> Option<Fingerprint> {
    s.master.as_ref().map(|m| m.fingerprint(secp))
}

fn derive(secp: &Secp256k1<All>, s: &Secrets, path: &DerivationPath) -> Option<PrivateKey> {
    let mut x = s.master.as_ref()?.derive_priv(secp, path).ok()?;
    let k = x.to_priv();
    x.private_key.non_secure_erase();
    Some(k)
}

fn script_of(
    secp: &Secp256k1<All>,
    st: ScriptType,
    pk: &PublicKey,
    net: Network,
) -> Option<ScriptBuf> {
    st.address(secp, pk, net).map(|a| a.script_pubkey())
}

/// The key this signer holds for a script, if any: (key, type, origin).
fn key_for(
    secp: &Secp256k1<All>,
    s: &Secrets,
    input_paths: &[(PublicKey, Fingerprint, DerivationPath)],
    spk: &ScriptBuf,
    net: Network,
) -> Option<(PrivateKey, ScriptType, String)> {
    let fp = master_fp(secp, s);
    for (pk, f, path) in input_paths {
        if Some(*f) != fp {
            continue;
        }
        let Some(mut k) = derive(secp, s, path) else {
            continue;
        };
        // Compare x-only keys (taproot origins carry no parity); the script
        // comparison below is exact.
        if k.public_key(secp).inner.x_only_public_key().0 != pk.inner.x_only_public_key().0 {
            k.inner.non_secure_erase();
            continue;
        }
        for st in ScriptType::ALL {
            if script_of(secp, st, &k.public_key(secp), net).as_ref() == Some(spk) {
                return Some((k, st, format!("m/{path}")));
            }
        }
        k.inner.non_secure_erase();
    }
    for k in &s.imported {
        let pk = k.public_key(secp);
        for st in ScriptType::ALL {
            if script_of(secp, st, &pk, net).as_ref() == Some(spk) {
                return Some((*k, st, "imported key".into()));
            }
        }
    }
    None
}

/// Derivation paths a PSBT input or output carries (ECDSA and taproot).
fn paths(
    bip32: &std::collections::BTreeMap<
        bitcoin::secp256k1::PublicKey,
        (Fingerprint, DerivationPath),
    >,
    tap: &std::collections::BTreeMap<
        bitcoin::secp256k1::XOnlyPublicKey,
        (
            Vec<bitcoin::taproot::TapLeafHash>,
            (Fingerprint, DerivationPath),
        ),
    >,
) -> Vec<(PublicKey, Fingerprint, DerivationPath)> {
    let mut v: Vec<_> = bip32
        .iter()
        .map(|(pk, (f, p))| (PublicKey::new(*pk), *f, p.clone()))
        .collect();
    // Taproot origins name the x-only key; both parities are tried by
    // comparing x-only keys below (derive() result is matched by script).
    for (xonly, (_, (f, p))) in tap {
        let pk = bitcoin::secp256k1::PublicKey::from_x_only_public_key(
            *xonly,
            bitcoin::secp256k1::Parity::Even,
        );
        v.push((PublicKey::new(pk), *f, p.clone()));
    }
    v
}

fn input_paths(i: &Input) -> Vec<(PublicKey, Fingerprint, DerivationPath)> {
    paths(&i.bip32_derivation, &i.tap_key_origins)
}

/// The previous output of input `i`, checked against its parent.
fn prevout(psbt: &Psbt, i: usize) -> Result<TxOut, DeviceError> {
    let op = psbt.unsigned_tx.input[i].previous_output;
    let input = &psbt.inputs[i];
    if let Some(parent) = &input.non_witness_utxo {
        if parent.compute_txid() != op.txid {
            return Err(DeviceError::ParentMismatch(i));
        }
        let out = parent
            .output
            .get(op.vout as usize)
            .cloned()
            .ok_or(DeviceError::MissingPrevout(i))?;
        if input.witness_utxo.as_ref().is_some_and(|w| *w != out) {
            return Err(DeviceError::ParentMismatch(i));
        }
        return Ok(out);
    }
    match &input.witness_utxo {
        // Taproot signatures commit to every input amount: safe without parent.
        Some(w) if w.script_pubkey.is_p2tr() => Ok(w.clone()),
        Some(_) => Err(DeviceError::MissingParent(i)),
        None => Err(DeviceError::MissingPrevout(i)),
    }
}

/// Everything the device needs to show, worked out from the PSBT.
pub fn review(psbt: &Psbt, s: &Secrets, net: Network) -> Result<Review, DeviceError> {
    let secp = Secp256k1::new();
    let tx: &Transaction = &psbt.unsigned_tx;
    let mut inputs = Vec::new();
    let mut total_in = 0u64;
    let mut vsize = 10.5
        + tx.output
            .iter()
            .map(|o| 9.0 + o.script_pubkey.len() as f64)
            .sum::<f64>();
    for i in 0..tx.input.len() {
        let prev = prevout(psbt, i)?;
        total_in += prev.value.to_sat();
        let ours = key_for(
            &secp,
            s,
            &input_paths(&psbt.inputs[i]),
            &prev.script_pubkey,
            net,
        )
        .map(|(mut k, st, origin)| {
            k.inner.non_secure_erase();
            vsize += st.input_vbytes();
            origin
        });
        if ours.is_none() {
            vsize += 68.0;
        }
        inputs.push(ReviewInput {
            outpoint: tx.input[i].previous_output,
            amount: prev.value.to_sat(),
            ours,
        });
    }
    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let fee = total_in
        .checked_sub(total_out)
        .ok_or(DeviceError::Overspend)?;
    let outputs = tx
        .output
        .iter()
        .zip(&psbt.outputs)
        .map(|(o, meta)| {
            let ours = key_for(
                &secp,
                s,
                &paths(&meta.bip32_derivation, &meta.tap_key_origins),
                &o.script_pubkey,
                net,
            )
            .map(|(mut k, _, origin)| {
                k.inner.non_secure_erase();
                origin
            });
            // Change: a derived key on the internal chain (…/1/n). Imported
            // keys are ours but never change.
            let change = ours.as_deref().is_some_and(|p| {
                let parts: Vec<&str> = p.split('/').collect();
                p.starts_with("m/") && parts.len() >= 2 && parts[parts.len() - 2] == "1"
            });
            ReviewOutput {
                address: Address::from_script(&o.script_pubkey, net)
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| format!("script {}", o.script_pubkey)),
                amount: o.value.to_sat(),
                ours,
                change,
            }
        })
        .collect();
    Ok(Review {
        inputs,
        outputs,
        fee,
        vsize,
        rbf: tx.is_explicitly_rbf(),
    })
}

/// Signs and finalizes every input this signer owns. Returns how many.
pub fn sign(psbt: &mut Psbt, s: &Secrets, net: Network) -> Result<usize, DeviceError> {
    let secp = Secp256k1::new();
    let n = psbt.unsigned_tx.input.len();
    let prevouts = (0..n)
        .map(|i| prevout(psbt, i))
        .collect::<Result<Vec<_>, _>>()?;
    let unsigned = psbt.unsigned_tx.clone();
    let mut cache = SighashCache::new(&unsigned);
    let mut signed = 0;
    for (i, prev) in prevouts.iter().enumerate() {
        let Some((mut sk, st, _)) = key_for(
            &secp,
            s,
            &input_paths(&psbt.inputs[i]),
            &prev.script_pubkey,
            net,
        ) else {
            continue;
        };
        let r = sign_input(
            &secp,
            &mut cache,
            i,
            &prevouts,
            st,
            &sk,
            &mut psbt.inputs[i],
        );
        sk.inner.non_secure_erase();
        r.map_err(|e| DeviceError::Sign(i, e))?;
        signed += 1;
    }
    Ok(signed)
}

/// Signs one input of type `st` with `sk` and writes the final script/witness.
pub(crate) fn sign_input(
    secp: &Secp256k1<All>,
    cache: &mut SighashCache<&Transaction>,
    i: usize,
    prevouts: &[TxOut],
    st: ScriptType,
    sk: &PrivateKey,
    input: &mut Input,
) -> Result<(), String> {
    let prev = &prevouts[i];
    let pk = sk.public_key(secp);
    let ecdsa_sig = |hash: [u8; 32]| ecdsa::Signature {
        signature: secp.sign_ecdsa(&Message::from_digest(hash), &sk.inner),
        sighash_type: EcdsaSighashType::All,
    };
    match st {
        ScriptType::P2pkh => {
            let h = cache
                .legacy_signature_hash(i, &prev.script_pubkey, EcdsaSighashType::All.to_u32())
                .map_err(|e| e.to_string())?;
            let sig = ecdsa_sig(h.to_byte_array());
            let sig_bytes = PushBytesBuf::try_from(sig.to_vec()).expect("signature fits");
            input.final_script_sig = Some(
                Builder::new()
                    .push_slice(sig_bytes)
                    .push_key(&pk)
                    .into_script(),
            );
        }
        ScriptType::P2wpkh | ScriptType::P2shP2wpkh => {
            let cpk =
                CompressedPublicKey::try_from(pk).map_err(|_| "uncompressed key".to_string())?;
            let wpkh = ScriptBuf::new_p2wpkh(&cpk.wpubkey_hash());
            let h = cache
                .p2wpkh_signature_hash(i, &wpkh, prev.value, EcdsaSighashType::All)
                .map_err(|e| e.to_string())?;
            let sig = ecdsa_sig(h.to_byte_array());
            input.final_script_witness = Some(Witness::p2wpkh(&sig, &pk.inner));
            if st == ScriptType::P2shP2wpkh {
                let redeem = PushBytesBuf::try_from(wpkh.to_bytes()).expect("22 bytes");
                input.final_script_sig = Some(Builder::new().push_slice(redeem).into_script());
            }
        }
        ScriptType::P2tr => {
            let h = cache
                .taproot_key_spend_signature_hash(
                    i,
                    &Prevouts::All(prevouts),
                    TapSighashType::Default,
                )
                .map_err(|e| e.to_string())?;
            let mut keypair = Keypair::from_secret_key(secp, &sk.inner);
            let mut tweaked = keypair.tap_tweak(secp, None).to_keypair();
            let sig = secp.sign_schnorr(&Message::from_digest(h.to_byte_array()), &tweaked);
            input.final_script_witness = Some(Witness::p2tr_key_spend(&taproot::Signature {
                signature: sig,
                sighash_type: TapSighashType::Default,
            }));
            tweaked.non_secure_erase();
            keypair.non_secure_erase();
        }
    }
    Ok(())
}
