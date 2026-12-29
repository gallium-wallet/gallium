//! Checks on data from a chain server, which is never trusted.
//!
//! - Transactions are identified by the txid the wallet computes itself, so
//!   a server cannot alter a transaction it sends.
//! - Input values come only from parent transactions whose computed txid
//!   matches the outpoint, so a server cannot lie about amounts or fees.
//! - An unconfirmed transaction spending this wallet's coins must carry valid
//!   signatures from this wallet's keys, so a server cannot invent spends
//!   (for example a fake "replacement" of our own transaction).
//! - Confirmed transactions will additionally need a merkle proof against
//!   proof-of-work-checked headers (milestone 2); a valid inclusion proof
//!   means miners already validated their signatures.

use bitcoin::hashes::Hash;
use bitcoin::key::TweakedPublicKey;
use bitcoin::script::Instruction;
use bitcoin::secp256k1::{Message, Secp256k1, Verification, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{CompressedPublicKey, PublicKey, ScriptBuf, Transaction, TxOut, ecdsa, taproot};

use crate::types::ScriptType;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    #[error("malformed signature data")]
    Malformed,
    #[error("signed by a different key")]
    WrongKey,
    #[error("invalid signature")]
    BadSignature,
    #[error("the values of the other inputs are unknown, so the signature cannot be checked")]
    MissingPrevouts,
}

fn pushes(script: &bitcoin::Script) -> Option<Vec<Vec<u8>>> {
    script
        .instructions()
        .map(|i| match i {
            Ok(Instruction::PushBytes(b)) => Some(b.as_bytes().to_vec()),
            _ => None,
        })
        .collect()
}

/// Whether every signature of input `i`, one that [`verify_input`] takes,
/// covers the whole transaction (`ALL`; taproot: also `DEFAULT`), so that
/// nobody could change its outputs since.
pub fn signs_all(tx: &Transaction, i: usize, st: ScriptType) -> bool {
    let Some(input) = tx.input.get(i) else {
        return false;
    };
    let all = |sig: &[u8]| sig.last() == Some(&(bitcoin::EcdsaSighashType::All as u8));
    let w: Vec<&[u8]> = input.witness.iter().collect();
    match st {
        ScriptType::P2pkh => pushes(&input.script_sig)
            .and_then(|p| p.first().map(|s| all(s)))
            .unwrap_or(false),
        ScriptType::P2wpkh | ScriptType::P2shP2wpkh => w.first().is_some_and(|s| all(s)),
        ScriptType::P2tr => w
            .first()
            .is_some_and(|s| s.len() == 64 || (s.len() == 65 && all(s))),
        ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => {
            w.len() > 2 && w[1..w.len() - 1].iter().all(|s| all(s))
        }
    }
}

/// Verifies that input `i` of `tx`, which spends `prevouts[i]` (an output of
/// this wallet with script type `st`), is validly signed by the key that
/// output pays: `pk`, or for a watched address (`None`) the key the input
/// reveals, which must hash to the output's script. `prevouts` must contain
/// every input's previous output for taproot.
pub fn verify_input<C: Verification>(
    secp: &Secp256k1<C>,
    tx: &Transaction,
    i: usize,
    prevouts: &[Option<TxOut>],
    st: ScriptType,
    pk: Option<&PublicKey>,
) -> Result<(), InputError> {
    let input = tx.input.get(i).ok_or(InputError::Malformed)?;
    let prev = prevouts
        .get(i)
        .cloned()
        .flatten()
        .ok_or(InputError::MissingPrevouts)?;
    let mut cache = SighashCache::new(tx);
    match st {
        ScriptType::P2pkh => {
            let p = pushes(&input.script_sig).ok_or(InputError::Malformed)?;
            let [sig, key] = p.as_slice() else {
                return Err(InputError::Malformed);
            };
            let key = PublicKey::from_slice(key).map_err(|_| InputError::Malformed)?;
            if pk.is_some_and(|pk| *pk != key)
                || ScriptBuf::new_p2pkh(&key.pubkey_hash()) != prev.script_pubkey
            {
                return Err(InputError::WrongKey);
            }
            let pk = &key;
            let sig = ecdsa::Signature::from_slice(sig).map_err(|_| InputError::Malformed)?;
            let h = cache
                .legacy_signature_hash(i, &prev.script_pubkey, sig.sighash_type.to_u32())
                .map_err(|_| InputError::Malformed)?;
            secp.verify_ecdsa(
                &Message::from_digest(h.to_byte_array()),
                &sig.signature,
                &pk.inner,
            )
            .map_err(|_| InputError::BadSignature)
        }
        ScriptType::P2wpkh | ScriptType::P2shP2wpkh => {
            let w: Vec<&[u8]> = input.witness.iter().collect();
            let [sig, key] = w.as_slice() else {
                return Err(InputError::Malformed);
            };
            let cpk = CompressedPublicKey::from_slice(key).map_err(|_| InputError::Malformed)?;
            if pk.is_some_and(|pk| PublicKey::from(cpk) != *pk) {
                return Err(InputError::WrongKey);
            }
            let wpkh = ScriptBuf::new_p2wpkh(&cpk.wpubkey_hash());
            let expected = if st == ScriptType::P2shP2wpkh {
                ScriptBuf::new_p2sh(&wpkh.script_hash())
            } else {
                wpkh.clone()
            };
            if expected != prev.script_pubkey {
                return Err(InputError::WrongKey);
            }
            if st == ScriptType::P2shP2wpkh {
                let p = pushes(&input.script_sig).ok_or(InputError::Malformed)?;
                if p.as_slice() != [wpkh.to_bytes()] {
                    return Err(InputError::Malformed);
                }
            } else if !input.script_sig.is_empty() {
                return Err(InputError::Malformed);
            }
            let sig = ecdsa::Signature::from_slice(sig).map_err(|_| InputError::Malformed)?;
            let h = cache
                .p2wpkh_signature_hash(i, &wpkh, prev.value, sig.sighash_type)
                .map_err(|_| InputError::Malformed)?;
            secp.verify_ecdsa(
                &Message::from_digest(h.to_byte_array()),
                &sig.signature,
                &cpk.0,
            )
            .map_err(|_| InputError::BadSignature)
        }
        ScriptType::P2tr => {
            // Key-path spend only: the witness is a single signature.
            let w: Vec<&[u8]> = input.witness.iter().collect();
            let [sig] = w.as_slice() else {
                return Err(InputError::Malformed);
            };
            let sig = taproot::Signature::from_slice(sig).map_err(|_| InputError::Malformed)?;
            let all: Vec<TxOut>;
            let pv = if matches!(
                sig.sighash_type,
                TapSighashType::AllPlusAnyoneCanPay
                    | TapSighashType::NonePlusAnyoneCanPay
                    | TapSighashType::SinglePlusAnyoneCanPay
            ) {
                Prevouts::One(i, prev.clone())
            } else {
                all = prevouts
                    .iter()
                    .cloned()
                    .collect::<Option<Vec<_>>>()
                    .ok_or(InputError::MissingPrevouts)?;
                Prevouts::All(&all)
            };
            let h = cache
                .taproot_key_spend_signature_hash(i, &pv, sig.sighash_type)
                .map_err(|_| InputError::Malformed)?;
            // The output key is in the script itself: OP_1 <32 bytes>.
            let bytes = prev.script_pubkey.as_bytes();
            if bytes.len() != 34 {
                return Err(InputError::Malformed);
            }
            let output_key =
                XOnlyPublicKey::from_slice(&bytes[2..]).map_err(|_| InputError::Malformed)?;
            // It must be our key, tweaked (watched addresses: the output
            // key itself is what signs).
            if let Some(pk) = pk {
                let expected = TweakedPublicKey::dangerous_assume_tweaked(output_key);
                let ours = ScriptBuf::new_p2tr(secp, pk.inner.x_only_public_key().0, None);
                if ours != ScriptBuf::new_p2tr_tweaked(expected) {
                    return Err(InputError::WrongKey);
                }
            }
            secp.verify_schnorr(
                &sig.signature,
                &Message::from_digest(h.to_byte_array()),
                &output_key,
            )
            .map_err(|_| InputError::BadSignature)
        }
        ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => {
            // Witness: empty, m signatures, the witness script; the script
            // must be the one the output commits to (ours, for our address).
            let w: Vec<&[u8]> = input.witness.iter().collect();
            let Some((ws, rest)) = w.split_last() else {
                return Err(InputError::Malformed);
            };
            let ws = ScriptBuf::from_bytes(ws.to_vec());
            if crate::multisig::script_pubkey(st, &ws).as_ref() != Some(&prev.script_pubkey) {
                return Err(InputError::WrongKey);
            }
            if st == ScriptType::P2shP2wshMulti {
                let wsh = ScriptBuf::new_p2wsh(&ws.wscript_hash());
                let p = pushes(&input.script_sig).ok_or(InputError::Malformed)?;
                if p.as_slice() != [wsh.to_bytes()] {
                    return Err(InputError::Malformed);
                }
            } else if !input.script_sig.is_empty() {
                return Err(InputError::Malformed);
            }
            let (m, keys) = crate::multisig::parse_script(&ws).ok_or(InputError::Malformed)?;
            let Some((empty, sigs)) = rest.split_first() else {
                return Err(InputError::Malformed);
            };
            if !empty.is_empty() || sigs.len() != m {
                return Err(InputError::Malformed);
            }
            // CHECKMULTISIG: signatures in key order, each key used once.
            let mut k = keys.iter();
            for s in sigs {
                let sig = ecdsa::Signature::from_slice(s).map_err(|_| InputError::Malformed)?;
                let h = cache
                    .p2wsh_signature_hash(i, &ws, prev.value, sig.sighash_type)
                    .map_err(|_| InputError::Malformed)?;
                let msg = Message::from_digest(h.to_byte_array());
                k.by_ref()
                    .find(|pk| secp.verify_ecdsa(&msg, &sig.signature, &pk.inner).is_ok())
                    .ok_or(InputError::BadSignature)?;
            }
            Ok(())
        }
    }
}
