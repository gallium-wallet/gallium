//! Signing. Every spend goes through a PSBT and a `Signer`; the software
//! signer below derives keys from the wallet only for the moment it signs.
//! Hardware and air-gapped signers implement the same trait later.

use bitcoin::ecdsa;
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::psbt::Psbt;
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{Keypair, Message};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot;
use bitcoin::{CompressedPublicKey, ScriptBuf, Transaction, TxOut, Witness};

use crate::builder::Draft;
use crate::types::ScriptType;
use crate::wallet::Wallet;

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("input {0} does not belong to this wallet")]
    NotMine(usize),
    #[error("key for input {0} does not match its address")]
    KeyMismatch(usize),
    #[error("cannot compute signature hash: {0}")]
    Sighash(String),
    #[error("change output does not belong to this wallet")]
    BadChange,
    #[error("PSBT is not fully signed")]
    Incomplete,
}

pub trait Signer {
    fn name(&self) -> String;
    /// Signs and finalizes every input it can.
    fn sign(&self, wallet: &Wallet, psbt: &mut Psbt, prevouts: &[TxOut]) -> Result<(), SignError>;
}

/// Signs with keys held by the wallet itself.
pub struct SoftwareSigner;

impl Signer for SoftwareSigner {
    fn name(&self) -> String {
        "This computer".into()
    }

    fn sign(&self, wallet: &Wallet, psbt: &mut Psbt, prevouts: &[TxOut]) -> Result<(), SignError> {
        let secp = &wallet.secp;
        let unsigned = psbt.unsigned_tx.clone();
        let mut cache = SighashCache::new(&unsigned);
        let sh = |e: &dyn std::fmt::Display| SignError::Sighash(e.to_string());

        for (i, prev) in prevouts.iter().enumerate() {
            let &addr_id = wallet
                .by_spk
                .get(&prev.script_pubkey)
                .ok_or(SignError::NotMine(i))?;
            let info = &wallet.addrs[addr_id];
            let kc = &wallet.keychains[info.keychain as usize];
            let sk = kc
                .private_key(secp, info.path)
                .ok_or(SignError::NotMine(i))?;
            let pk = sk.public_key(secp);
            if pk != info.pubkey {
                return Err(SignError::KeyMismatch(i));
            }
            let ecdsa_sig = |hash: [u8; 32]| ecdsa::Signature {
                signature: secp.sign_ecdsa(&Message::from_digest(hash), &sk.inner),
                sighash_type: EcdsaSighashType::All,
            };
            let input = &mut psbt.inputs[i];
            match info.script_type {
                ScriptType::P2pkh => {
                    let h = cache
                        .legacy_signature_hash(
                            i,
                            &prev.script_pubkey,
                            EcdsaSighashType::All.to_u32(),
                        )
                        .map_err(|e| sh(&e))?;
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
                        CompressedPublicKey::try_from(pk).map_err(|_| SignError::KeyMismatch(i))?;
                    let wpkh = ScriptBuf::new_p2wpkh(&cpk.wpubkey_hash());
                    let h = cache
                        .p2wpkh_signature_hash(i, &wpkh, prev.value, EcdsaSighashType::All)
                        .map_err(|e| sh(&e))?;
                    let sig = ecdsa_sig(h.to_byte_array());
                    input.final_script_witness = Some(Witness::p2wpkh(&sig, &pk.inner));
                    if info.script_type == ScriptType::P2shP2wpkh {
                        let redeem = PushBytesBuf::try_from(wpkh.to_bytes()).expect("22 bytes");
                        input.final_script_sig =
                            Some(Builder::new().push_slice(redeem).into_script());
                    }
                }
                ScriptType::P2tr => {
                    let h = cache
                        .taproot_key_spend_signature_hash(
                            i,
                            &Prevouts::All(prevouts),
                            TapSighashType::Default,
                        )
                        .map_err(|e| sh(&e))?;
                    let keypair = Keypair::from_secret_key(secp, &sk.inner);
                    let tweaked = keypair.tap_tweak(secp, None);
                    let sig = secp.sign_schnorr(
                        &Message::from_digest(h.to_byte_array()),
                        &tweaked.to_keypair(),
                    );
                    input.final_script_witness =
                        Some(Witness::p2tr_key_spend(&taproot::Signature {
                            signature: sig,
                            sighash_type: TapSighashType::Default,
                        }));
                }
            }
        }
        Ok(())
    }
}

impl Wallet {
    /// Verifies the draft's change really is ours, signs it with `signer`,
    /// and hands out the change address to the draft's compartment.
    pub fn sign_draft(
        &mut self,
        draft: &Draft,
        signer: &dyn Signer,
    ) -> Result<Transaction, SignError> {
        if let Some((vout, addr)) = draft.change {
            // Re-derive the change key from the keychain: proves we can spend it.
            let info = &self.addrs[addr];
            let kc = &self.keychains[info.keychain as usize];
            let pk = kc
                .public_key(&self.secp, info.path)
                .ok_or(SignError::BadChange)?;
            let spk = info
                .script_type
                .address(&self.secp, &pk, self.network())
                .ok_or(SignError::BadChange)?
                .script_pubkey();
            if spk != draft.psbt.unsigned_tx.output[vout].script_pubkey || spk != info.spk {
                return Err(SignError::BadChange);
            }
        }
        let mut psbt = draft.psbt.clone();
        signer.sign(self, &mut psbt, &draft.prevouts)?;
        if psbt
            .inputs
            .iter()
            .any(|i| i.final_script_sig.is_none() && i.final_script_witness.is_none())
        {
            return Err(SignError::Incomplete);
        }
        let tx = psbt.extract_tx_unchecked_fee_rate();
        if let Some((_, addr)) = draft.change {
            if !self.addrs[addr].revealed {
                self.mark_revealed(addr, draft.compartment);
            }
            self.recompute();
        }
        Ok(tx)
    }
}
