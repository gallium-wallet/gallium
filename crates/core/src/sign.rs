//! Signing. Every spend goes through a PSBT and a `Signer`; the software
//! signer below derives keys from the wallet only for the moment it signs.
//! Hardware and air-gapped signers implement the same trait later.

use bitcoin::psbt::Psbt;
use bitcoin::{Transaction, TxOut};

use crate::builder::Draft;
use crate::secrets::Secrets;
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
    #[error("{0}")]
    Psbt(String),
    #[error("the signer returned a different transaction")]
    Different,
}

pub trait Signer {
    fn name(&self) -> String;
    /// Signs and finalizes every input it can.
    fn sign(&self, wallet: &Wallet, psbt: &mut Psbt, prevouts: &[TxOut]) -> Result<(), SignError>;
}

/// Signs with keys from the wallet's vault, unlocked for this operation.
pub struct SoftwareSigner<'a> {
    pub secrets: &'a Secrets,
}

impl Signer for SoftwareSigner<'_> {
    fn name(&self) -> String {
        "This computer".into()
    }

    /// Signs from the PSBT alone (as the separate signer process will),
    /// so the PSBT is proven to carry everything a hardware wallet needs.
    fn sign(&self, wallet: &Wallet, psbt: &mut Psbt, _prevouts: &[TxOut]) -> Result<(), SignError> {
        crate::device::sign(psbt, self.secrets, wallet.network())
            .map_err(|e| SignError::Sighash(e.to_string()))?;
        Ok(())
    }
}

impl Wallet {
    /// Verifies the draft's change really is ours, by re-deriving its key
    /// from the keychain. Needs no secrets: run it before asking a signer.
    pub fn check_change(&self, draft: &Draft) -> Result<(), SignError> {
        for &(vout, addr) in &draft.change {
            let info = &self.addrs[addr];
            let kc = &self.keychains[info.keychain as usize];
            let spk = match info.path {
                crate::keys::AddrPath::Derived { change, index } => kc
                    .derive_address(&self.secp, change, index, self.network())
                    .ok_or(SignError::BadChange)?
                    .0
                    .script_pubkey(),
                _ => {
                    let pk = kc
                        .public_key(&self.secp, info.path)
                        .ok_or(SignError::BadChange)?;
                    info.script_type
                        .address(&self.secp, &pk, self.network())
                        .ok_or(SignError::BadChange)?
                        .script_pubkey()
                }
            };
            if spk != draft.psbt.unsigned_tx.output[vout].script_pubkey || spk != info.spk {
                return Err(SignError::BadChange);
            }
        }
        Ok(())
    }

    /// Takes a PSBT signed by a signer for `draft`: it must be the same
    /// transaction, fully signed. Its change addresses are not used by this:
    /// see [`Wallet::hand_out_change`].
    pub fn finish_signed(&self, draft: &Draft, psbt: Psbt) -> Result<Transaction, SignError> {
        if psbt.unsigned_tx != draft.psbt.unsigned_tx {
            return Err(SignError::Different);
        }
        if psbt
            .inputs
            .iter()
            .any(|i| i.final_script_sig.is_none() && i.final_script_witness.is_none())
        {
            return Err(SignError::Incomplete);
        }
        Ok(psbt.extract_tx_unchecked_fee_rate())
    }

    /// The signed transaction of `draft` leaves the wallet (sent, or copied
    /// to be sent elsewhere): its change addresses are used from now on and
    /// belong to the draft's compartment. Not before, or payments given up
    /// after signing would push the next change past the gap limit.
    pub fn hand_out_change(&mut self, draft: &Draft) {
        let mut any = false;
        for &(_, addr) in &draft.change {
            // One handed out before to a payment that never went out goes to
            // this one's compartment.
            let a = &self.addrs[addr];
            if !a.revealed || (a.tx_count == 0 && a.compartment != draft.compartment) {
                self.mark_revealed(addr, draft.compartment);
                any = true;
            }
        }
        if any {
            self.recompute();
        }
    }

    /// Checks the change, signs with `signer`, finishes and hands out the
    /// change (see above): for a transaction that is sent next.
    pub fn sign_draft(
        &mut self,
        draft: &Draft,
        signer: &dyn Signer,
    ) -> Result<Transaction, SignError> {
        self.check_change(draft)?;
        let mut psbt = draft.psbt.clone();
        signer.sign(self, &mut psbt, &draft.prevouts)?;
        let tx = self.finish_signed(draft, psbt)?;
        self.hand_out_change(draft);
        Ok(tx)
    }
}
