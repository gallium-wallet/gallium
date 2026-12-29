//! The signing test: before a new wallet shows its first address, each of
//! its keys at hand signs for a coin at that address, so no wallet is
//! made that could receive and not spend.
//!
//! The coin is made up: it is on no chain, so the transaction can never
//! be valid, and it pays back to the wallet itself. Everything else is as
//! in a real spend: the wallet's own address, its keys' real paths, and
//! the calls that sign real transactions. The same code tests every kind
//! of device, and the keys the signer holds.

use bitcoin::bip32::Fingerprint;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{
    Amount, OutPoint, Psbt, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness, absolute, transaction,
};
use gallium_core::keys::{AddrPath, KeychainId, KeychainKind};
use gallium_core::multisig::Policy;
use gallium_core::secrets::Secrets;
use gallium_core::types::ScriptType;
use gallium_core::wallet::{AddressInfo, Wallet};

use crate::{Driver, Error, Multisig, Ui};

/// The made-up coin's amount, all of it paid back: the smallest there is
/// and no fee, so a device's screen shows nothing that looks like a loss.
const COIN: Amount = Amount::ONE_SAT;

/// One transaction to sign as a test: a coin at the first address of some
/// of a wallet's accounts.
#[derive(Clone, Debug)]
pub struct Proof {
    /// What the key's holder signs.
    pub psbt: Psbt,
    /// The addresses its inputs spend, for messages.
    what: Vec<String>,
    needs: Vec<Need>,
    network: bitcoin::Network,
    /// The multisig it spends from, as devices need it.
    multisig: Option<Policy>,
}

/// Whose signature an input must get.
#[derive(Clone, Debug)]
struct Need {
    script_type: ScriptType,
    /// Single-key: the address's key. Multisig: the tested holder's.
    keys: Vec<PublicKey>,
}

/// The first receive address of an account; every address of a kept
/// private key.
fn first(w: &Wallet, kc: KeychainId) -> Vec<&AddressInfo> {
    w.addresses()
        .iter()
        .filter(|a| {
            a.keychain == kc
                && match a.path {
                    AddrPath::Derived { change, index } => !change && index == 0,
                    AddrPath::Imported => true,
                    AddrPath::Watched => false,
                }
        })
        .collect()
}

impl Proof {
    /// A test spending from the accounts `kcs` of `w`. For a multisig,
    /// `holder` is the master fingerprint of the key tested.
    pub fn new(
        w: &Wallet,
        kcs: &[KeychainId],
        holder: Option<Fingerprint>,
    ) -> Result<Proof, String> {
        let mut coins = Vec::new();
        let mut back = Vec::new();
        let mut needs = Vec::new();
        let mut what = Vec::new();
        let mut multisig = None;
        for &kc in kcs {
            let k = w
                .keychains()
                .iter()
                .find(|k| k.id == kc)
                .ok_or("no such account")?;
            let from = first(w, kc);
            if from.is_empty() {
                return Err(format!("{} has no address to test", k.name));
            }
            if let KeychainKind::Multisig(p) = &k.kind {
                multisig = Some(p.clone());
            }
            for a in from {
                let keys: Vec<PublicKey> = match w.multisig_info(a.id) {
                    Some((_, keys)) => keys
                        .into_iter()
                        .filter(|(_, fp, _)| Some(*fp) == holder)
                        .map(|(pk, ..)| pk)
                        .collect(),
                    None => a.pubkey.into_iter().collect(),
                };
                if keys.is_empty() {
                    return Err(format!("no key to test for {}", a.address));
                }
                needs.push(Need {
                    script_type: a.script_type,
                    keys,
                });
                what.push(a.address.to_string());
                coins.push(a.spk.clone());
                // Back to its first change address, which devices know as
                // the wallet's own (a kept key has only its address).
                let change = w.addresses().iter().find(|c| {
                    c.keychain == kc
                        && c.path
                            == AddrPath::Derived {
                                change: true,
                                index: 0,
                            }
                });
                back.push(change.map_or(&a.spk, |c| &c.spk).clone());
            }
        }
        Ok(Proof {
            psbt: psbt(w, &coins, &back)?,
            what,
            needs,
            network: w.network(),
            multisig,
        })
    }

    /// The tests of all of `w`'s accounts: one each, as devices with a
    /// screen sign for one account at a time, or `together` in one.
    pub fn all(
        w: &Wallet,
        holder: Option<Fingerprint>,
        together: bool,
    ) -> Result<Vec<Proof>, String> {
        let kcs: Vec<KeychainId> = w
            .keychains()
            .iter()
            .filter(|k| match (&k.kind, holder) {
                (KeychainKind::Multisig(p), Some(fp)) => crate::own_key(p, fp).is_some(),
                (KeychainKind::Watched { .. } | KeychainKind::Multisig(_), _) => false,
                (_, holder) => holder.is_none(),
            })
            .map(|k| k.id)
            .collect();
        if kcs.is_empty() {
            return Err("nothing to test".into());
        }
        if together {
            return Ok(vec![Proof::new(w, &kcs, holder)?]);
        }
        kcs.iter().map(|k| Proof::new(w, &[*k], holder)).collect()
    }

    /// Checks that `signed` is this very transaction and every input has a
    /// valid signature of the key tested.
    pub fn check(&self, signed: &Psbt) -> Result<(), String> {
        let secp = Secp256k1::verification_only();
        let mut p = self.psbt.clone();
        gallium_core::device::take_signatures(&mut p, signed).map_err(|e| e.to_string())?;
        crate::check_signatures(&p)
            .map_err(|i| format!("the signature for {} does not verify", self.what[i]))?;
        // A multisig's one signature, counted before the finalizer packs
        // those that are enough into the witness.
        let partial: Vec<bool> = p
            .inputs
            .iter()
            .zip(&self.needs)
            .map(|(pin, n)| n.keys.iter().any(|k| pin.partial_sigs.contains_key(k)))
            .collect();
        gallium_core::device::finalize(&mut p);
        let mut tx = p.unsigned_tx.clone();
        for (txin, pin) in tx.input.iter_mut().zip(&p.inputs) {
            txin.witness = pin.final_script_witness.clone().unwrap_or_default();
            txin.script_sig = pin.final_script_sig.clone().unwrap_or_default();
        }
        let parent = parent(&self.psbt);
        let prevouts: Vec<Option<TxOut>> = parent.into_iter().map(Some).collect();
        for (i, n) in self.needs.iter().enumerate() {
            let multi = ScriptType::MULTI.contains(&n.script_type);
            let input = &tx.input[i];
            if input.witness.is_empty() && input.script_sig.is_empty() {
                if multi && partial[i] {
                    continue;
                }
                return Err(format!("no signature for {}", self.what[i]));
            }
            let key = n.keys.first().filter(|_| !multi);
            gallium_core::verify::verify_input(&secp, &tx, i, &prevouts, n.script_type, key)
                .map_err(|e| format!("{}: {e}", self.what[i]))?;
        }
        Ok(())
    }
}

/// The outputs `p`'s inputs spend.
fn parent(p: &Psbt) -> Vec<TxOut> {
    p.unsigned_tx
        .input
        .iter()
        .zip(&p.inputs)
        .filter_map(|(txin, pin)| {
            pin.witness_utxo.clone().or_else(|| {
                let t = pin.non_witness_utxo.as_ref()?;
                t.output.get(txin.previous_output.vout as usize).cloned()
            })
        })
        .collect()
}

/// Spends made-up coins at `coins` to `back`, all of them `w`'s, with
/// everything a device needs in it as in a real spend.
fn psbt(w: &Wallet, coins: &[ScriptBuf], back: &[ScriptBuf]) -> Result<Psbt, String> {
    let tx = |input, output| Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input,
        output,
    };
    let spend = |previous_output| TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    };
    let pay = |value, to: &[ScriptBuf]| -> Vec<TxOut> {
        to.iter()
            .map(|s| TxOut {
                value,
                script_pubkey: s.clone(),
            })
            .collect()
    };
    // The coins' transaction spends an output of one that cannot exist:
    // its id is this text's hash, not a transaction's.
    let nothing = Txid::hash(b"Gallium signing test: no such transaction");
    let parent = tx(vec![spend(OutPoint::new(nothing, 0))], pay(COIN, coins));
    let id = parent.compute_txid();
    let inputs = (0u32..)
        .zip(coins)
        .map(|(n, _)| spend(OutPoint::new(id, n)))
        .collect();
    let mut p = Psbt::from_unsigned_tx(tx(inputs, pay(COIN, back))).map_err(|e| e.to_string())?;
    for (pin, out) in p.inputs.iter_mut().zip(&parent.output) {
        // As Gallium's own builder does: legacy inputs have only the
        // whole transaction, taproot ones only the output.
        let s = &out.script_pubkey;
        pin.witness_utxo = Some(out.clone());
        if !s.is_p2tr() {
            pin.non_witness_utxo = Some(parent.clone());
        }
    }
    w.fill_psbt(&mut p);
    w.describe_outputs(&mut p);
    for pin in &mut p.inputs {
        if pin
            .witness_utxo
            .as_ref()
            .is_some_and(|o| o.script_pubkey.is_p2pkh())
        {
            pin.witness_utxo = None;
        }
    }
    Ok(p)
}

/// Has the device sign `proofs` as it signs real transactions, and checks
/// what it signed. `name` is the multisig's, for devices that keep a list.
pub fn on_device(
    driver: &dyn Driver,
    proofs: &[Proof],
    name: &str,
    ui: &dyn Ui,
) -> Result<(), Error> {
    for p in proofs {
        if ui.cancelled() {
            return Err(Error::Cancelled);
        }
        let mut signed = p.psbt.clone();
        match &p.multisig {
            Some(policy) => {
                driver.sign_multisig(&mut signed, p.network, Multisig { name, policy }, ui)?
            }
            None => driver.sign(&mut signed, p.network, ui)?,
        }
        p.check(&signed).map_err(Error::Device)?;
    }
    Ok(())
}

/// Signs `proofs` with keys the signer holds, and checks the result.
pub fn with_secrets(proofs: &[Proof], secrets: &Secrets) -> Result<(), String> {
    for p in proofs {
        let mut signed = p.psbt.clone();
        gallium_core::device::sign(&mut signed, secrets, p.network).map_err(|e| e.to_string())?;
        p.check(&signed)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::Network;
    use gallium_core::types::Chain;

    use super::*;
    use crate::testing;

    const ALL: &str = "all all all all all all all all all all all all";
    const NET: Network = Network::Testnet;

    fn secrets(words: &str) -> Secrets {
        let mut s = Secrets::empty();
        s.master = Some(Box::new(testing::master(words, NET)));
        s
    }

    fn single() -> Wallet {
        let mut w = Wallet::seeded("Test", Chain::Testnet4);
        for t in ScriptType::ALL {
            w.add_account(t, 0, &secrets(ALL)).unwrap();
        }
        w
    }

    fn multi(st: ScriptType) -> Wallet {
        let mut w = Wallet::watch_only("Vault", Chain::Testnet4);
        w.add_multisig(testing::policy(ALL, NET, st)).unwrap();
        w
    }

    /// Every script type's first address is spent, one by one and
    /// together, back to the wallet; another seed signs nothing.
    #[test]
    fn single_key() {
        let w = single();
        assert_eq!(Proof::all(&w, None, false).unwrap().len(), 4);
        for together in [false, true] {
            let proofs = Proof::all(&w, None, together).unwrap();
            with_secrets(&proofs, &secrets(ALL)).unwrap();
            for p in &proofs {
                let outs = &p.psbt.unsigned_tx.output;
                assert!(outs.iter().all(|o| {
                    w.addr_by_spk(&o.script_pubkey)
                        .is_some_and(|a| a.is_change())
                }));
            }
            let e = with_secrets(&proofs, &secrets(testing::OTHERS[0])).unwrap_err();
            assert!(e.contains("no signature"), "{e}");
        }
    }

    /// Each multisig key is tested alone: another cosigner's signature
    /// does not pass for it.
    #[test]
    fn multisig_one_key_at_a_time() {
        for st in ScriptType::MULTI {
            let w = multi(st);
            for words in [ALL, testing::OTHERS[0], testing::OTHERS[1]] {
                let fp = testing::key(words, NET, st).fingerprint;
                let proofs = Proof::all(&w, Some(fp), false).unwrap();
                with_secrets(&proofs, &secrets(words)).unwrap();
                let other = if words == ALL {
                    testing::OTHERS[0]
                } else {
                    ALL
                };
                let e = with_secrets(&proofs, &secrets(other)).unwrap_err();
                assert!(e.contains("no signature"), "{e}");
            }
            assert!(Proof::all(&w, Some(Fingerprint::default()), false).is_err());
        }
    }

    /// Nothing signed, another transaction signed, or a signature that is
    /// not for this one: refused.
    #[test]
    fn bad_answers() {
        let w = single();
        for p in Proof::all(&w, None, false).unwrap() {
            assert!(p.check(&p.psbt).is_err());
            let mut other = p.psbt.clone();
            other.unsigned_tx.output[0].value = Amount::from_sat(2);
            gallium_core::device::sign(&mut other, &secrets(ALL), NET).unwrap();
            assert!(p.check(&other).is_err());
            // Its signatures moved onto the right transaction.
            other.unsigned_tx = p.psbt.unsigned_tx.clone();
            assert!(p.check(&other).is_err());
        }
    }
}
