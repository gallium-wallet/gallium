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
//!
//! Multisig inputs carry their witness script and every key's origin; the
//! signer adds a signature for each key it holds (several seeds may be in
//! one wallet) and finalizes the input once there are enough. A multisig
//! output is ours only if one of the wallet's own multisig policies (given
//! by the caller, never taken from the PSBT) derives exactly its script.

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::psbt::{Input, Psbt};
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{All, Keypair, Message, Secp256k1, Verification};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{
    Address, CompressedPublicKey, Network, OutPoint, PrivateKey, PublicKey, ScriptBuf, Transaction,
    TxOut, Witness, XOnlyPublicKey, ecdsa, taproot,
};

use crate::multisig;
use crate::secrets::{Secrets, derive_key};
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
    #[error("impossible amounts (above 21 million BTC)")]
    Amount,
    #[error(
        "input {0}: it asks for a signature that does not cover the whole transaction (its sighash type): refused"
    )]
    Sighash(usize),
    #[error("signing input {0}: {1}")]
    Sign(usize, String),
    #[error("input {0}: a finished signature that does not fit, or a kind not asked for: refused")]
    Signature(usize),
    #[error("the signed transaction is not the one that was reviewed")]
    NotSameTransaction,
    #[error("could not combine the signatures: {0}")]
    Combine(String),
}

#[derive(Clone, Debug)]
pub struct ReviewInput {
    pub outpoint: OutPoint,
    pub amount: u64,
    /// Derivation path (or "imported key") if this signer can sign it.
    pub ours: Option<String>,
    /// Multisig: (signatures once this signer has signed, signatures needed).
    pub sigs: Option<(usize, usize)>,
    /// Multisig: the keys that sign it here (master fingerprints), the
    /// signatures it had before, and how many keys the multisig has.
    pub signing: Vec<Fingerprint>,
    pub before: usize,
    pub keys: usize,
}

#[derive(Clone, Debug)]
pub struct ReviewOutput {
    pub address: String,
    pub amount: u64,
    /// Derivation path, if this output is proven to pay our own keys.
    pub ours: Option<String>,
    /// Proven ours and on the internal (change) chain.
    pub change: bool,
    /// The derivation path of a key of ours that is not an address of the
    /// wallet ([`Review::only_known`]): not `ours`, as no wallet looks there.
    pub stray: Option<String>,
    /// Bitcoin has no rules for this kind of address yet.
    pub no_rules: bool,
    /// Change that goes far past the last change address used
    /// ([`Review::mark_far`]).
    pub far: Option<crate::persist::FarChange>,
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

    /// Marks the change of `psbt`, the reviewed one, that `far` says goes to
    /// an address a restored wallet would not find.
    pub fn mark_far(
        &mut self,
        psbt: &Psbt,
        far: impl Fn(&ScriptBuf) -> Option<crate::persist::FarChange>,
    ) {
        for (o, out) in self.outputs.iter_mut().zip(&psbt.unsigned_tx.output) {
            if o.change {
                o.far = far(&out.script_pubkey);
            }
        }
    }

    /// Keeps as ours (and as change) only outputs of `psbt`, the reviewed
    /// one, that `known` says are the wallet's addresses. Any path under a
    /// key derives to a key of ours, so whoever made the PSBT could
    /// otherwise pass off as change coins sent where no wallet looks. The
    /// others count as leaving.
    pub fn only_known(&mut self, psbt: &Psbt, known: impl Fn(&ScriptBuf) -> bool) {
        for (o, out) in self.outputs.iter_mut().zip(&psbt.unsigned_tx.output) {
            if o.ours.is_some() && !known(&out.script_pubkey) {
                o.stray = o.ours.take();
                o.change = false;
            }
        }
    }
}

/// Whose keys a review looks for: a seed's (private keys, derived and
/// wiped) or a hardware wallet's accounts (extended public keys only).
trait Owner {
    /// Our public key at `path` under master `fp`, if we have it.
    fn pubkey(
        &self,
        secp: &Secp256k1<All>,
        fp: Fingerprint,
        path: &DerivationPath,
    ) -> Option<PublicKey>;
    /// Single imported keys (public side).
    fn imported(&self, secp: &Secp256k1<All>) -> Vec<PublicKey>;
    /// An old Electrum seed's fingerprint, if we hold one.
    fn old(&self) -> Option<Fingerprint> {
        None
    }
}

impl Owner for Secrets {
    fn pubkey(
        &self,
        secp: &Secp256k1<All>,
        fp: Fingerprint,
        path: &DerivationPath,
    ) -> Option<PublicKey> {
        let mut k = derive(secp, self, fp, path)?;
        let pk = k.public_key(secp);
        k.inner.non_secure_erase();
        Some(pk)
    }

    fn imported(&self, secp: &Secp256k1<All>) -> Vec<PublicKey> {
        self.imported.iter().map(|k| k.public_key(secp)).collect()
    }

    fn old(&self) -> Option<Fingerprint> {
        self.old.as_ref().map(|o| o.mpk.fingerprint())
    }
}

/// A hardware wallet's accounts as the signer knows them: master
/// fingerprint, the account's path from the master, its extended public
/// key. Keys below an account are derived from it (normal steps only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountXpub {
    pub fingerprint: Fingerprint,
    pub path: DerivationPath,
    pub xpub: Xpub,
}

/// An account a hardware wallet gave: its type and key with origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub script_type: crate::types::ScriptType,
    pub key: AccountXpub,
}

impl Account {
    /// The account number: the last step of the path (`84'/0'/3'` → 3).
    pub fn number(&self) -> u32 {
        match self.key.path.as_ref().last() {
            Some(
                bitcoin::bip32::ChildNumber::Hardened { index }
                | bitcoin::bip32::ChildNumber::Normal { index },
            ) => *index,
            None => 0,
        }
    }
}

/// The accounts of a wallet whose keys are elsewhere (a hardware wallet).
pub struct Accounts<'a>(pub &'a [AccountXpub]);

impl Owner for Accounts<'_> {
    fn pubkey(
        &self,
        secp: &Secp256k1<All>,
        fp: Fingerprint,
        path: &DerivationPath,
    ) -> Option<PublicKey> {
        self.0.iter().find_map(|a| {
            if a.fingerprint != fp {
                return None;
            }
            let rest = path.as_ref().strip_prefix(a.path.as_ref())?;
            if rest.iter().any(|c| c.is_hardened()) {
                return None;
            }
            let x = a.xpub.derive_pub(secp, &rest.to_vec()).ok()?;
            Some(PublicKey::new(x.public_key))
        })
    }

    fn imported(&self, _: &Secp256k1<All>) -> Vec<PublicKey> {
        Vec::new()
    }
}

/// The key at `path` of our master with fingerprint `fp`, if we have it.
/// `change/index` of an origin under an old Electrum seed whose
/// fingerprint is `old` (Electrum's form: no master, no hardened steps).
fn old_step(
    old: Option<Fingerprint>,
    fp: Fingerprint,
    path: &DerivationPath,
) -> Option<(bool, u32)> {
    match path.as_ref() {
        [
            ChildNumber::Normal { index: c },
            ChildNumber::Normal { index },
        ] if old == Some(fp) && *c <= 1 => Some((*c == 1, *index)),
        _ => None,
    }
}

/// An origin as shown: `m/…`, or an old Electrum seed's (not BIP32).
fn origin_text(old: Option<Fingerprint>, fp: Fingerprint, path: &DerivationPath) -> String {
    match old_step(old, fp, path) {
        Some((change, index)) => format!("legacy Electrum {}/{index}", change as u8),
        None => format!("m/{path}"),
    }
}

fn derive(
    secp: &Secp256k1<All>,
    s: &Secrets,
    fp: Fingerprint,
    path: &DerivationPath,
) -> Option<PrivateKey> {
    if let Some((change, index)) = old_step(Owner::old(s), fp, path) {
        // An old Electrum seed's key: its origin is Electrum's, the
        // master public key's fingerprint and `change/index`.
        return s.old.as_ref()?.private_key(change, index);
    }
    let master = s.masters().find(|m| m.fingerprint(secp) == fp)?;
    Some(derive_key(secp, master, path).ok()?.to_priv())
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
    for (pk, f, path) in input_paths {
        let Some(mut k) = derive(secp, s, *f, path) else {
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
                return Some((k, st, origin_text(Owner::old(s), *f, path)));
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

/// One of our keys, as a script is found to be (public side).
struct Owned {
    script_type: ScriptType,
    /// As shown (see [`origin_text`]).
    origin: String,
    /// A derived key on the internal chain (`…/1/n`); imported keys
    /// never are.
    change: bool,
    compressed: bool,
}

/// Which of our keys a script is (public side).
fn owned_for(
    secp: &Secp256k1<All>,
    o: &dyn Owner,
    paths: &[(PublicKey, Fingerprint, DerivationPath)],
    spk: &ScriptBuf,
    net: Network,
) -> Option<Owned> {
    for (pk, f, path) in paths {
        let Some(k) = o.pubkey(secp, *f, path) else {
            continue;
        };
        if k.inner.x_only_public_key().0 != pk.inner.x_only_public_key().0 {
            continue;
        }
        for st in ScriptType::ALL {
            if script_of(secp, st, &k, net).as_ref() == Some(spk) {
                let steps = path.as_ref();
                return Some(Owned {
                    script_type: st,
                    origin: origin_text(o.old(), *f, path),
                    change: steps.len() >= 2
                        && steps[steps.len() - 2] == ChildNumber::Normal { index: 1 },
                    compressed: k.compressed,
                });
            }
        }
    }
    for pk in o.imported(secp) {
        for st in ScriptType::ALL {
            if script_of(secp, st, &pk, net).as_ref() == Some(spk) {
                return Some(Owned {
                    script_type: st,
                    origin: "imported key".into(),
                    change: false,
                    compressed: pk.compressed,
                });
            }
        }
    }
    None
}

/// Our keys among a multisig input's keys (public side): their origins.
fn owned_multi_keys(
    secp: &Secp256k1<All>,
    o: &dyn Owner,
    input: &Input,
    keys: &[PublicKey],
) -> Vec<(PublicKey, String)> {
    input
        .bip32_derivation
        .iter()
        .filter_map(|(pk, (fp, path))| {
            let pk = PublicKey::new(*pk);
            (keys.contains(&pk) && o.pubkey(secp, *fp, path) == Some(pk))
                .then(|| (pk, origin_text(o.old(), *fp, path)))
        })
        .collect()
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

/// Refuses an input that asks (`PSBT_IN_SIGHASH_TYPE`) for a signature not
/// covering the whole transaction: what is reviewed would not be what is
/// signed. Whoever signs, a card included, may obey that field.
fn check_sighash(input: &Input, spk: &ScriptBuf, i: usize) -> Result<(), DeviceError> {
    let whole = if spk.is_p2tr() {
        matches!(
            input.taproot_hash_ty(),
            Ok(TapSighashType::Default | TapSighashType::All)
        )
    } else {
        matches!(input.ecdsa_hash_ty(), Ok(EcdsaSighashType::All))
    };
    whole.then_some(()).ok_or(DeviceError::Sighash(i))
}

/// A multisig input or output: its type, witness script, threshold and
/// keys (script order), if the PSBT's scripts match `spk`.
fn multi_of(
    witness_script: Option<&ScriptBuf>,
    spk: &ScriptBuf,
) -> Option<(ScriptType, ScriptBuf, usize, Vec<PublicKey>)> {
    let ws = witness_script?;
    let (m, keys) = multisig::parse_script(ws)?;
    ScriptType::MULTI
        .into_iter()
        .find(|&st| multisig::script_pubkey(st, ws).as_ref() == Some(spk))
        .map(|st| (st, ws.clone(), m, keys))
}

/// Our keys among a multisig input's keys: (key, its origin path).
fn our_multi_keys(
    secp: &Secp256k1<All>,
    s: &Secrets,
    input: &Input,
    keys: &[PublicKey],
) -> Vec<(PrivateKey, String)> {
    let mut out = Vec::new();
    for (pk, (fp, path)) in &input.bip32_derivation {
        let pk = PublicKey::new(*pk);
        if !keys.contains(&pk) {
            continue;
        }
        if let Some(mut k) = derive(secp, s, *fp, path) {
            if k.public_key(secp) == pk {
                out.push((k, origin_text(Owner::old(s), *fp, path)));
            } else {
                k.inner.non_secure_erase();
            }
        }
    }
    out
}

/// Is `spk` (with the output's derivation paths) an address of one of
/// `policies`? Returns the path of the first key and whether it is change.
fn multi_output_ours(
    secp: &Secp256k1<All>,
    policies: &[multisig::Policy],
    paths: &[(PublicKey, Fingerprint, DerivationPath)],
    spk: &ScriptBuf,
) -> Option<(String, bool)> {
    for p in policies {
        for (_, fp, path) in paths {
            let Some((change, index)) = p.locate(*fp, path) else {
                continue;
            };
            let ws = p.witness_script(secp, change, index)?;
            if multisig::script_pubkey(p.script_type, &ws).as_ref() == Some(spk) {
                return Some((format!("multisig {} m/{path}", p.size()), change));
            }
        }
    }
    None
}

/// Everything the device needs to show, worked out from the PSBT.
pub fn review(psbt: &Psbt, s: &Secrets, net: Network) -> Result<Review, DeviceError> {
    review_with(psbt, s, net, &[])
}

/// [`review`], also recognising outputs of the wallet's own multisig
/// `policies` as ours.
pub fn review_with(
    psbt: &Psbt,
    s: &Secrets,
    net: Network,
    policies: &[multisig::Policy],
) -> Result<Review, DeviceError> {
    review_by(psbt, s, net, policies)
}

/// [`review_with`] for a wallet whose keys are on a hardware wallet: ours
/// is what its accounts' public keys derive to. The device signs; its
/// signatures are checked afterwards with [`same_transaction`].
pub fn review_accounts(
    psbt: &Psbt,
    accounts: &[AccountXpub],
    net: Network,
    policies: &[multisig::Policy],
) -> Result<Review, DeviceError> {
    review_by(psbt, &Accounts(accounts), net, policies)
}

fn review_by(
    psbt: &Psbt,
    s: &dyn Owner,
    net: Network,
    policies: &[multisig::Policy],
) -> Result<Review, DeviceError> {
    let secp = Secp256k1::new();
    let tx: &Transaction = &psbt.unsigned_tx;
    if !crate::types::amounts_valid(tx) {
        return Err(DeviceError::Amount);
    }
    let mut inputs = Vec::new();
    let mut total_in = 0u64;
    let mut vsize = 10.5
        + tx.output
            .iter()
            .map(|o| 9.0 + o.script_pubkey.len() as f64)
            .sum::<f64>();
    for i in 0..tx.input.len() {
        let prev = prevout(psbt, i)?;
        check_sighash(&psbt.inputs[i], &prev.script_pubkey, i)?;
        if prev.value > bitcoin::Amount::MAX_MONEY {
            return Err(DeviceError::Amount);
        }
        total_in = total_in
            .checked_add(prev.value.to_sat())
            .ok_or(DeviceError::Amount)?;
        let input = &psbt.inputs[i];
        if let Some((st, _, m, keys)) = multi_of(input.witness_script.as_ref(), &prev.script_pubkey)
        {
            let mine = owned_multi_keys(&secp, s, input, &keys);
            let have = input
                .partial_sigs
                .keys()
                .filter(|k| keys.contains(k))
                .count();
            let new = mine
                .iter()
                .filter(|(k, _)| !input.partial_sigs.contains_key(k))
                .count();
            let ours = mine
                .first()
                .map(|(_, p)| format!("multisig {m} of {} {p}", keys.len()));
            let mut signing: Vec<Fingerprint> = mine
                .iter()
                .filter(|(k, _)| !input.partial_sigs.contains_key(k))
                .filter_map(|(k, _)| input.bip32_derivation.get(&k.inner).map(|o| o.0))
                .collect();
            signing.sort();
            signing.dedup();
            vsize += multisig::input_vbytes(st, m, keys.len());
            inputs.push(ReviewInput {
                outpoint: tx.input[i].previous_output,
                amount: prev.value.to_sat(),
                ours,
                sigs: Some(((have + new).min(m), m)),
                signing,
                before: have,
                keys: keys.len(),
            });
            continue;
        }
        let ours = owned_for(
            &secp,
            s,
            &input_paths(&psbt.inputs[i]),
            &prev.script_pubkey,
            net,
        )
        .map(|o| {
            // An uncompressed key is 32 bytes longer.
            vsize += o.script_type.input_vbytes() + if o.compressed { 0.0 } else { 32.0 };
            o.origin
        });
        if ours.is_none() {
            vsize += 68.0;
        }
        inputs.push(ReviewInput {
            outpoint: tx.input[i].previous_output,
            amount: prev.value.to_sat(),
            ours,
            sigs: None,
            signing: Vec::new(),
            before: 0,
            keys: 0,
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
            let out_paths = paths(&meta.bip32_derivation, &meta.tap_key_origins);
            let multi = multi_output_ours(&secp, policies, &out_paths, &o.script_pubkey);
            let single = owned_for(&secp, s, &out_paths, &o.script_pubkey, net);
            // Change: a derived key on the internal chain (…/1/n). Imported
            // keys are ours but never change.
            let change = match &multi {
                Some((_, change)) => *change,
                None => single.as_ref().is_some_and(|o| o.change),
            };
            let ours = single
                .map(|o| o.origin)
                .or_else(|| multi.as_ref().map(|(p, _)| p.clone()));
            ReviewOutput {
                address: Address::from_script(&o.script_pubkey, net)
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| format!("script {}", o.script_pubkey)),
                amount: o.value.to_sat(),
                ours,
                change,
                stray: None,
                no_rules: crate::types::no_rules_yet(&o.script_pubkey),
                far: None,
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
    for (i, prev) in prevouts.iter().enumerate() {
        check_sighash(&psbt.inputs[i], &prev.script_pubkey, i)?;
    }
    let unsigned = psbt.unsigned_tx.clone();
    let mut cache = SighashCache::new(&unsigned);
    let mut signed = 0;
    for (i, prev) in prevouts.iter().enumerate() {
        let input = &psbt.inputs[i];
        if input.final_script_witness.is_some() || input.final_script_sig.is_some() {
            continue;
        }
        if let Some((_, ws, _, keys)) = multi_of(input.witness_script.as_ref(), &prev.script_pubkey)
        {
            let mine = our_multi_keys(&secp, s, input, &keys);
            let mut added = 0;
            for (mut sk, _) in mine {
                let pk = sk.public_key(&secp);
                let r = cache
                    .p2wsh_signature_hash(i, &ws, prev.value, EcdsaSighashType::All)
                    .map_err(|e| e.to_string());
                let r = r.map(|h| ecdsa::Signature {
                    signature: secp.sign_ecdsa(&Message::from_digest(h.to_byte_array()), &sk.inner),
                    sighash_type: EcdsaSighashType::All,
                });
                sk.inner.non_secure_erase();
                let sig = r.map_err(|e| DeviceError::Sign(i, e))?;
                if psbt.inputs[i].partial_sigs.insert(pk, sig).is_none() {
                    added += 1;
                }
            }
            if added > 0 {
                signed += 1;
            }
            // Another cosigner's bad signature is never packed in.
            if partial_sigs_ok(&secp, &mut cache, i, prev, &psbt.inputs[i]) {
                finalize_input(&mut psbt.inputs[i], &prev.script_pubkey);
            }
            continue;
        }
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
        clear_final(&mut psbt.inputs[i]);
        signed += 1;
    }
    Ok(signed)
}

/// Takes the signatures a hardware wallet added to its copy (`signed`)
/// into `psbt`, the reviewed one. Only signatures and final scripts are
/// taken, and only if `signed` is exactly the reviewed transaction.
/// Returns how many inputs gained a signature.
pub fn take_signatures(psbt: &mut Psbt, signed: &Psbt) -> Result<usize, DeviceError> {
    if signed.unsigned_tx != psbt.unsigned_tx || signed.inputs.len() != psbt.inputs.len() {
        return Err(DeviceError::NotSameTransaction);
    }
    check_finals(psbt, signed).map_err(DeviceError::Signature)?;
    let mut gained = 0;
    for (mine, theirs) in psbt.inputs.iter_mut().zip(&signed.inputs) {
        let before = signature_count(mine);
        for (k, sig) in &theirs.partial_sigs {
            mine.partial_sigs.entry(*k).or_insert(*sig);
        }
        if mine.tap_key_sig.is_none() {
            mine.tap_key_sig = theirs.tap_key_sig;
        }
        if mine.final_script_witness.is_none() && mine.final_script_sig.is_none() {
            mine.final_script_witness = theirs.final_script_witness.clone();
            mine.final_script_sig = theirs.final_script_sig.clone();
        }
        if signature_count(mine) > before {
            gained += 1;
        }
    }
    Ok(gained)
}

/// What `signed` has beyond [`check_signatures`]: a final script must
/// verify against what `psbt` says is spent, covering the whole
/// transaction; taproot script signatures, which no wallet of Gallium's
/// needs, are refused. The first input that has another.
fn check_finals(psbt: &Psbt, signed: &Psbt) -> Result<(), usize> {
    let secp = Secp256k1::verification_only();
    let utxos: Vec<Option<TxOut>> = (0..psbt.inputs.len()).map(|i| spent(psbt, i)).collect();
    let mut tx = psbt.unsigned_tx.clone();
    for (i, (mine, theirs)) in psbt.inputs.iter().zip(&signed.inputs).enumerate() {
        if !theirs.tap_script_sigs.is_empty() {
            return Err(i);
        }
        // The same as before is not the device's.
        if theirs.final_script_sig == mine.final_script_sig
            && theirs.final_script_witness == mine.final_script_witness
        {
            continue;
        }
        if theirs.final_script_sig.is_some() || theirs.final_script_witness.is_some() {
            tx.input[i].script_sig = theirs.final_script_sig.clone().unwrap_or_default();
            tx.input[i].witness = theirs.final_script_witness.clone().unwrap_or_default();
            if !final_ok(&secp, &tx, i, &utxos) {
                return Err(i);
            }
        }
    }
    Ok(())
}

fn signature_count(i: &Input) -> usize {
    i.partial_sigs.len()
        + usize::from(i.tap_key_sig.is_some())
        + i.tap_script_sigs.len()
        + usize::from(i.final_script_witness.is_some() || i.final_script_sig.is_some())
}

/// The output input `i` spends, as the PSBT says it.
fn spent(psbt: &Psbt, i: usize) -> Option<TxOut> {
    let input = psbt.inputs.get(i)?;
    input.witness_utxo.clone().or_else(|| {
        let op = psbt.unsigned_tx.input.get(i)?.previous_output;
        let parent = input.non_witness_utxo.as_ref()?;
        parent.output.get(op.vout as usize).cloned()
    })
}

/// Whether `sig` is `pk`'s valid signature for input `i`, covering the
/// whole transaction (`ALL`). `None`: a kind of input not known here,
/// which [`finalize_input`] leaves alone too.
fn partial_sig_ok<C: Verification>(
    secp: &Secp256k1<C>,
    cache: &mut SighashCache<&Transaction>,
    i: usize,
    spent: &TxOut,
    input: &Input,
    (pk, sig): (&PublicKey, &ecdsa::Signature),
) -> Option<bool> {
    if sig.sighash_type != EcdsaSighashType::All {
        return Some(false);
    }
    let spk = &spent.script_pubkey;
    let nested = |inner: &ScriptBuf| *spk == ScriptBuf::new_p2sh(&inner.script_hash());
    let ws = input.witness_script.as_ref().filter(|ws| {
        let wsh = ScriptBuf::new_p2wsh(&ws.wscript_hash());
        *spk == wsh || nested(&wsh)
    });
    let wpkh = if spk.is_p2wpkh() {
        Some(spk.clone())
    } else {
        CompressedPublicKey::try_from(*pk)
            .ok()
            .map(|c| ScriptBuf::new_p2wpkh(&c.wpubkey_hash()))
            .into_iter()
            .chain(input.redeem_script.clone().filter(|r| r.is_p2wpkh()))
            .find(nested)
    };
    let all = EcdsaSighashType::All;
    let hash = if let Some(ws) = ws {
        let h = cache.p2wsh_signature_hash(i, ws, spent.value, all).ok();
        h.map(|h| h.to_byte_array())
    } else if let Some(wpkh) = wpkh {
        let h = cache.p2wpkh_signature_hash(i, &wpkh, spent.value, all);
        h.ok().map(|h| h.to_byte_array())
    } else if spk.is_p2pkh() {
        let h = cache.legacy_signature_hash(i, spk, all.to_u32()).ok();
        h.map(|h| h.to_byte_array())
    } else {
        return None;
    };
    Some(hash.is_some_and(|h| {
        secp.verify_ecdsa(&Message::from_digest(h), &sig.signature, &pk.inner)
            .is_ok()
    }))
}

fn partial_sigs_ok<C: Verification>(
    secp: &Secp256k1<C>,
    cache: &mut SighashCache<&Transaction>,
    i: usize,
    spent: &TxOut,
    input: &Input,
) -> bool {
    input
        .partial_sigs
        .iter()
        .all(|s| partial_sig_ok(secp, cache, i, spent, input, s) != Some(false))
}

/// Whether a taproot input's key-path signature is valid and covers the
/// whole transaction (`DEFAULT` or `ALL`). `all`: what every input spends.
fn tap_sig_ok<C: Verification>(
    secp: &Secp256k1<C>,
    cache: &mut SighashCache<&Transaction>,
    i: usize,
    all: Option<&[TxOut]>,
    sig: &taproot::Signature,
) -> bool {
    if !matches!(
        sig.sighash_type,
        TapSighashType::Default | TapSighashType::All
    ) {
        return false;
    }
    let Some((all, spk)) = all.and_then(|a| Some((a, &a.get(i)?.script_pubkey))) else {
        return false;
    };
    // The output key is in the script itself: OP_1 <32 bytes>.
    let key = spk
        .is_p2tr()
        .then(|| XOnlyPublicKey::from_slice(&spk.as_bytes()[2..]).ok());
    let Some(key) = key.flatten() else {
        return false;
    };
    cache
        .taproot_key_spend_signature_hash(i, &Prevouts::All(all), sig.sighash_type)
        .is_ok_and(|h| {
            let msg = Message::from_digest(h.to_byte_array());
            secp.verify_schnorr(&sig.signature, &msg, &key).is_ok()
        })
}

/// Checks every signature in the PSBT (ECDSA in `partial_sigs` for
/// P2PKH, P2WPKH, P2SH-P2WPKH and multisig P2WSH / P2SH-P2WSH inputs,
/// taproot key-path in `tap_key_sig`) against the PSBT's own transaction,
/// so a device cannot slip in a signature for anything else, and that it
/// covers all of it (`ALL`, or taproot's `DEFAULT`): any other sighash type
/// would let the outputs or inputs change after the review. Inputs of other
/// kinds are left to the finalizer. The index of the first bad input on
/// failure.
pub fn check_signatures(psbt: &Psbt) -> Result<(), usize> {
    let secp = Secp256k1::verification_only();
    let utxos: Vec<Option<TxOut>> = (0..psbt.inputs.len()).map(|i| spent(psbt, i)).collect();
    let all: Option<Vec<TxOut>> = utxos.iter().cloned().collect();
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    for (i, (input, utxo)) in psbt.inputs.iter().zip(&utxos).enumerate() {
        let ok = match utxo {
            Some(u) => partial_sigs_ok(&secp, &mut cache, i, u, input),
            None => input.partial_sigs.is_empty(),
        };
        let tap = input
            .tap_key_sig
            .is_none_or(|s| tap_sig_ok(&secp, &mut cache, i, all.as_deref(), &s));
        if !ok || !tap {
            return Err(i);
        }
    }
    Ok(())
}

/// Whether input `i` of `tx`, with its final script and witness in it, is
/// validly signed, over the whole transaction (`ALL`); true too where that cannot be told (a script of a kind
/// not known here, or an output not known).
fn final_ok<C: Verification>(
    secp: &Secp256k1<C>,
    tx: &Transaction,
    i: usize,
    utxos: &[Option<TxOut>],
) -> bool {
    use crate::verify::{InputError, signs_all, verify_input};
    let Some(Some(utxo)) = utxos.get(i) else {
        return true;
    };
    let spk = &utxo.script_pubkey;
    let witness = &tx.input[i].witness;
    // The witness script, if it is the one the output commits to.
    let ws = witness.last().map(|w| ScriptBuf::from_bytes(w.to_vec()));
    let ws = ws.filter(|ws| {
        let wsh = ScriptBuf::new_p2wsh(&ws.wscript_hash());
        *spk == wsh || *spk == ScriptBuf::new_p2sh(&wsh.script_hash())
    });
    let st = if spk.is_p2pkh() {
        ScriptType::P2pkh
    } else if spk.is_p2wpkh() {
        ScriptType::P2wpkh
    } else if spk.is_p2tr() {
        if witness.len() > 1 {
            // An annex (never relayed) is refused; a script path is not
            // known here.
            return witness.last().is_none_or(|w| w.first() != Some(&0x50));
        }
        ScriptType::P2tr
    } else if let Some(ws) = &ws {
        if multisig::parse_script(ws).is_none() {
            return true;
        }
        if spk.is_p2wsh() {
            ScriptType::P2wshMulti
        } else {
            ScriptType::P2shP2wshMulti
        }
    } else if spk.is_p2wsh() {
        return false;
    } else if spk.is_p2sh() && !witness.is_empty() {
        ScriptType::P2shP2wpkh
    } else {
        return true;
    };
    matches!(
        verify_input(secp, tx, i, utxos, st, None),
        Ok(()) | Err(InputError::MissingPrevouts)
    ) && signs_all(tx, i, st)
}

/// Takes every signature out of `psbt` that does not verify. The inputs
/// that had one.
fn drop_bad(psbt: &mut Psbt) -> Vec<usize> {
    let secp = Secp256k1::verification_only();
    let utxos: Vec<Option<TxOut>> = (0..psbt.inputs.len()).map(|i| spent(psbt, i)).collect();
    let all: Option<Vec<TxOut>> = utxos.iter().cloned().collect();
    let unsigned = &psbt.unsigned_tx;
    let mut cache = SighashCache::new(unsigned);
    let mut tx = unsigned.clone();
    let mut bad = Vec::new();
    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        let before = signature_count(input);
        if let Some(utxo) = &utxos[i] {
            let sigs: Vec<_> = input
                .partial_sigs
                .iter()
                .filter(|s| partial_sig_ok(&secp, &mut cache, i, utxo, input, *s) == Some(false))
                .map(|(pk, _)| *pk)
                .collect();
            for pk in sigs {
                input.partial_sigs.remove(&pk);
            }
            // Without every output spent it cannot be checked, or used.
            input.tap_key_sig = input
                .tap_key_sig
                .filter(|s| all.is_none() || tap_sig_ok(&secp, &mut cache, i, all.as_deref(), s));
        }
        if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
            tx.input[i].script_sig = input.final_script_sig.clone().unwrap_or_default();
            tx.input[i].witness = input.final_script_witness.clone().unwrap_or_default();
            if !final_ok(&secp, &tx, i, &utxos) {
                input.final_script_sig = None;
                input.final_script_witness = None;
            }
        }
        if signature_count(input) < before {
            bad.push(i);
        }
    }
    bad
}

/// Why it would not sign this text, checked here to say so plainly.
pub fn coldcard_message_problem(message: &[u8]) -> Option<&'static str> {
    if !message.iter().all(|b| matches!(b, b' '..=b'~')) {
        return Some("one line of plain English letters, digits and signs only");
    }
    if !(2..=240).contains(&message.len()) {
        return Some("from 2 to 240 characters");
    }
    if message.starts_with(b" ") || message.ends_with(b" ") {
        return Some("no space at the start or the end");
    }
    if message.windows(3).any(|w| w == b"   ") {
        return Some("no more than two spaces in a row");
    }
    None
}

/// A transaction as pasted: a PSBT (base64 or hex), or a raw transaction
/// (hex), unsigned or signed (its signatures become the PSBT's final ones).
pub fn parse_tx_text(text: &str) -> Result<Psbt, String> {
    if let Ok(p) = text.parse() {
        return Ok(p);
    }
    let bytes = text
        .len()
        .is_multiple_of(2)
        .then(|| {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .flatten()
        .ok_or("Not a PSBT (base64 or hex) or a transaction (hex).")?;
    parse_tx_bytes(&bytes)
}

/// [`parse_tx_text`], from the bytes themselves.
pub fn parse_tx_bytes(bytes: &[u8]) -> Result<Psbt, String> {
    if bytes.starts_with(b"psbt\xff") {
        return Psbt::deserialize(bytes).map_err(|e| format!("PSBT: {e}"));
    }
    let tx: Transaction =
        bitcoin::consensus::deserialize(bytes).map_err(|e| format!("Transaction: {e}"))?;
    let mut bare = tx.clone();
    for i in &mut bare.input {
        i.script_sig = ScriptBuf::new();
        i.witness = Witness::new();
    }
    let mut psbt = Psbt::from_unsigned_tx(bare).map_err(|e| e.to_string())?;
    for (pin, txin) in psbt.inputs.iter_mut().zip(&tx.input) {
        if !txin.script_sig.is_empty() {
            pin.final_script_sig = Some(txin.script_sig.clone());
        }
        if !txin.witness.is_empty() {
            pin.final_script_witness = Some(txin.witness.clone());
        }
    }
    Ok(psbt)
}

/// A transaction as a file holds it: a PSBT or a transaction as bytes, or
/// any of what [`parse_tx_text`] takes as text.
pub fn parse_tx_file(bytes: &[u8]) -> Result<Psbt, String> {
    tx_file_text(bytes).and_then(|t| parse_tx_text(&t))
}

/// The transaction in a file as text that [`parse_tx_text`] takes: the
/// file's own without its line breaks, or its bytes as base64 (a PSBT) or
/// hex (a transaction).
pub fn tx_file_text(bytes: &[u8]) -> Result<String, String> {
    if bytes.starts_with(b"psbt\xff") {
        return Ok(parse_tx_bytes(bytes)?.to_string());
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let text: String = text.split_whitespace().collect();
        if parse_tx_text(&text).is_ok() {
            return Ok(text);
        }
    }
    match bitcoin::consensus::deserialize::<Transaction>(bytes) {
        Ok(tx) => Ok(bitcoin::consensus::encode::serialize_hex(&tx)),
        Err(_) => Err("Not a PSBT or a transaction.".into()),
    }
}

/// What [`merge`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Merged {
    /// Every input is final.
    pub complete: bool,
    /// The inputs that came with a signature that does not verify; it was
    /// left out, and the good ones kept.
    pub bad: Vec<usize>,
}

/// Adds the signatures of `other` (another signer's copy of the same
/// transaction, from anywhere) to `psbt` and finalizes what has enough of
/// them. Nothing is taken unverified, and what an input spends is `psbt`'s
/// word where it has one.
pub fn merge(psbt: &mut Psbt, mut other: Psbt) -> Result<Merged, DeviceError> {
    if other.unsigned_tx != psbt.unsigned_tx || other.inputs.len() != psbt.inputs.len() {
        return Err(DeviceError::NotSameTransaction);
    }
    for (mine, theirs) in psbt.inputs.iter().zip(&mut other.inputs) {
        if mine.witness_utxo.is_some() || mine.non_witness_utxo.is_some() {
            theirs.witness_utxo = mine.witness_utxo.clone();
            theirs.non_witness_utxo = mine.non_witness_utxo.clone();
        }
        if mine.witness_script.is_some() {
            theirs.witness_script = mine.witness_script.clone();
        }
        if mine.redeem_script.is_some() {
            theirs.redeem_script = mine.redeem_script.clone();
        }
    }
    let mut bad = drop_bad(&mut other);
    bad.extend(drop_bad(psbt));
    bad.sort_unstable();
    bad.dedup();
    let mut merged = psbt.clone();
    merged
        .combine(other)
        .map_err(|e| DeviceError::Combine(e.to_string()))?;
    let complete = finalize(&mut merged);
    *psbt = merged;
    Ok(Merged { complete, bad })
}

/// Finalizes every input that has enough signatures (multisig partial
/// signatures, or single-key ones from another signer) and none that does
/// not verify. Returns whether every input is final. Needs no secrets: the
/// main app runs it after combining signatures.
pub fn finalize(psbt: &mut Psbt) -> bool {
    let secp = Secp256k1::verification_only();
    let utxos: Vec<Option<TxOut>> = (0..psbt.inputs.len()).map(|i| spent(psbt, i)).collect();
    let all_utxos: Option<Vec<TxOut>> = utxos.iter().cloned().collect();
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let mut all = true;
    for (i, (input, utxo)) in psbt.inputs.iter_mut().zip(&utxos).enumerate() {
        if let Some(utxo) = utxo
            && partial_sigs_ok(&secp, &mut cache, i, utxo, input)
            && input
                .tap_key_sig
                .is_none_or(|s| tap_sig_ok(&secp, &mut cache, i, all_utxos.as_deref(), &s))
        {
            finalize_input(input, &utxo.script_pubkey);
        }
        all &= input.final_script_witness.is_some() || input.final_script_sig.is_some();
    }
    all
}

/// Leaves a final input what BIP174 says it keeps: what it spends, its
/// final script and witness, and fields not known here.
fn clear_final(input: &mut Input) {
    let old = std::mem::take(input);
    *input = Input {
        non_witness_utxo: old.non_witness_utxo,
        witness_utxo: old.witness_utxo,
        final_script_sig: old.final_script_sig,
        final_script_witness: old.final_script_witness,
        proprietary: old.proprietary,
        unknown: old.unknown,
        ..Input::default()
    };
}

/// Multisig with enough signatures, or a single key with its signature:
/// the final script and witness.
fn finalize_input(input: &mut Input, spk: &ScriptBuf) {
    if input.final_script_witness.is_none() && input.final_script_sig.is_none() {
        write_final(input, spk);
    }
    if input.final_script_witness.is_some() || input.final_script_sig.is_some() {
        clear_final(input);
    }
}

fn write_final(input: &mut Input, spk: &ScriptBuf) {
    if let Some((st, ws, m, keys)) = multi_of(input.witness_script.as_ref(), spk) {
        let sigs: Vec<Vec<u8>> = keys
            .iter()
            .filter_map(|k| input.partial_sigs.get(k))
            .take(m)
            .map(|s| s.to_vec())
            .collect();
        if sigs.len() < m {
            return;
        }
        let mut w = Witness::new();
        w.push([]);
        for s in &sigs {
            w.push(s);
        }
        w.push(ws.as_bytes());
        input.final_script_witness = Some(w);
        if st == ScriptType::P2shP2wshMulti {
            let wsh = ScriptBuf::new_p2wsh(&ws.wscript_hash());
            let redeem = PushBytesBuf::try_from(wsh.to_bytes()).expect("34 bytes");
            input.final_script_sig = Some(Builder::new().push_slice(redeem).into_script());
        }
        return;
    }
    if spk.is_p2tr() {
        if let Some(sig) = input.tap_key_sig {
            input.final_script_witness = Some(Witness::p2tr_key_spend(&sig));
        }
        return;
    }
    // Single key: the one partial signature whose key pays `spk`.
    let found = input.partial_sigs.iter().find_map(|(pk, sig)| {
        let c = CompressedPublicKey::try_from(*pk).ok();
        if spk.is_p2pkh() && *spk == ScriptBuf::new_p2pkh(&pk.pubkey_hash()) {
            return Some((*pk, *sig, 0));
        }
        let c = c?;
        let wpkh = ScriptBuf::new_p2wpkh(&c.wpubkey_hash());
        if *spk == wpkh {
            return Some((*pk, *sig, 1));
        }
        if *spk == ScriptBuf::new_p2sh(&wpkh.script_hash()) {
            return Some((*pk, *sig, 2));
        }
        None
    });
    let Some((pk, sig, kind)) = found else {
        return;
    };
    if kind == 0 {
        let b = PushBytesBuf::try_from(sig.to_vec()).expect("signature fits");
        input.final_script_sig = Some(Builder::new().push_slice(b).push_key(&pk).into_script());
    } else {
        input.final_script_witness = Some(Witness::p2wpkh(&sig, &pk.inner));
        if kind == 2 {
            let c = CompressedPublicKey::try_from(pk).expect("checked");
            let wpkh = ScriptBuf::new_p2wpkh(&c.wpubkey_hash());
            let redeem = PushBytesBuf::try_from(wpkh.to_bytes()).expect("22 bytes");
            input.final_script_sig = Some(Builder::new().push_slice(redeem).into_script());
        }
    }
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
            // `Default`, or `All` where the PSBT asks for it.
            let sighash_type = input.taproot_hash_ty().map_err(|e| e.to_string())?;
            let h = cache
                .taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), sighash_type)
                .map_err(|e| e.to_string())?;
            let mut keypair = Keypair::from_secret_key(secp, &sk.inner);
            let mut tweaked = keypair.tap_tweak(secp, None).to_keypair();
            let sig = secp.sign_schnorr(&Message::from_digest(h.to_byte_array()), &tweaked);
            input.final_script_witness = Some(Witness::p2tr_key_spend(&taproot::Signature {
                signature: sig,
                sighash_type,
            }));
            tweaked.non_secure_erase();
            keypair.non_secure_erase();
        }
        ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => {
            return Err("multisig inputs are signed through their witness script".into());
        }
    }
    Ok(())
}
