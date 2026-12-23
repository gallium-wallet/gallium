//! Multisig test transactions for the drivers' emulator runs: a 2-of-3
//! of known seeds (one of them the emulator's), and a PSBT spending two
//! of its coins to a stranger, with change back to it. Everything a
//! device needs is in it, as Gallium's own builder puts it there.

use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{
    Address, Amount, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness, absolute, transaction,
};
use gallium_core::multisig::{MultiKey, Policy, bip48_path, script_pubkey};
use gallium_core::types::ScriptType;

/// Two other seeds for the multisig's other keys.
pub const OTHERS: [&str; 2] = [
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
];

pub fn master(words: &str, network: Network) -> Xpriv {
    let seed = bip39::Mnemonic::parse(words).expect("words").to_seed("");
    Xpriv::new_master(network, &seed).expect("master")
}

/// The BIP48 key (account 0) of `words` for `st`.
pub fn key(words: &str, network: Network, st: ScriptType) -> MultiKey {
    key_of(&master(words, network), network, st)
}

/// The BIP48 key (account 0) of master key `m` for `st`.
pub fn key_of(m: &Xpriv, network: Network, st: ScriptType) -> MultiKey {
    let secp = Secp256k1::new();
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    let path = bip48_path(coin, 0, st).expect("multisig type");
    MultiKey {
        fingerprint: m.fingerprint(&secp),
        xpub: Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).expect("derive")),
        path,
    }
}

/// 2 of 3: the device's seed `words` and [`OTHERS`].
pub fn policy(words: &str, network: Network, st: ScriptType) -> Policy {
    policy_with(key(words, network, st), network, st)
}

/// 2 of 3: the device's key `first` and [`OTHERS`].
pub fn policy_with(first: MultiKey, network: Network, st: ScriptType) -> Policy {
    let keys = std::iter::once(first)
        .chain(OTHERS.iter().map(|w| key(w, network, st)))
        .collect();
    Policy::new(2, keys, st, network).expect("policy")
}

fn at(change: bool, index: u32) -> [ChildNumber; 2] {
    [
        ChildNumber::from_normal_idx(change as u32).expect("index"),
        ChildNumber::from_normal_idx(index).expect("index"),
    ]
}

/// Puts the multisig's scripts and every key's origin on an input or
/// output's fields.
fn describe(
    p: &Policy,
    change: bool,
    index: u32,
    redeem: &mut Option<ScriptBuf>,
    witness: &mut Option<ScriptBuf>,
    bip32: &mut std::collections::BTreeMap<
        bitcoin::secp256k1::PublicKey,
        (bitcoin::bip32::Fingerprint, DerivationPath),
    >,
) {
    let secp = Secp256k1::verification_only();
    let ws = p.witness_script(&secp, change, index).expect("script");
    if p.script_type == ScriptType::P2shP2wshMulti {
        *redeem = Some(ScriptBuf::new_p2wsh(&ws.wscript_hash()));
    }
    *witness = Some(ws);
    for k in &p.keys {
        let x = k
            .xpub
            .derive_pub(&secp, &at(change, index))
            .expect("derive");
        bip32.insert(
            x.public_key,
            (k.fingerprint, k.path.extend(at(change, index))),
        );
    }
}

/// Spends the multisig's receive coins 0 and 1 (0.001 each) to `to` and
/// change 0 of the multisig.
pub fn psbt(p: &Policy, network: Network) -> Psbt {
    let secp = Secp256k1::verification_only();
    let spk = |change, index| {
        let ws = p.witness_script(&secp, change, index).expect("script");
        script_pubkey(p.script_type, &ws).expect("multisig type")
    };
    let coin = Amount::from_sat(100_000);
    let parent = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([9; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: (0..2)
            .map(|i| TxOut {
                value: coin,
                script_pubkey: spk(false, i),
            })
            .collect(),
    };
    let ptxid = parent.compute_txid();
    let stranger = match network {
        Network::Bitcoin => "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        _ => "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    };
    let to = Address::from_str(stranger)
        .expect("address")
        .require_network(network)
        .expect("network");
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: (0..2)
            .map(|vout| TxIn {
                previous_output: OutPoint { txid: ptxid, vout },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![
            TxOut {
                value: Amount::from_sat(120_000),
                script_pubkey: to.script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(78_000),
                script_pubkey: spk(true, 0),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).expect("psbt");
    for i in 0..2 {
        let pin = &mut psbt.inputs[i];
        pin.witness_utxo = Some(parent.output[i].clone());
        pin.non_witness_utxo = Some(parent.clone());
        describe(
            p,
            false,
            i as u32,
            &mut pin.redeem_script,
            &mut pin.witness_script,
            &mut pin.bip32_derivation,
        );
    }
    let out = &mut psbt.outputs[1];
    describe(
        p,
        true,
        0,
        &mut out.redeem_script,
        &mut out.witness_script,
        &mut out.bip32_derivation,
    );
    psbt
}

/// Signs `psbt` with the multisig key of `words` (the second signature,
/// as another cosigner would), then finalizes.
pub fn cosign(psbt: &mut Psbt, words: &str, network: Network) -> bool {
    let mut s = gallium_core::secrets::Secrets::empty();
    s.master = Some(Box::new(master(words, network)));
    gallium_core::device::sign(psbt, &s, network).expect("cosign");
    gallium_core::device::finalize(psbt)
}

/// The signing test new wallets go through ([`crate::proof`]), as the
/// signer runs it: a wallet of the device's accounts `wanted`, and a
/// 2-of-3 of each kind with its own key at the path Gallium asks for.
pub fn signing_test(
    driver: &dyn crate::Driver,
    network: Network,
    wanted: &[(ScriptType, u32)],
    ui: &dyn crate::Ui,
) {
    use crate::proof::{Proof, on_device};
    use gallium_core::types::Chain;
    use gallium_core::wallet::Wallet;
    let chain = match network {
        Network::Bitcoin => Chain::Mainnet,
        _ => Chain::Testnet4,
    };
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    let mut w = Wallet::watch_only("Signing test", chain);
    for a in driver.accounts(network, wanted, ui).expect("accounts") {
        let k = a.key;
        w.add_account_xpub("account", k.xpub, k.path, k.fingerprint, a.script_type);
    }
    w.recompute();
    let proofs = Proof::all(&w, None, driver.blind()).expect("test transactions");
    on_device(driver, &proofs, "", ui).expect("signing test");
    println!("signing test: {} accounts", w.keychains().len());
    for st in ScriptType::MULTI {
        let path = gallium_core::multisig::device_path(driver.id(), coin, 0, st).expect("path");
        let key = driver.key(network, &path, ui).expect("multisig key");
        let fp = key.fingerprint;
        let mut w = Wallet::watch_only("Signing test", chain);
        w.add_multisig(policy_with(key, network, st))
            .expect("multisig");
        let proofs = Proof::all(&w, Some(fp), driver.blind()).expect("test transactions");
        on_device(driver, &proofs, "Signing test", ui).expect("signing test");
        println!("signing test: multisig {}", st.short());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &str = "all all all all all all all all all all all all";
    const NET: Network = Network::Testnet;

    /// The signer reviews a device key's multisig spend from that key
    /// alone: both inputs and the change are the wallet's.
    #[test]
    fn review_as_one_key() {
        let p = policy(ALL, NET, ScriptType::P2wshMulti);
        let psbt = psbt(&p, NET);
        let k = &p.keys[0];
        let account = gallium_core::device::AccountXpub {
            fingerprint: k.fingerprint,
            path: k.path.clone(),
            xpub: k.xpub,
        };
        let r =
            gallium_core::device::review_accounts(&psbt, &[account], NET, std::slice::from_ref(&p))
                .expect("review");
        assert!(r.inputs.iter().all(|i| i.ours.is_some()), "inputs ours");
        assert!(r.outputs[0].ours.is_none(), "payment is not ours");
        assert!(r.outputs[1].ours.is_some(), "change is ours");
    }

    /// A multisig signature for anything but this transaction is caught.
    #[test]
    fn multisig_signatures_checked() {
        for st in ScriptType::MULTI {
            let p = policy(ALL, NET, st);
            let mut good = psbt(&p, NET);
            assert!(!cosign(&mut good, OTHERS[0], NET), "one of two");
            crate::check_signatures(&good).expect("good signatures");
            // The same signatures on a transaction paying more to the
            // stranger: refused.
            let mut bad = psbt(&p, NET);
            bad.unsigned_tx.output[0].value = Amount::from_sat(150_000);
            bad.unsigned_tx.output[1].value = Amount::from_sat(48_000);
            for (b, g) in bad.inputs.iter_mut().zip(&good.inputs) {
                b.partial_sigs = g.partial_sigs.clone();
            }
            assert_eq!(crate::check_signatures(&bad), Err(0), "{}", st.short());
        }
    }
}
