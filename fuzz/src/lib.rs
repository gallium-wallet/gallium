//! Shared fixtures for the fuzz targets: fixed keys and wallets, so every
//! run checks the same code paths with what an attacker controls varying.

use bitcoin::bip32::Xpub;
use illidium_core::multisig::{MultiKey, Policy, bip48_path};
use illidium_core::secrets::Secrets;
use illidium_core::types::{Chain, ScriptType};
use illidium_core::wallet::Wallet;

pub const SEEDS: [&str; 3] = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
];

/// A wallet with every single-key type, and its secrets.
pub fn single_wallet() -> (Wallet, Secrets) {
    Wallet::from_mnemonic("fuzz", Chain::Mainnet, SEEDS[0], "", &ScriptType::ALL)
        .expect("test seed")
}

/// A 2-of-3 policy over the test seeds, and secrets holding two of them.
pub fn multisig() -> (Policy, Secrets) {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut held = Secrets::empty();
    let mut keys = Vec::new();
    for (i, w) in SEEDS.iter().enumerate() {
        let (_, s) = Wallet::from_mnemonic("k", Chain::Mainnet, w, "", &[]).expect("seed");
        let master = s.master.expect("master");
        let path = bip48_path(0, 0, ScriptType::P2wshMulti).expect("path");
        let x = master.derive_priv(&secp, &path).expect("derive");
        keys.push(MultiKey {
            fingerprint: master.fingerprint(&secp),
            path,
            xpub: Xpub::from_priv(&secp, &x),
        });
        if i < 2 {
            held.absorb(s);
        }
    }
    let p =
        Policy::new(2, keys, ScriptType::P2wshMulti, bitcoin::Network::Bitcoin).expect("policy");
    (p, held)
}
