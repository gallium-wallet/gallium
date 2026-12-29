//! Shared fixtures for the fuzz targets: fixed keys and wallets, so every
//! run checks the same code paths with what an attacker controls varying.

use bitcoin::bip32::Xpub;
use gallium_core::multisig::{MultiKey, Policy, bip48_path};
use gallium_core::secrets::Secrets;
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::Wallet;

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

/// Electrum's old (1.x, legacy) test seed.
pub const OLD_SEED: &str =
    "early given garden bond decay curtain companion random storm chair learn lust";

/// A wallet of an old Electrum seed (legacy, not BIP32), and its secrets.
pub fn electrum_old_wallet() -> (Wallet, Secrets) {
    use gallium_core::electrum::{self, Keys, SeedType};
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let Ok(Keys::Old(old)) = electrum::keys(&secp, OLD_SEED, "", bitcoin::Network::Bitcoin)
    else {
        panic!("an old seed")
    };
    let mut w = Wallet::seeded("old", Chain::Mainnet);
    w.add_electrum_old(old.mpk);
    let s = Secrets {
        mnemonic: Some(zeroize::Zeroizing::new(OLD_SEED.into())),
        electrum: Some(SeedType::Old),
        master: None,
        old: Some(old),
        imported: Vec::new(),
        more: Vec::new(),
    };
    (w, s)
}

/// A 2-of-3 policy over the test seeds, and secrets holding two of them.
pub fn multisig() -> (Policy, Secrets) {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut held = Secrets::empty();
    let mut keys = Vec::new();
    for (i, w) in SEEDS.iter().enumerate() {
        let (_, s) = Wallet::from_mnemonic("k", Chain::Mainnet, w, "", &[]).expect("seed");
        let master = *s.master.as_deref().expect("master");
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

/// An input for the `electrum` target: `flags` (bit 0: mainnet, bit 1:
/// resume with the first half of the pool), the server's transactions
/// with their heights (≤ 0: mempool), then its choices (0: honest).
pub fn electrum_input(flags: u8, pool: &[(Vec<u8>, i32)], choices: &[u8]) -> Vec<u8> {
    let mut v = vec![flags, pool.len() as u8];
    for (raw, height) in pool {
        v.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        v.extend_from_slice(raw);
        v.extend_from_slice(&height.to_le_bytes());
    }
    v.extend_from_slice(choices);
    v
}
