//! What a wallet's file lets its finder do, so that the app and the signer
//! say the same of a file without a password.

use crate::keys::KeychainKind;
use crate::wallet::Wallet;

/// The signing keys inside a wallet file (never those on a device or in a
/// key file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKeys {
    /// None: they are elsewhere, or there are none.
    None,
    /// Enough to spend.
    Enough,
    /// Some of a multisig's: between one and `most`, of the `needed`. The
    /// app does not know which of the keys it has no device for are inside.
    Some { most: usize, needed: usize },
}

impl FileKeys {
    pub fn of(w: &Wallet) -> FileKeys {
        if let Some(p) = w.keychains().iter().find_map(|k| k.policy()) {
            if !w.has_seed() {
                return FileKeys::None;
            }
            let elsewhere = p
                .keys
                .iter()
                .filter(|k| w.key_devices.contains_key(&k.fingerprint.to_string()))
                .count();
            return match p.threshold {
                1 => FileKeys::Enough,
                needed => FileKeys::Some {
                    most: (p.keys.len() - elsewhere).max(1),
                    needed,
                },
            };
        }
        let imported = |k: &crate::keys::Keychain| matches!(k.kind, KeychainKind::Imported { .. });
        let seed = w.has_seed() && w.key_file().is_none() && w.hardware().is_none();
        if seed || w.keychains().iter().any(imported) {
            FileKeys::Enough
        } else {
            FileKeys::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multisig::{MultiKey, Policy, bip48_path, bip87_path};
    use crate::types::{Chain, ScriptType};
    use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};

    fn vault(threshold: usize, paths: [DerivationPath; 3]) -> Policy {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let keys = paths
            .into_iter()
            .enumerate()
            .map(|(i, path)| {
                let m = Xpriv::new_master(bitcoin::Network::Bitcoin, &[i as u8 + 1; 32]).unwrap();
                MultiKey {
                    fingerprint: m.fingerprint(&secp),
                    xpub: Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).unwrap()),
                    path,
                }
            })
            .collect();
        Policy::new(
            threshold,
            keys,
            ScriptType::P2wshMulti,
            bitcoin::Network::Bitcoin,
        )
        .unwrap()
    }

    fn bip48(account: u32) -> DerivationPath {
        bip48_path(0, account, ScriptType::P2wshMulti).unwrap()
    }

    #[test]
    fn what_the_file_can_do() {
        let (mut w, _) = Wallet::demo(Chain::Mainnet);
        assert_eq!(FileKeys::of(&w), FileKeys::Enough);

        let p = vault(2, [bip48(0), bip48(0), bip48(0)]);
        let fps: Vec<String> = p.keys.iter().map(|k| k.fingerprint.to_string()).collect();
        w = Wallet::empty("v", Chain::Mainnet);
        w.add_multisig(p).unwrap();
        for fp in &fps {
            w.key_devices.insert(fp.clone(), "trezor".into());
        }
        assert_eq!(FileKeys::of(&w), FileKeys::None, "every key on a device");

        // One seed in the file, two devices; then nothing known of a second.
        w.has_seed = true;
        w.key_devices.remove(&fps[0]);
        let some = |most| FileKeys::Some { most, needed: 2 };
        assert_eq!(FileKeys::of(&w), some(1));
        w.key_devices.remove(&fps[1]);
        assert_eq!(FileKeys::of(&w), some(2));

        let mut any = Wallet::empty("v", Chain::Mainnet);
        let one = vault(1, [bip48(0), bip48(0), bip48(0)]);
        any.add_multisig(one).unwrap();
        any.has_seed = true;
        assert_eq!(FileKeys::of(&any), FileKeys::Enough);
    }

    #[test]
    fn a_vault_number_only_where_every_key_has_it() {
        let tangem = |n| bip87_path(0, n).unwrap();
        let number = |paths| vault(2, paths).vault_number();
        assert_eq!(number([bip48(3), bip48(3), tangem(3)]), Some(3));
        assert_eq!(number([bip48(3), bip48(3), tangem(2)]), None);
        assert_eq!(
            number([bip48(0), bip48(0), "m/44'/0'/0'".parse().unwrap()]),
            None
        );
        assert_eq!(
            number([bip48(0), bip48(0), "m/87/0/0".parse().unwrap()]),
            None
        );
    }
}
