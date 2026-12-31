//! "To restore this wallet you need": what brings a wallet back where this
//! computer is lost, said when it is made and in its Information window.
//! It names things to keep, never a secret.

use bitcoin::bip32::{ChildNumber, DerivationPath};

use crate::keys::KeychainKind;
use crate::types::{ScriptType, device_name, has_screen, is_hardware};
use crate::wallet::Wallet;

/// Where a single-key wallet's keys come back from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin<'a> {
    /// Words, or shares, the user keeps: what to call them, and whether a
    /// passphrase goes with them (None: not known).
    Words(&'a str, Option<bool>),
    /// A key file of its own, made from words.
    KeyFile,
    /// A hardware wallet's id.
    Device(&'a str),
    PrivateKeys,
    /// Public keys or addresses: nothing here spends.
    Watched,
}

const PASSPHRASE: &str =
    "The passphrase (“25th word”) you chose: without it the words open another, empty wallet.";
const MAYBE_PASSPHRASE: &str = "If you set a passphrase (“25th word”), that too: without it the words open another, empty wallet.";
/// Begins a line that belongs under the one before it.
pub const UNDER: &str = "\t";
pub const ONLY_HERE: &str =
    "Labels, compartments and frozen coins are only in the wallet file: back it up to keep them.";

/// The list for a single-key wallet (or one of keys and addresses):
/// where its keys come from, and its accounts (type and path) on the
/// network of coin type `coin`.
pub fn single(
    origins: &[Origin],
    accounts: &[(ScriptType, DerivationPath)],
    coin: u32,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for o in origins {
        match *o {
            Origin::Words(what, passphrase) => {
                out.push(format!("{what}, written down."));
                match passphrase {
                    Some(true) => out.push(PASSPHRASE.into()),
                    None => out.push(MAYBE_PASSPHRASE.into()),
                    Some(false) => {}
                }
            }
            Origin::KeyFile => out.push(
                "The key file and its password; or the seed words (and passphrase, if any) it was made from."
                    .into(),
            ),
            Origin::Device(id) => {
                let name = device_name(id);
                out.push(format!(
                    "Your {name}, or the backup made when it was set up: losing both loses the coins."
                ));
                if has_screen(id) {
                    out.push(format!(
                        "The passphrase, if you use one on your {name}: the backup does not hold it."
                    ));
                }
            }
            Origin::PrivateKeys => {
                out.push("The private keys themselves: no seed words bring them back.".into())
            }
            Origin::Watched => out.push(
                "The public keys or addresses you watch. This brings back watching only, not spending."
                    .into(),
            ),
        }
    }
    // Electrum's own seeds have their one account at Electrum's place.
    let electrum = origins
        .iter()
        .any(|o| matches!(o, Origin::Words(w, _) if w.contains("Electrum")));
    if !accounts.is_empty() {
        let list: Vec<String> = accounts
            .iter()
            .map(|(t, p)| format!("{} at {}", t.label(), shown(p)))
            .collect();
        out.push(format!("Where the coins are: {}.", list.join("; ")));
        if !electrum {
            out.extend(unusual(accounts, coin));
        }
    }
    out.push(ONLY_HERE.into());
    out
}

fn shown(p: &DerivationPath) -> String {
    format!("m/{}", p.to_string().trim_start_matches("m/"))
}

/// A warning about the accounts other wallets do not find by themselves.
pub fn unusual(accounts: &[(ScriptType, DerivationPath)], coin: u32) -> Option<String> {
    let paths: Vec<String> = accounts
        .iter()
        .filter(|(t, p)| !usual(*t, p, coin))
        .map(|(_, p)| shown(p))
        .collect();
    (!paths.is_empty()).then(|| {
        format!(
            "Other wallets may not look at {} by themselves: write that down too.",
            paths.join(" or ")
        )
    })
}

/// Whether `path` is the first account of its type, where every wallet looks.
fn usual(t: ScriptType, path: &DerivationPath, coin: u32) -> bool {
    let step = |i| ChildNumber::from_hardened_idx(i).ok();
    let standard: Option<Vec<ChildNumber>> = [t.purpose(), coin, 0].into_iter().map(step).collect();
    standard.is_some_and(|s| path.into_iter().copied().eq(s))
}

/// The list for a multisig: `keys` says for each where it comes back from.
pub fn multisig(threshold: usize, keys: &[String]) -> Vec<String> {
    let n = keys.len();
    let mut out = vec![
        format!(
            "The descriptor or setup file, which names all {n} keys (Wallet → Information): without it the keys alone do not find the coins."
        ),
        format!("To spend, any {threshold} of the {n} keys:"),
    ];
    out.extend(keys.iter().map(|k| format!("{UNDER}{k}")));
    out.push(ONLY_HERE.into());
    out
}

/// What to keep so that the key on `device` (none: not known) comes back.
pub fn key_backup(device: Option<&str>) -> String {
    match device {
        // Its cards back each other up; words only if chosen at setup.
        Some("tangem") => {
            "Your Tangem card or another card of its set; or its recovery words, if it was set up with any."
                .into()
        }
        Some(d) if is_hardware(d) => {
            let name = device_name(d);
            let passphrase = if has_screen(d) {
                " The passphrase too, if you use one: the backup does not hold it."
            } else {
                ""
            };
            format!("Your {name}, or the backup made when it was set up.{passphrase}")
        }
        Some(_) => {
            "The key file and its password; or the seed words (and passphrase, if any) it was made from."
                .into()
        }
        None => {
            "Its seed words (and passphrase, if any), or the device or key file that holds it. If someone else has it, they keep its backup."
                .into()
        }
    }
}

/// What makes the key on `device` (none: not known) sign in another
/// wallet; `seed`: this wallet's file has one.
pub fn sign_elsewhere(device: Option<&str>, seed: bool) -> String {
    const KINDS: &str = "BIP39 words, Shamir (SLIP39) shares or Electrum's own words";
    match device {
        Some(d) if is_hardware(d) => {
            let name = device_name(d);
            format!(
                "The export has only its public key. To sign, add your {name} itself there, if that wallet works with it. If not, keep paying from Gallium."
            )
        }
        Some(_) => format!(
            "Gallium key files use Gallium's own format. To restore this key elsewhere you need what it was made from: {KINDS}, with the passphrase if you set one. Check that the other wallet takes that kind. Keep the key file until you have signed there."
        ),
        None if seed => format!(
            "Enter its backup there: {KINDS}, with the passphrase if you set one. Check that the other wallet takes that kind, and choose it there: the wrong kind gives another key. Shamir shares are only where you wrote them down; Gallium cannot show them."
        ),
        None => {
            "Whoever has it signs with it: with its words, or on the device that holds it.".into()
        }
    }
}

/// The list for a wallet as it stands.
pub fn of_wallet(w: &Wallet) -> Vec<String> {
    if let Some(p) = w.keychains().iter().find_map(|k| k.policy()) {
        let keys: Vec<String> = p
            .keys
            .iter()
            .map(|k| {
                let fp = k.fingerprint;
                match w.key_devices.get(&fp.to_string()) {
                    Some(d) => format!("Key [{fp}]: your {}, or its backup.", device_name(d)),
                    None => format!(
                        "Key [{fp}]: its seed words (and passphrase, if any), or the device or key file that holds it."
                    ),
                }
            })
            .collect();
        return multisig(p.threshold, &keys);
    }
    let mut origins = Vec::new();
    let mut accounts = Vec::new();
    let mut add = |o| {
        if !origins.contains(&o) {
            origins.push(o);
        }
    };
    for k in w.keychains() {
        match &k.kind {
            KeychainKind::Account {
                path, script_type, ..
            } => {
                add(if w.key_file().is_some() {
                    Origin::KeyFile
                } else if let Some(d) = w.hardware() {
                    Origin::Device(d)
                } else if w.has_seed() {
                    Origin::Words("The seed words (or Shamir shares)", None)
                } else {
                    Origin::Watched
                });
                accounts.push((*script_type, path.clone()));
            }
            KeychainKind::ElectrumOld { .. } => add(if w.key_file().is_some() {
                Origin::KeyFile
            } else if w.has_seed() {
                Origin::Words("The old Electrum words", Some(false))
            } else {
                Origin::Watched
            }),
            KeychainKind::Imported { .. } => add(Origin::PrivateKeys),
            KeychainKind::Watched { .. } => add(Origin::Watched),
            KeychainKind::Multisig(_) => {}
        }
    }
    if origins.is_empty() {
        return Vec::new();
    }
    single(&origins, &accounts, w.chain.coin_type())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(p: &str) -> DerivationPath {
        p.parse().unwrap()
    }

    #[test]
    fn a_seed_and_its_passphrase() {
        let account = [(ScriptType::P2wpkh, path("84'/0'/0'"))];
        let words = |p| single(&[Origin::Words("The 12 seed words", p)], &account, 0).join("\n");
        let with = words(Some(true));
        assert!(
            with.contains("12 seed words") && with.contains("passphrase (“25th word”) you chose")
        );
        assert!(with.contains("at m/84'/0'/0'") && !with.contains("may not look"));
        assert!(!words(Some(false)).contains("passphrase"));
        assert!(words(None).contains("If you set a passphrase"));
    }

    #[test]
    fn an_unusual_path_is_to_be_written_down() {
        for p in ["84'/0'/3'", "84'/0'/0'/0'", "84'/1'/0'"] {
            let list = single(&[], &[(ScriptType::P2wpkh, path(p))], 0).join("\n");
            assert!(list.contains("may not look at m/"), "{p}");
        }
    }

    #[test]
    fn devices_keys_and_multisig() {
        let trezor = single(&[Origin::Device("trezor")], &[], 0).join("\n");
        assert!(trezor.contains("Your Trezor, or the backup") && trezor.contains("passphrase"));
        let card = single(&[Origin::Device("tangem")], &[], 0).join("\n");
        assert!(!card.contains("passphrase"));
        let watched = single(&[Origin::Watched], &[], 0).join("\n");
        assert!(watched.contains("not spending"));
        assert!(key_backup(Some("tangem")).contains("if it was set up with any"));
        assert!(key_backup(Some("trezor")).contains("passphrase"));
        assert!(!key_backup(Some("tapsigner")).contains("passphrase"));
        assert!(key_backup(Some("keyfile:ab")).starts_with("The key file"));
        assert!(key_backup(None).contains("someone else"));
        let keys = ["a".to_string(), "b".into(), "c".into()];
        let vault = multisig(2, &keys).join("\n");
        assert!(vault.contains("all 3 keys") && vault.contains("any 2 of the 3"));
    }
}
