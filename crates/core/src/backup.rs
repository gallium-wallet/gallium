//! A wallet's public side in the forms other wallets take: SLIP-132 keys
//! (zpub, Zpub, …) for Electrum, output descriptors for Sparrow and
//! Bitcoin Core, and a Coldcard-style multisig setup file. Public data
//! only: with these another wallet can watch, not spend.

use bitcoin::NetworkKind;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};

use crate::keys::{KeychainId, KeychainKind};
use crate::multisig::Policy;
use crate::types::ScriptType;
use crate::wallet::Wallet;
use crate::watch::descriptor_checksum;

/// Coldcard refuses longer multisig names.
const SETUP_NAME_MAX: usize = 20;

/// `xpub` with the SLIP-132 version bytes of `st` (zpub for native SegWit,
/// Zpub for native multisig, …); plain xpub/tpub where there are none
/// (legacy, Taproot).
pub fn slip132(xpub: &Xpub, st: ScriptType) -> String {
    let main = xpub.network == NetworkKind::Main;
    let version: Option<[u8; 4]> = match (st, main) {
        (ScriptType::P2wpkh, true) => Some([0x04, 0xb2, 0x47, 0x46]),
        (ScriptType::P2wpkh, false) => Some([0x04, 0x5f, 0x1c, 0xf6]),
        (ScriptType::P2shP2wpkh, true) => Some([0x04, 0x9d, 0x7c, 0xb2]),
        (ScriptType::P2shP2wpkh, false) => Some([0x04, 0x4a, 0x52, 0x62]),
        (ScriptType::P2wshMulti, true) => Some([0x02, 0xaa, 0x7e, 0xd3]),
        (ScriptType::P2wshMulti, false) => Some([0x02, 0x57, 0x54, 0x83]),
        (ScriptType::P2shP2wshMulti, true) => Some([0x02, 0x95, 0xb4, 0x3f]),
        (ScriptType::P2shP2wshMulti, false) => Some([0x02, 0x42, 0x89, 0xef]),
        _ => None,
    };
    match version {
        Some(v) => {
            let mut b = xpub.encode();
            b[..4].copy_from_slice(&v);
            bitcoin::base58::encode_check(&b)
        }
        None => xpub.to_string(),
    }
}

fn origin(fp: Fingerprint, path: &DerivationPath) -> String {
    let p = path.to_string().replace('\'', "h");
    let p = p.trim_start_matches('m').trim_start_matches('/');
    if p.is_empty() {
        format!("[{fp}]")
    } else {
        format!("[{fp}/{p}]")
    }
}

/// A single-key account's descriptor with both chains and its checksum.
pub fn account_descriptor(
    fp: Fingerprint,
    path: &DerivationPath,
    xpub: &Xpub,
    st: ScriptType,
) -> Option<String> {
    let key = format!("{}{xpub}/<0;1>/*", origin(fp, path));
    let d = match st {
        ScriptType::P2pkh => format!("pkh({key})"),
        ScriptType::P2shP2wpkh => format!("sh(wpkh({key}))"),
        ScriptType::P2wpkh => format!("wpkh({key})"),
        ScriptType::P2tr => format!("tr({key})"),
        _ => return None,
    };
    Some(match descriptor_checksum(&d) {
        Some(c) => format!("{d}#{c}"),
        None => d,
    })
}

impl Policy {
    /// The multisig setup file Coldcard, Passport and Keystone import
    /// (and `multisig::parse_import` reads back).
    pub fn setup_file(&self, name: &str) -> String {
        let name: String = name
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(SETUP_NAME_MAX)
            .collect();
        let name = if name.trim().is_empty() {
            "Gallium".to_string()
        } else {
            name.trim().to_string()
        };
        let format = match self.script_type {
            ScriptType::P2shP2wshMulti => "P2SH-P2WSH",
            _ => "P2WSH",
        };
        let mut out = format!(
            "# Gallium multisig setup file\nName: {name}\nPolicy: {} of {}\nFormat: {format}\n",
            self.threshold,
            self.keys.len()
        );
        // `m/` included: Passport checks the path's slashes against the
        // key's depth (`multisig_wallet.py`, `check_xpub`).
        for k in &self.keys {
            out += &format!(
                "\nDerivation: m/{}\n{}: {}\n",
                k.path,
                k.fingerprint.to_string().to_uppercase(),
                k.xpub
            );
        }
        out
    }
}

/// A wallet or device to use this wallet with, and what it takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub name: &'static str,
    /// What it takes, in a line.
    pub takes: &'static str,
    /// What using it there gives, and what it does not.
    pub gives: String,
    pub steps: Vec<String>,
    /// To copy: what it is, and the text.
    pub values: Vec<(String, String)>,
    /// It takes the multisig's setup file.
    pub setup_file: bool,
    /// A wallet that takes seed words or devices, so that it can pay too.
    pub pays: bool,
    /// The keychains it covers.
    pub keychains: Vec<KeychainId>,
}

/// Where this wallet's public keys can go; none for single keys and
/// addresses, which are their own backup.
pub fn exports(w: &Wallet) -> Vec<Export> {
    // Each with the descriptor and what Electrum takes, if there is one.
    let mut accounts = Vec::new();
    let mut policy = None;
    for k in w.keychains() {
        match &k.kind {
            KeychainKind::Account {
                xpub,
                path,
                master_fingerprint,
                script_type,
            } => accounts.push((
                k.id,
                k.name.clone(),
                account_descriptor(*master_fingerprint, path, xpub, *script_type),
                (*script_type != ScriptType::P2tr).then(|| slip132(xpub, *script_type)),
            )),
            KeychainKind::ElectrumOld { mpk } => {
                accounts.push((k.id, k.name.clone(), None, Some(mpk.to_hex())));
            }
            KeychainKind::Multisig(p) => {
                policy.get_or_insert((k.id, p));
            }
            KeychainKind::Imported { .. } | KeychainKind::Watched { .. } => {}
        }
    }
    if let Some((id, p)) = policy {
        return multisig_exports(id, p);
    }
    let several = accounts.len() > 1;
    let mut out = Vec::new();
    let mut add = |name, takes, steps: Vec<String>, values: Vec<(KeychainId, String, String)>| {
        if !values.is_empty() {
            out.push(Export {
                name,
                takes,
                gives: format!(
                    "This makes a watch-only wallet in {name}: it shows your balance and history, \
                     but cannot pay.{}",
                    how_to_pay(name)
                ),
                pays: name != CORE,
                steps,
                keychains: values.iter().map(|v| v.0).collect(),
                values: values.into_iter().map(|v| (v.1, v.2)).collect(),
                setup_file: false,
            });
        }
    };
    let each = if several {
        " Each account is a wallet of its own there."
    } else {
        ""
    };
    let descriptors: Vec<_> = accounts
        .iter()
        .filter_map(|a| Some((a.0, a.1.clone(), a.2.clone()?)))
        .collect();
    let keys = accounts
        .iter()
        .filter_map(|a| Some((a.0, a.1.clone(), a.3.clone()?)))
        .collect();
    add(
        "Sparrow Wallet",
        "Output descriptor",
        vec![
            format!("In Sparrow, make a new wallet and give it the descriptor below.{each}"),
            COMPARE.into(),
        ],
        descriptors.clone(),
    );
    add(
        "Electrum",
        "Master public key",
        vec![
            format!("In Electrum, make a new Standard wallet and choose “Use a master key”.{each}"),
            "Paste the key below.".into(),
            COMPARE.into(),
        ],
        keys,
    );
    add(
        CORE,
        "importdescriptors command",
        core_steps(),
        descriptors
            .into_iter()
            .map(|(id, n, d)| (id, n, core_import(&d)))
            .collect(),
    );
    out
}

const CORE: &str = "Bitcoin Core";

/// Core's wallet imports descriptors, never seed words.
fn how_to_pay(name: &str) -> &'static str {
    if name == CORE {
        " Bitcoin Core takes no seed words: to pay, use Gallium or another wallet."
    } else {
        " How to pay from there too is at the end of this page."
    }
}

const COMPARE: &str = "Compare the addresses below with the ones shown there.";

fn core_steps() -> Vec<String> {
    vec![
        "Make a blank wallet without private keys: createwallet \"name\" true true.".into(),
        "Run the command below for that wallet. It looks through the whole blockchain, which takes long; a pruned node may not be able to.".into(),
        COMPARE.into(),
    ]
}

/// The command `make backup-check` runs, with a range as long as Core's own.
fn core_import(descriptor: &str) -> String {
    format!(
        "importdescriptors '[{{\"desc\": \"{descriptor}\", \"timestamp\": 0, \"range\": [0, 999]}}]'"
    )
}

fn multisig_exports(id: KeychainId, p: &Policy) -> Vec<Export> {
    let export = |name, takes, steps, values, setup_file| Export {
        name,
        takes,
        gives: if setup_file {
            format!(
                "This tells the {name} your vault's rule and public keys, so that it can check \
                 what it is asked to sign. It moves no private key."
            )
        } else {
            format!(
                "This gives {name} the public side of your vault: it shows your balance and \
                 history, but cannot pay.{}",
                how_to_pay(name)
            )
        },
        pays: !setup_file && name != CORE,
        steps,
        values,
        setup_file,
        keychains: vec![id],
    };
    let descriptor = || vec![("Output descriptor".to_string(), p.descriptor())];
    let paste = |name: &str| {
        vec![
            format!("In {name}, make or import a wallet from the descriptor below."),
            COMPARE.into(),
        ]
    };
    let file = |name: &str| {
        vec![
            "Save the setup file to a memory card.".to_string(),
            format!("Import it as a multisig on your {name}, and compare its keys and rule there."),
            "Compare an address below with the one your device shows.".into(),
        ]
    };
    const DESCRIPTOR: &str = "Output descriptor";
    const FILE: &str = "Register the vault using a setup file";
    vec![
        export("Sparrow Wallet", DESCRIPTOR, paste("Sparrow"), descriptor(), false),
        export(
            "Electrum",
            "Cosigner public keys and spending rule",
            vec![
                format!(
                    "In Electrum, make a new Multi-signature wallet: {} cosigners, {} signatures.",
                    p.keys.len(),
                    p.threshold
                ),
                "Paste one key below for each cosigner, in any order: the first under “Use a master key”, the others under “Enter cosigner key”.".into(),
                COMPARE.into(),
            ],
            p.keys
                .iter()
                .map(|k| (k.fingerprint.to_string(), slip132(&k.xpub, p.script_type)))
                .collect(),
            false,
        ),
        export(
            CORE,
            "importdescriptors command",
            core_steps(),
            vec![("Command".into(), core_import(&p.descriptor()))],
            false,
        ),
        export("Specter", DESCRIPTOR, paste("Specter"), descriptor(), false),
        export("Nunchuk", DESCRIPTOR, paste("Nunchuk"), descriptor(), false),
        export("Coldcard", FILE, file("Coldcard"), Vec::new(), true),
        export("Passport", FILE, file("Passport"), Vec::new(), true),
        export("Keystone", FILE, file("Keystone"), Vec::new(), true),
    ]
}

/// Everything another wallet needs to watch this one (and, with the seed
/// words, to restore it), as text to read or copy.
pub fn backup_text(w: &Wallet) -> String {
    let mut out = Vec::new();
    for k in w.keychains() {
        match &k.kind {
            KeychainKind::Account {
                xpub,
                path,
                master_fingerprint,
                script_type,
            } => {
                let electrum = if *script_type == ScriptType::P2tr {
                    "Electrum: no Taproot wallets; use the descriptor".to_string()
                } else {
                    format!(
                        "Electrum (Standard wallet → Use a master key): {}",
                        slip132(xpub, *script_type)
                    )
                };
                let mut s = format!(
                    "{}\n  Seed fingerprint {master_fingerprint}, path m/{}\n  {electrum}",
                    k.name,
                    path.to_string().trim_start_matches("m/"),
                );
                if let Some(d) = account_descriptor(*master_fingerprint, path, xpub, *script_type) {
                    s += &format!("\n  Descriptor (Sparrow, Bitcoin Core): {d}");
                }
                out.push(s);
            }
            KeychainKind::Multisig(p) => {
                let keys: Vec<String> = p
                    .keys
                    .iter()
                    .map(|key| {
                        format!(
                            "    [{}] {}",
                            key.fingerprint,
                            slip132(&key.xpub, p.script_type)
                        )
                    })
                    .collect();
                out.push(format!(
                    "{} ({})\n  Electrum (Multi-signature wallet, {} of {}; one cosigner key each):\n{}\n  Descriptor (Sparrow, Bitcoin Core, Specter, Nunchuk): {}\n  Setup file (Coldcard, Passport, Keystone: save as a .txt file):\n{}",
                    k.name,
                    p.size(),
                    p.threshold,
                    p.keys.len(),
                    keys.join("\n"),
                    p.descriptor(),
                    p.setup_file(&w.name)
                        .lines()
                        .map(|l| format!("    {l}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                ));
            }
            KeychainKind::ElectrumOld { mpk } => out.push(format!(
                "{} (legacy: uncompressed P2PKH keys, Electrum 1.x)\n  Seed fingerprint {}\n  Electrum (Standard wallet → Use a master key): {}\n  No descriptor: not BIP32, only Electrum reads this key",
                k.name,
                mpk.fingerprint(),
                mpk.to_hex()
            )),
            KeychainKind::Imported { .. } | KeychainKind::Watched { .. } => {}
        }
    }
    if out.is_empty() {
        return "Nothing to export: this wallet has single keys or addresses only \
                (their keys or addresses are the backup)."
            .into();
    }
    out.push(
        "Public keys only: another wallet can watch with these, not spend. \
         The seed words restore the keys; a multisig also needs the descriptor or setup file."
            .into(),
    );
    out.join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Chain;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn zpub_of_the_test_seed() {
        // BIP84's test vector: account 0 of the "abandon … about" seed.
        let (w, secrets) = Wallet::from_mnemonic("t", Chain::Mainnet, ABANDON, "", &[]).unwrap();
        let mut w = w;
        w.add_account(ScriptType::P2wpkh, 0, &secrets).unwrap();
        let text = backup_text(&w);
        assert!(
            text.contains("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"),
            "{text}"
        );
        assert!(text.contains("wpkh([73c5da0a/84h/0h/0h]xpub"));
        assert!(text.contains("/<0;1>/*)#"));
    }

    /// Every destination takes what the text of all formats says; Electrum
    /// is not offered for Taproot.
    #[test]
    fn exports_by_destination() {
        let (mut w, secrets) =
            Wallet::from_mnemonic("t", Chain::Mainnet, ABANDON, "", &[]).unwrap();
        w.add_account(ScriptType::P2tr, 0, &secrets).unwrap();
        let names = |w: &Wallet| exports(w).iter().map(|e| e.name).collect::<Vec<_>>();
        assert_eq!(names(&w), ["Sparrow Wallet", "Bitcoin Core"]);
        w.add_account(ScriptType::P2wpkh, 0, &secrets).unwrap();
        assert_eq!(names(&w), ["Sparrow Wallet", "Electrum", "Bitcoin Core"]);
        let all = backup_text(&w);
        for e in exports(&w) {
            assert_eq!(e.keychains.len(), e.values.len(), "{}", e.name);
            for (_, v) in &e.values {
                let v = v.split('"').find(|p| p.contains('(')).unwrap_or(v);
                assert!(all.contains(v), "{}: {v}", e.name);
            }
        }
        let electrum = &exports(&w)[1];
        assert_eq!(electrum.values.len(), 1);
        let first = w.first_addresses(electrum.keychains[0], false, 3);
        // BIP84's test vectors.
        assert_eq!(first[0], "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        assert_eq!(first[1], "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
        assert_eq!(first.len(), 3);
        let change = w.first_addresses(electrum.keychains[0], true, 1);
        assert_eq!(change, ["bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"]);
    }

    #[test]
    fn setup_file_reads_back() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let keys: Vec<crate::multisig::MultiKey> = [
            ABANDON,
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        ]
        .iter()
        .map(|words| {
            let (_, s) = Wallet::from_mnemonic("k", Chain::Mainnet, words, "", &[]).unwrap();
            let m = *s.master.as_deref().unwrap();
            let path = crate::multisig::bip48_path(0, 0, ScriptType::P2wshMulti).unwrap();
            crate::multisig::MultiKey {
                fingerprint: m.fingerprint(&secp),
                xpub: Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).unwrap()),
                path,
            }
        })
        .collect();
        let p = Policy::new(2, keys, ScriptType::P2wshMulti, bitcoin::Network::Bitcoin).unwrap();
        for e in multisig_exports(0, &p) {
            if e.name == "Bitcoin Core" {
                // One quoted argument, whole JSON in it.
                let parts: Vec<&str> = e.values[0].1.split('\'').collect();
                assert_eq!(
                    (parts[0], parts[2], parts.len()),
                    ("importdescriptors ", "", 3)
                );
                let json: serde_json::Value = serde_json::from_str(parts[1]).unwrap();
                assert_eq!(json[0]["desc"], p.descriptor());
            }
            assert_eq!(e.setup_file, e.values.is_empty(), "{}", e.name);
            assert_eq!(e.pays, !e.setup_file && e.name != CORE, "{}", e.name);
            assert_eq!(e.pays, e.gives.contains("How to pay"), "{}", e.name);
            match e.name {
                "Electrum" => assert!(e.values.len() == 2 && e.values[0].1.starts_with("Zpub")),
                _ => assert!(e.values.iter().all(|v| v.1.contains(&p.descriptor()))),
            }
        }
        let file = p.setup_file("A very long vault name indeed");
        assert!(file.contains("Name: A very long vault na\n"));
        assert!(file.contains("\nDerivation: m/48'/0'/0'/2'\n"));
        assert!(file.contains("\nFormat: P2WSH\n"));
        let back = crate::multisig::parse_import(&file, bitcoin::Network::Bitcoin).unwrap();
        assert_eq!(back.policy.descriptor(), p.descriptor());
        assert_eq!(back.name.as_deref(), Some("A very long vault na"));
        assert!(slip132(&p.keys[0].xpub, p.script_type).starts_with("Zpub"));
    }
}
