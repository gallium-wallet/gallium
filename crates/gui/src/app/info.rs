//! The wallet's Information window: what it is and what was checked, its
//! backup, its public keys and where they can go. What it says of the keys
//! comes from the wallet itself (`custody`, `restore`, `backup::exports`),
//! so that no page contradicts another.

use std::cell::RefCell;
use std::rc::Weak;

use gallium_core::backup::{self, Export};
use gallium_core::checks::Check;
use gallium_core::custody::FileKeys;
use gallium_core::keys::{Keychain, KeychainKind};
use gallium_core::multisig::{MultiKey, Policy};
use gallium_core::restore;
use gallium_core::types::{ScriptType, device_name, is_hardware};
use gallium_core::wallet::Wallet;
use gallium_pipe::Request;
use slint::{ComponentHandle, Model, SharedString};

use super::{
    App, Purpose, check_rows, field, hw_number, key_devices, restore_text, saved_setup, vm,
};
use crate::setupfiles;
use crate::{ExportAddress, ExportTo, Field, KeyRow, KeychainInfo, WalletInfoDialog, fmt, qr};

/// Addresses to compare with another wallet: receiving, change.
const COMPARED: [usize; 2] = [3, 2];

/// "2 of 3 · any 2 of the keys can spend".
fn rule_text(p: &Policy) -> String {
    let who = match (p.threshold, p.keys.len()) {
        (1, _) => "any one key can spend alone".to_string(),
        (2, 2) => "both keys must sign".into(),
        (k, n) if k == n => "all keys must sign".into(),
        (k, _) => format!("any {k} of the keys can spend"),
    };
    format!("{} · {who}", p.size())
}

/// How many of a multisig's keys passed the signing test, beside how many
/// it takes.
fn tested_text(w: &Wallet, p: &Policy) -> String {
    let passed = |k: &&MultiKey| w.checked(Check::Signed(k.fingerprint)).is_some();
    let must = match (p.threshold, p.keys.len()) {
        (1, _) => "Any one of them can spend alone.".to_string(),
        (2, 2) => "Both must sign to spend.".into(),
        (k, n) if k == n => format!("All {n} must sign to spend."),
        (k, _) => format!("{k} must sign to spend."),
    };
    format!(
        "{} of {} signing keys tested, each by itself. {must}",
        p.keys.iter().filter(passed).count(),
        p.keys.len()
    )
}

/// What the wallet file, without a password, gives whoever finds it.
fn file_risk(w: &Wallet) -> String {
    let policy = w.keychains().iter().find_map(|k| k.policy());
    match (FileKeys::of(w), policy) {
        (FileKeys::Enough, _) => "Anyone with this file can spend your bitcoin.".into(),
        (FileKeys::Some { most, needed }, _) => {
            let has = match most {
                1 => "one signing key".to_string(),
                m => format!("one to {m} signing keys"),
            };
            let alone = if most < needed {
                format!("Spending takes {needed}: this file alone is not enough.")
            } else {
                format!("Spending takes {needed}: this file may be enough.")
            };
            format!("Anyone with this file can inspect your vault and has {has}. {alone}")
        }
        (FileKeys::None, Some(p)) => {
            let takes = match (p.threshold, p.keys.len()) {
                (1, _) => "takes one signing key".to_string(),
                (2, 2) => "takes both signing keys".into(),
                (k, _) => format!("takes {k} signing keys"),
            };
            format!(
                "Anyone with this file can inspect your vault. Spending {takes}, and none is in it."
            )
        }
        (FileKeys::None, None) => {
            let sees = "Anyone with this file sees your addresses, balance and history.";
            match w.hardware() {
                Some(d) => format!(
                    "{sees} Spending takes your {} or its backup.",
                    device_name(d)
                ),
                None if w.key_file().is_some() => {
                    format!("{sees} Spending takes the key file and its password.")
                }
                None => format!("{sees} It holds no signing keys."),
            }
        }
    }
}

/// Where the private keys are, and what Gallium Signer does with them.
fn private_keys(w: &Wallet) -> (String, &'static str) {
    const HOLDS: &str = "Opens and saves the wallet file, holds the keys until the wallet is closed, and signs. \
         This app never sees them.";
    const PASSES: &str = "Opens and saves the wallet file, and passes payments to the devices \
         that sign. It has no private key of this wallet.";
    const KEY_FILE: &str = "Opens and saves the wallet file, opens a key file only to sign with \
         it. This app never sees the keys.";
    let policy = w.keychains().iter().find_map(|k| k.policy());
    if let Some(p) = policy {
        let devices = key_devices(w);
        let mut at: Vec<String> = Vec::new();
        for k in &p.keys {
            let fp = k.fingerprint.to_string();
            at.push(match devices.iter().find(|(f, _)| *f == fp) {
                Some((_, label)) => format!("on {label}"),
                None if w.has_seed() => format!("[{fp}] in the wallet file, or held elsewhere"),
                None => format!("[{fp}] held elsewhere"),
            });
        }
        let files = w.key_devices.values().any(|d| !is_hardware(d));
        let signer = if w.has_seed() {
            HOLDS
        } else if files {
            KEY_FILE
        } else {
            PASSES
        };
        let list = at.join("; ");
        return (super::capital(&list), signer);
    }
    if let Some(d) = w.hardware() {
        return (format!("On your {}", device_name(d)), PASSES);
    }
    if w.key_file().is_some() {
        return ("In a key file of their own".into(), KEY_FILE);
    }
    match FileKeys::of(w) {
        FileKeys::None => (
            "None here: this wallet only watches".into(),
            "Opens and saves the wallet file.",
        ),
        _ => ("In the wallet file".into(), HOLDS),
    }
}

fn wallet_type(w: &Wallet) -> String {
    if w.demo {
        "Demo · seed and imported keys".to_string()
    } else if let Some(p) = w.keychains().iter().find_map(|k| k.policy()) {
        format!("Multisig · {}", multisig_type(p.script_type))
    } else if w.key_file().is_some() {
        "Seed, in a key file of its own".into()
    } else if let Some(d) = w.hardware() {
        format!("Hardware wallet · {}", device_name(d))
    } else if w.is_watch_only() {
        "Watch-only".into()
    } else if w.has_seed() {
        "Seed".into()
    } else {
        "Private keys".into()
    }
}

fn multisig_type(t: ScriptType) -> &'static str {
    match t {
        ScriptType::P2shP2wshMulti => "Nested SegWit (P2SH-P2WSH)",
        _ => "Native SegWit (P2WSH)",
    }
}

fn key_rows(w: &Wallet, p: &Policy) -> Vec<KeyRow> {
    p.keys
        .iter()
        .map(|k| {
            let key = k.fingerprint.to_string();
            let device = w.key_devices.get(&key).map(String::as_str);
            KeyRow {
                name: match device {
                    Some(d) if is_hardware(d) => device_name(d),
                    Some(_) => "Key file",
                    None if w.has_seed() => "Seed in the wallet file, or held elsewhere",
                    None => "Held elsewhere",
                }
                .into(),
                path: format!("m/{}", k.path.to_string().trim_start_matches("m/")).into(),
                keep: restore::key_backup(device).into(),
                key_file: device.is_some_and(|d| !is_hardware(d)),
                hw: device.map_or(0, hw_number),
                key: key.into(),
            }
        })
        .collect()
}

fn counts(k: &Keychain) -> String {
    format!(
        "{} receiving and {} change addresses derived, used or not",
        k.derived[0], k.derived[1]
    )
}

/// A single-key keychain on the Accounts page.
fn keychain_info(k: &Keychain) -> KeychainInfo {
    use KeychainKind as K;
    let derived = if k.is_account() {
        counts(k)
    } else {
        String::new()
    };
    let origin = match &k.kind {
        K::Account {
            xpub,
            path,
            master_fingerprint,
            ..
        } => MultiKey {
            fingerprint: *master_fingerprint,
            path: path.clone(),
            xpub: *xpub,
        }
        .expr(),
        K::Imported { pubkey, .. } => pubkey.to_string(),
        K::Watched { address } => fmt::shown(address.to_string()),
        K::Multisig(_) => k.origin(),
        K::ElectrumOld { mpk } => format!("legacy Electrum 1.x master public key {}", mpk.to_hex()),
    };
    let detail = match &k.kind {
        K::Imported { .. } => "public key".to_string(),
        K::ElectrumOld { .. } => {
            format!("{derived} · legacy: an old Electrum seed (1.x), uncompressed keys, not BIP32")
        }
        K::Watched { .. } => "watched address: no key".to_string(),
        _ => derived,
    };
    KeychainInfo {
        name: k.name.as_str().into(),
        origin: origin.into(),
        detail: detail.into(),
    }
}

/// The picture of a device an export is for, of those Gallium knows.
fn export_icon(name: &str) -> i32 {
    hw_number(&name.to_lowercase())
}

/// The first addresses of the wallet's keychains in `e`.
fn compared(w: &Wallet, e: &Export) -> Vec<ExportAddress> {
    let mut out = Vec::new();
    for change in [false, true] {
        for &id in &e.keychains {
            let Some(k) = w.keychains().iter().find(|k| k.id == id) else {
                continue;
            };
            let of = match (e.keychains.len(), change) {
                (1, false) => "Receiving".to_string(),
                (1, true) => "Change".into(),
                (_, false) => format!("{} · receiving", k.name),
                (_, true) => format!("{} · change", k.name),
            };
            let list = w.first_addresses(id, change, COMPARED[usize::from(change)]);
            out.extend(list.into_iter().enumerate().map(|(i, a)| ExportAddress {
                name: format!("{of} {i}").into(),
                address: fmt::shown(a).into(),
                change,
            }));
        }
    }
    out
}

/// The page of destination `i` of [`backup::exports`].
fn show_export(d: &WalletInfoDialog, w: &Wallet, i: i32) {
    let list = backup::exports(w);
    let Some(e) = usize::try_from(i).ok().and_then(|i| list.get(i)) else {
        return d.set_export_at(-1);
    };
    d.set_export_steps(vm(e.steps.iter().map(SharedString::from).collect()));
    let policy = w.keychains().iter().find_map(|k| k.policy());
    let rows = policy.map_or(Vec::new(), |p| key_rows(w, p));
    d.set_export_values(vm(e
        .values
        .iter()
        .map(|(k, v)| {
            // A multisig's key: whose it is.
            let holder = rows.iter().find(|r| r.key == k.as_str());
            let name = holder.map_or(k.clone(), |r| format!("{} [{k}]", r.name));
            field(&name, v.as_str())
        })
        .collect()));
    d.set_export_file(e.setup_file);
    d.set_export_addresses(vm(compared(w, e)));
    d.set_export_qr_at(-1);
    d.set_export_at(i);
}

impl App {
    pub(super) fn open_info(&mut self) {
        if self.session().is_none() {
            return;
        }
        let d = WalletInfoDialog::new().expect("dialog");
        escape_hides!(d);
        d.set_types(vm(ScriptType::ALL
            .iter()
            .map(|t| SharedString::from(t.label()))
            .collect()));
        d.on_password(with_app!(self.me, |a| a.menu("password")));
        d.on_copy_descriptor(with_app!(self.me, |a| {
            a.info_copy("Descriptor copied.", |d| Some(d.get_descriptor()));
        }));
        d.on_copy_key(with_app!(self.me, |a, i: i32| a.info_copy_key(i)));
        d.on_copy_keychain(with_app!(self.me, |a, i: i32| {
            a.info_copy("Copied.", |d| {
                Some(d.get_keychains().row_data(i as usize)?.origin)
            });
        }));
        d.on_copy_backup(with_app!(self.me, |a| {
            a.info_copy("Copied: public keys only.", |d| Some(d.get_backup()));
        }));
        d.on_choose_export(with_app!(self.me, |a, i: i32| a.info_choose_export(i)));
        d.on_copy_export(with_app!(self.me, |a, i: i32| {
            let value = |d: &WalletInfoDialog| d.get_export_values().row_data(i as usize);
            let what = a.info.as_ref().and_then(value).unwrap_or_default().key;
            a.info_copy(&format!("Copied: {what}."), |d| Some(value(d)?.value));
        }));
        d.on_copy_address(with_app!(self.me, |a, i: i32| {
            let row = |d: &WalletInfoDialog| d.get_export_addresses().row_data(i as usize);
            let what = a.info.as_ref().and_then(row).unwrap_or_default().name;
            a.info_copy(&format!("Copied: {what}."), |d| Some(row(d)?.address));
        }));
        d.on_show_qr(with_app!(self.me, |a, i: i32| {
            if let Some(d) = &a.info
                && let Some(r) = d.get_export_addresses().row_data(i as usize)
            {
                d.set_export_qr(qr::image(&r.address));
                d.set_export_qr_at(i);
            }
        }));
        d.on_show_seed(with_app!(self.me, |a| {
            if a.wallet_call(
                a.active,
                move |wallet| Request::ShowSeed { wallet },
                |_| Purpose::Seed,
            ) {
                a.info_message("The seed words are on the signer's screen.", true);
            }
        }));
        d.on_signing_test(with_app!(self.me, |a| a.open_signing_test(false)));
        d.on_test_backup(with_app!(self.me, |a| a.open_test_backup()));
        d.on_add_standard(with_app!(self.me, |a| a.info_add(false)));
        d.on_add_custom(with_app!(self.me, |a| a.info_add(true)));
        d.on_refresh_drives(with_app!(self.me, |a| a.info_drives()));
        d.on_save_setup(with_app!(self.me, |a| a.info_save_setup()));
        let _ = d.show();
        self.info = Some(d);
        self.refresh_info();
        self.info_drives();
    }

    /// Copies what `text` finds in the window, and says so.
    fn info_copy(&mut self, said: &str, text: impl Fn(&WalletInfoDialog) -> Option<SharedString>) {
        if let Some(t) = self.info.as_ref().and_then(text) {
            self.copy(&t);
            self.info_message(said, true);
        }
    }

    /// Copies key `i` of the multisig, with its origin.
    fn info_copy_key(&mut self, i: i32) {
        let key = self.session().and_then(|s| {
            let w = s.wallet.borrow();
            let p = w.keychains().iter().find_map(|k| k.policy())?;
            let k = p.keys.get(usize::try_from(i).ok()?)?;
            Some((k.expr(), k.fingerprint))
        });
        if let Some((key, fp)) = key {
            self.copy(&key);
            self.info_message(&format!("Public key {fp} copied."), true);
        }
    }

    /// What destination `i` takes.
    fn info_choose_export(&self, i: i32) {
        if let (Some(d), Some(s)) = (&self.info, self.session()) {
            show_export(d, &s.wallet.borrow(), i);
        }
    }

    /// The drives to save a setup file to: mounted ones but the
    /// system's own disk.
    pub(super) fn info_drives(&mut self) {
        self.info_drives = setupfiles::drives();
        if let Some(d) = &self.info {
            d.set_drives(vm(self
                .info_drives
                .iter()
                .map(|p| {
                    p.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| p.display().to_string())
                        .into()
                })
                .collect()));
            d.set_drive(0);
        }
    }

    /// Writes the wallet's multisig setup file to the chosen drive.
    fn info_save_setup(&mut self) {
        let Some(d) = &self.info else { return };
        let Some(dir) = self.info_drives.get(d.get_drive().max(0) as usize).cloned() else {
            return self.info_message("Choose a drive first.", false);
        };
        let Some((name, policy)) = self.session().and_then(|s| {
            let w = s.wallet.borrow();
            let p = w.keychains().iter().find_map(|k| k.policy().cloned())?;
            Some((w.name.clone(), p))
        }) else {
            return self.info_message("This wallet is not a multisig.", false);
        };
        let (text, ok) = saved_setup(setupfiles::save(&dir, &name, &policy));
        self.info_message(&text, ok);
    }

    /// How the servers of the wallet's network are reached.
    fn transport(&self, w: &Wallet) -> Option<String> {
        let servers = self.settings.servers_for(w.chain.name());
        if w.demo || servers.is_empty() {
            return None;
        }
        let tls = servers.iter().filter(|s| s.tls).count();
        let how = match tls {
            0 => "Not encrypted (TCP)".to_string(),
            n if n == servers.len() => "Encrypted (TLS)".into(),
            n => format!("Encrypted (TLS) to {n} of {} servers", servers.len()),
        };
        let proxy = self.settings.tor_proxy.trim();
        Some(if proxy.is_empty() {
            how
        } else {
            format!("{how}, through the proxy {proxy}")
        })
    }

    pub(super) fn refresh_info(&self) {
        let (Some(d), Some(s)) = (&self.info, self.session()) else {
            return;
        };
        let server = s.client.description();
        self.fill_info(d, &s.wallet.borrow(), &s.file, s.encrypted, server);
    }

    fn fill_info(
        &self,
        d: &WalletInfoDialog,
        w: &Wallet,
        file: &str,
        encrypted: bool,
        server: String,
    ) {
        let multisig = w
            .keychains()
            .iter()
            .find_map(|k| k.policy().map(|p| (k, p)));
        d.set_window_title(format!("Wallet information — {}", w.name).into());

        let mut fields: Vec<Field> = vec![
            field("Name", w.name.clone()),
            field("Network", w.chain.name()),
            field("Wallet type", wallet_type(w)),
        ];
        if let Some((_, p)) = multisig {
            fields.push(field("Spending rule", rule_text(p)));
            if let Some(n) = p.vault_number() {
                fields.push(field("Vault number", n.to_string()));
            }
        }
        let file = match file {
            "" => "(not saved)",
            f => f,
        };
        fields.push(field("Wallet file", file));
        d.set_fields(vm(fields));
        d.set_encrypted(encrypted);
        d.set_file_risk(file_risk(w).into());
        d.set_checks(vm(check_rows(w)));
        d.set_checks_line(
            multisig
                .map_or(String::new(), |(_, p)| tested_text(w, p))
                .into(),
        );
        let backup = w.checked(Check::Backup);
        d.set_backup_matched(backup.is_some());
        d.set_backup_note(
            match backup {
                Some(t) => format!(
                    "A saved setup was compared with this vault on {}: the same.",
                    fmt::full_day(t)
                ),
                None => "No saved setup was compared with this vault yet.".into(),
            }
            .into(),
        );

        // A multisig's own; empty for other wallets.
        d.set_rule(multisig.map_or(String::new(), |(_, p)| rule_text(p)).into());
        d.set_kind(
            multisig
                .map_or(String::new(), |(_, p)| {
                    format!("{} · keys sorted (BIP67)", multisig_type(p.script_type))
                })
                .into(),
        );
        d.set_derived(multisig.map_or(String::new(), |(k, _)| counts(k)).into());
        d.set_keys(vm(multisig.map_or(Vec::new(), |(_, p)| key_rows(w, p))));
        d.set_descriptor(
            multisig
                .map_or(String::new(), |(_, p)| p.descriptor())
                .into(),
        );

        d.set_keychains(vm(w.keychains().iter().map(keychain_info).collect()));
        d.set_has_seed(w.has_seed());
        d.set_can_add(multisig.is_none() && (w.has_seed() || w.key_file().is_some()));
        // The keys of a multisig have cards; what is only in the file is
        // said below for every wallet.
        let mut list = match multisig {
            Some(_) => Vec::new(),
            None => restore::of_wallet(w),
        };
        list.retain(|l| l != restore::ONLY_HERE);
        d.set_restore(restore_text(&list).into());
        let password = if encrypted {
            " Keep its password too: without it the file does not open."
        } else {
            ""
        };
        d.set_records(format!("{}{password}", restore::ONLY_HERE).into());

        d.set_exports(vm(backup::exports(w)
            .iter()
            .map(|e| ExportTo {
                name: e.name.into(),
                takes: e.takes.into(),
                hw: export_icon(e.name),
            })
            .collect()));
        if d.get_export_at() >= 0 {
            show_export(d, w, d.get_export_at());
        }
        d.set_backup(fmt::shown(backup::backup_text(w)).into());

        let (server, status) = match server.split_once(" · ") {
            Some((a, b)) => (a.to_string(), Some(b.to_string())),
            None => (server, None),
        };
        let mut connection = vec![field("Server", server)];
        connection.extend(status.map(|s| field("Status", s)));
        connection.extend(self.transport(w).map(|t| field("Transport", t)));
        d.set_connection(vm(connection));
        let (keys, signer) = private_keys(w);
        d.set_protection(vm(vec![
            field(
                "File encryption",
                if encrypted {
                    "Argon2id (256 MiB, 3 passes) + XChaCha20-Poly1305"
                } else {
                    "None"
                },
            ),
            field("Private signing keys", keys),
            field("Gallium Signer", signer),
        ]));
        d.set_policy(vm(vec![
            field("Gap limit", format!("{} addresses", w.gap_limit)),
            field("Auto-freeze below", fmt::sats(w.dust_threshold.to_sat())),
        ]));
    }

    /// Page `page` as for the example vault, with a memory card in; from 5
    /// on Electrum's and Coldcard's part of the export page.
    #[cfg(feature = "screenshot")]
    pub fn shot_info_page(&self, page: i32) {
        let Some(d) = &self.info else { return };
        let w = example_vault();
        let server = "electrum.example.org:50002 · connected".to_string();
        self.fill_info(d, &w, "family-vault-1a2b3c.gallium", false, server);
        d.set_drives(vm(vec!["NO NAME".into()]));
        let export = match page {
            5 => 1,
            6 => 5,
            _ => -1,
        };
        show_export(d, &w, export);
        d.set_page(if export < 0 { page } else { 3 });
    }
}

/// A vault of three keys, two on devices and one held elsewhere.
#[cfg(any(test, feature = "screenshot"))]
fn example_vault() -> Wallet {
    use bitcoin::bip32::{Xpriv, Xpub};
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let t = ScriptType::P2wshMulti;
    let mut devices = Vec::new();
    let keys = ["trezor", "tangem", ""]
        .iter()
        .zip(1u8..)
        .map(|(device, n)| {
            let m = Xpriv::new_master(bitcoin::Network::Bitcoin, &[n; 32]).expect("a seed");
            let path = gallium_core::multisig::device_path(device, 0, 0, t).expect("a path");
            let fingerprint = m.fingerprint(&secp);
            devices.push((fingerprint.to_string(), device.to_string()));
            let key = m.derive_priv(&secp, &path).expect("a key");
            MultiKey {
                fingerprint,
                xpub: Xpub::from_priv(&secp, &key),
                path,
            }
        })
        .collect();
    let policy = Policy::new(2, keys, t, bitcoin::Network::Bitcoin).expect("a policy");
    let mut w = Wallet::watch_only("Family vault", gallium_core::types::Chain::Mainnet);
    w.add_multisig(policy).expect("a wallet");
    devices.retain(|(_, d)| !d.is_empty());
    let time = 1_798_700_000;
    let fp = |i: usize| devices[i].0.parse().expect("a fingerprint");
    w.set_checked(Check::Signed(fp(0)), time);
    w.set_checked(Check::Key(fp(1)), time);
    w.set_checked(Check::Backup, time);
    w.key_devices = devices.into_iter().collect();
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use gallium_core::types::Chain;

    /// What the window says of a file fits where the keys are: no page may
    /// say that a file without a key in it can spend.
    #[test]
    fn a_file_is_said_to_spend_only_with_the_keys_in_it() {
        let w = example_vault();
        let risk = file_risk(&w);
        assert!(
            risk.contains("takes 2 signing keys, and none is in it"),
            "{risk}"
        );
        let (keys, signer) = private_keys(&w);
        assert!(
            keys.starts_with("On Trezor [") && keys.contains("on Tangem ["),
            "{keys}"
        );
        assert!(
            keys.ends_with("held elsewhere") && !keys.contains("wallet file"),
            "{keys}"
        );
        assert!(signer.contains("no private key"), "{signer}");

        let (seed, _) = Wallet::demo(Chain::Mainnet);
        assert_eq!(
            file_risk(&seed),
            "Anyone with this file can spend your bitcoin."
        );
        assert_eq!(private_keys(&seed).0, "In the wallet file");

        let watch = Wallet::watch_only("w", Chain::Mainnet);
        assert!(file_risk(&watch).ends_with("It holds no signing keys."));
        assert!(private_keys(&watch).0.contains("only watches"));
    }

    #[test]
    fn a_vaults_rule_and_checks() {
        let w = example_vault();
        let k = &w.keychains()[0];
        let p = k.policy().unwrap();
        assert_eq!(rule_text(p), "2 of 3 · any 2 of the keys can spend");
        // The Tangem gave its key but did not sign yet.
        assert!(tested_text(&w, p).starts_with("1 of 3 signing keys tested"));
        assert_eq!(p.vault_number(), Some(0));
        let rows = key_rows(&w, p);
        let path = |name: &str| rows.iter().find(|r| r.name == name).unwrap().path.clone();
        assert_eq!(path("Trezor"), "m/48'/0'/0'/2'");
        assert_eq!(path("Tangem"), "m/87'/0'/0'");
        let two = Policy::new(2, p.keys[..2].to_vec(), p.script_type, w.network()).unwrap();
        assert_eq!(rule_text(&two), "2 of 2 · both keys must sign");
    }

    /// The addresses to compare are the wallet's own, in their order.
    #[test]
    fn addresses_to_compare() {
        let w = example_vault();
        for e in backup::exports(&w) {
            let shown = compared(&w, &e);
            assert_eq!(shown.len(), COMPARED.iter().sum::<usize>(), "{}", e.name);
            assert_eq!(shown[1].name, "Receiving 1");
            assert_eq!(shown[4].name, "Change 1");
            assert!(shown[0].address.starts_with("bc1q") && !shown[0].change && shown[4].change);
        }
    }
}
