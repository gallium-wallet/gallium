//! The wallet's Information window: what it is and what was checked, its
//! backup, its public keys and where they can go. What it says of the keys
//! comes from the wallet itself (`custody`, `restore`, `backup::exports`),
//! so that no page contradicts another.

use std::cell::RefCell;
use std::rc::Weak;
use std::str::FromStr;

use bitcoin::Address;
use bitcoin::bip32::DerivationPath;

use gallium_core::backup::{self, Export};
use gallium_core::checks::Check;
use gallium_core::custody::FileKeys;
use gallium_core::keys::{AddrPath, Keychain, KeychainId, KeychainKind};
use gallium_core::multisig::{MultiKey, Policy};
use gallium_core::restore;
use gallium_core::types::{KEY_FILE_PREFIX, ScriptType, device_name, is_hardware};
use gallium_core::wallet::Wallet;
use gallium_pipe::Request;
use slint::{ComponentHandle, Model, SharedString};

use super::{
    App, Purpose, check_rows, field, hw_number, key_devices, restore_text, saved_setup, vm,
};
use crate::setupfiles;
use crate::{
    ExportAddress, ExportTo, ExportValue, Field, KeyRow, KeychainInfo, WalletInfoDialog, fmt, qr,
};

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
    let (tested, n) = (p.keys.iter().filter(passed).count(), p.keys.len());
    let how_many = if tested == n {
        format!("All {n}")
    } else {
        format!("{tested} of {n}")
    };
    let fewer = if (1..p.threshold).contains(&tested) {
        " Fewer than that are tested."
    } else {
        ""
    };
    format!("{how_many} signing keys tested, each by itself. {must}{fewer}")
}

/// How many of a multisig's keys may be lost, its setup kept.
fn spare_text(p: &Policy) -> String {
    let n = p.keys.len();
    match n - p.threshold {
        0 => "Keep a backup of every one: if any key is lost for good, the coins are too.".into(),
        spare => format!(
            "Keep backups of all {n}. With the setup kept, {spare} can be lost and the rest still spend; \
             lose one more and the coins are gone."
        ),
    }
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
                (1, _) => "one signing key".to_string(),
                (2, 2) => "both signing keys".into(),
                (k, _) => format!("{k} signing keys"),
            };
            format!(
                "Anyone with this file can inspect your vault. It holds no private signing keys. Spending takes {takes}."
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

/// Where the private keys are, a line each, and what Gallium Signer does
/// with them.
fn private_keys(w: &Wallet) -> (Vec<String>, String) {
    const OPENS: &str = "Opens and saves the wallet file";
    const NEVER: &str = "The main Gallium app never receives private keys.";
    let holds = format!("{OPENS}, holds the keys in it until the wallet is closed, and signs.");
    let policy = w.keychains().iter().find_map(|k| k.policy());
    if let Some(p) = policy {
        let devices = key_devices(w);
        let at = p
            .keys
            .iter()
            .map(|k| {
                let fp = k.fingerprint.to_string();
                match devices.iter().find(|(f, _)| *f == fp) {
                    Some((_, label)) => super::capital(label),
                    None if w.has_seed() => {
                        format!("In the wallet file, or held elsewhere [{fp}]")
                    }
                    None => format!("Held elsewhere [{fp}]"),
                }
            })
            .collect();
        let any = |hardware| w.key_devices.values().any(|d| is_hardware(d) == hardware);
        let mut does = if w.has_seed() {
            holds
        } else {
            format!("{OPENS}.")
        };
        if any(false) {
            does += " Opens a key file only to sign with it.";
        }
        if any(true) {
            does += " Passes payments to the hardware wallets that sign.";
        }
        return (at, format!("{does} {NEVER}"));
    }
    let (at, does) = if let Some(d) = w.hardware() {
        let name = device_name(d);
        (
            format!("On your {name}"),
            format!("{OPENS}, and passes payments to your {name}, which signs."),
        )
    } else if w.key_file().is_some() {
        (
            "In a key file of their own".into(),
            format!("{OPENS}. Opens the key file only to sign with it."),
        )
    } else if FileKeys::of(w) == FileKeys::None {
        return (
            vec!["None here: this wallet only watches".into()],
            format!("{OPENS}."),
        );
    } else {
        ("In the wallet file".into(), holds)
    };
    (vec![at], format!("{does} {NEVER}"))
}

/// The parts of a server's status, as `gallium_chain` words it.
fn connection_fields(status: &str) -> Vec<Field> {
    let parts = status
        .strip_prefix("connected (")
        .and_then(|s| s.split_once("), "))
        .and_then(|(how, rest)| {
            let protocol = how.split_once("protocol ")?.1;
            Some((protocol, rest.split_once(", ")?))
        });
    match parts {
        Some((protocol, (watched, checked))) => vec![
            field("Status", "Connected"),
            field("Protocol", format!("Electrum {protocol}")),
            field("Watching", watched),
            field(
                "Checked",
                super::capital(&checked.replace("headers checked to", "headers up to")),
            ),
        ],
        None => vec![field("Status", super::capital(status))],
    }
}

/// The key of a wallet that is on one device or in one key file.
fn own_key(w: &Wallet) -> Option<KeyRow> {
    let device = match w.key_file() {
        Some(id) => format!("{KEY_FILE_PREFIX}{id}"),
        None => w.hardware()?.to_string(),
    };
    let hardware = is_hardware(&device);
    Some(KeyRow {
        name: if hardware {
            device_name(&device)
        } else {
            "Key file"
        }
        .into(),
        key: w.device_accounts().first()?.fingerprint.to_string().into(),
        path: "".into(),
        keep: restore::key_backup(Some(&device)).into(),
        key_file: !hardware,
        hw: hw_number(&device),
    })
}

/// Each account's type and path.
fn accounts(w: &Wallet) -> Vec<(ScriptType, DerivationPath)> {
    w.keychains()
        .iter()
        .filter_map(|k| match &k.kind {
            KeychainKind::Account {
                script_type, path, ..
            } => Some((*script_type, path.clone())),
            _ => None,
        })
        .collect()
}

fn full_path(p: &DerivationPath) -> String {
    format!("m/{}", p.to_string().trim_start_matches("m/"))
}

/// Which address of `keychains` `text` is, if any.
fn check_address(w: &Wallet, keychains: &[KeychainId], text: &str) -> (String, bool) {
    let text = text.trim();
    let Ok(a) = Address::from_str(text) else {
        return ("That is no bitcoin address.".into(), false);
    };
    let Ok(a) = a.require_network(w.network()) else {
        return ("That address is of another network.".into(), false);
    };
    let known = w
        .addr_by_spk(&a.script_pubkey())
        .filter(|i| keychains.contains(&i.keychain));
    let of = known
        .filter(|_| keychains.len() > 1)
        .and_then(|i| w.keychains().iter().find(|k| k.id == i.keychain))
        .map_or(String::new(), |k| format!(" of {}", k.name));
    match known.map(|i| i.path) {
        Some(AddrPath::Derived { change, index }) => {
            let kind = if change { "change" } else { "receiving" };
            (
                format!("This wallet has it too: {kind} address {index}{of}."),
                true,
            )
        }
        Some(_) => ("This wallet has it too.".into(), true),
        None => {
            let far = |c: usize| {
                let all = w.keychains().iter().filter(|k| keychains.contains(&k.id));
                all.map(|k| k.derived[c]).max().unwrap_or(0)
            };
            (
                format!(
                    "Not one of the addresses this wallet knows here (receiving up to {}, change up to {}). \
                     Check the account, the address's number and the keys before receiving there.",
                    far(0).saturating_sub(1),
                    far(1).saturating_sub(1)
                ),
                false,
            )
        }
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
        .zip(1..)
        .map(|(k, n)| {
            let key = k.fingerprint.to_string();
            let device = w.key_devices.get(&key).map(String::as_str);
            let whose = match device {
                Some(d) if is_hardware(d) => device_name(d),
                Some(_) => "Key file",
                None => untold(w),
            };
            KeyRow {
                name: format!("Key {n} · {whose}").into(),
                path: full_path(&k.path).into(),
                keep: restore::key_backup(device).into(),
                key_file: device.is_some_and(|d| !is_hardware(d)),
                hw: device.map_or(0, hw_number),
                key: key.into(),
            }
        })
        .collect()
}

/// Where a vault's key is that no device or key file gave.
pub(super) fn untold(w: &Wallet) -> &'static str {
    if w.has_seed() {
        "in this wallet file, or held elsewhere"
    } else {
        "held elsewhere"
    }
}

/// What each key needs to sign in another wallet (as `keep`); none for a
/// wallet that has no key to bring.
fn pay_keys(w: &Wallet) -> Vec<KeyRow> {
    if let Some(p) = w.keychains().iter().find_map(|k| k.policy()) {
        let mut rows = key_rows(w, p);
        for r in &mut rows {
            let device = w.key_devices.get(r.key.as_str()).map(String::as_str);
            r.keep = restore::sign_elsewhere(device, w.has_seed()).into();
            if device.is_none() && w.has_seed() {
                r.keep = format!(
                    "If it is yours: {} If someone else has it, they sign with it.",
                    r.keep
                )
                .into();
            }
        }
        return rows;
    }
    if let Some(mut k) = own_key(w) {
        let device = w.hardware().filter(|_| !k.key_file);
        k.keep = restore::sign_elsewhere(Some(device.unwrap_or(KEY_FILE_PREFIX)), false).into();
        return vec![k];
    }
    if !w.has_seed() {
        return Vec::new();
    }
    vec![KeyRow {
        name: "Your seed".into(),
        keep: restore::sign_elsewhere(None, true).into(),
        ..Default::default()
    }]
}

/// What is said around those keys.
struct PayTexts {
    intro: String,
    mind_title: &'static str,
    mind: String,
    last: String,
}

fn pay_texts(w: &Wallet) -> PayTexts {
    const OFFLINE: &str = "Keep a hardware wallet's recovery words offline: never type them into a computer. Connect the device itself, if the other wallet supports it.";
    const WORDS: &str = "Words typed into another wallet are on that computer too: whoever controls it can spend your bitcoin.";
    let Some(p) = w.keychains().iter().find_map(|k| k.policy()) else {
        let device = w.hardware().is_some() && w.key_file().is_none();
        return PayTexts {
            intro: format!(
                "After the steps above the other wallet only watches. To pay from it, make a wallet there {}.",
                if device {
                    "with the device connected, instead of from its public key"
                } else {
                    "from the backup of your key, instead of from its public key"
                }
            ),
            mind_title: if device {
                "Keep your recovery words offline"
            } else {
                "Your words will be on that computer"
            },
            mind: if device { OFFLINE } else { WORDS }.into(),
            last: "Compare the addresses, balance and transaction history in the other wallet. Make sure you can sign a transaction there before removing Gallium.\nKeep your original backups.".into(),
        };
    };
    let (m, n) = (p.threshold, p.keys.len());
    let mut mind = match m {
        1 => WORDS.to_string(),
        2 => "Never enter the recovery words of two signing keys on the same computer: whoever controls it could spend your bitcoin.".into(),
        _ => format!(
            "Never enter the recovery words of two signing keys on the same computer: whoever controls it has both, and {m} are enough to spend from this vault."
        ),
    };
    if w.key_devices.values().any(|d| is_hardware(d)) {
        mind = format!("{mind}\n{OFFLINE}");
    }
    PayTexts {
        intro: format!(
            "This vault requires {m} signature{}. Its setup has all {n} public keys, and after the steps above the other wallet only watches. To pay from it, you need a way to sign there with {}.",
            if m == 1 { "" } else { "s" },
            if m == n {
                format!("all {n} keys")
            } else {
                format!("at least {m} of them; the others can stay public keys")
            }
        ),
        mind_title: "Keep your signing keys separate",
        mind,
        last: format!(
            "Compare the addresses, balance and transaction history in the other wallet. Make sure you can complete a transaction with {} signing keys.\nKeep your vault setup and signing-key backups.",
            if m == n {
                format!("all {n} of your")
            } else {
                format!("at least {m} of your {n}")
            }
        ),
    }
}

/// The type of a vault ("": of other wallets, in the rows), and the paths
/// another wallet may ask for.
fn pay_places(w: &Wallet) -> (&'static str, Vec<Field>) {
    match w.keychains().iter().find_map(|k| k.policy()) {
        Some(p) => (
            multisig_type(p.script_type),
            key_rows(w, p)
                .iter()
                .map(|r| field(&r.name, r.path.clone()))
                .collect(),
        ),
        None => (
            "",
            accounts(w)
                .iter()
                .map(|(t, p)| field(t.label(), full_path(p)))
                .collect(),
        ),
    }
}

fn counts(k: &Keychain) -> String {
    format!(
        "{} receiving and {} change addresses derived, also ones that never received",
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
        path: match &k.kind {
            K::Account { path, .. } => full_path(path),
            _ => String::new(),
        }
        .into(),
        key: match &k.kind {
            K::Account {
                master_fingerprint, ..
            } => master_fingerprint.to_string(),
            _ => String::new(),
        }
        .into(),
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
    // A refresh keeps what was copied.
    let before = d.get_export_values();
    d.set_export_values(vm(e
        .values
        .iter()
        .enumerate()
        .map(|(n, (name, value))| {
            // A multisig's key: whose it is.
            let of = rows.iter().find(|r| r.key == name.as_str());
            let of = of.cloned().unwrap_or_default();
            let copied = d.get_export_at() == i
                && before
                    .row_data(n)
                    .is_some_and(|b| b.copied && b.value == value.as_str());
            ExportValue {
                name: if of.key.is_empty() {
                    name.into()
                } else {
                    of.name
                },
                key: of.key,
                value: value.into(),
                key_file: of.key_file,
                hw: of.hw,
                copied,
            }
        })
        .collect()));
    d.set_export_gives(e.gives.as_str().into());
    d.set_export_file(e.setup_file);
    let keys = if e.pays { pay_keys(w) } else { Vec::new() };
    let said = pay_texts(w);
    d.set_pay_intro(said.intro.into());
    d.set_pay_mind_title(said.mind_title.into());
    d.set_pay_mind(said.mind.into());
    d.set_pay_last(said.last.into());
    d.set_pay_keys(vm(keys));
    let (kind, places) = pay_places(w);
    d.set_pay_type(kind.into());
    d.set_pay_places(vm(places));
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
            let Some(mut v) = a.info.as_ref().and_then(value) else {
                return;
            };
            let what = format!("{} {}", v.name, v.key);
            a.info_copy(&format!("Copied: {}.", what.trim()), |_| {
                Some(v.value.clone())
            });
            v.copied = true;
            if let Some(d) = &a.info {
                d.get_export_values().set_row_data(i as usize, v);
            }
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
        d.on_check_address(with_app!(self.me, |a, t: SharedString| {
            if let (Some(d), Some(s)) = (&a.info, a.session()) {
                let w = s.wallet.borrow();
                let at = usize::try_from(d.get_export_at()).ok();
                let e = at.and_then(|i| backup::exports(&w).into_iter().nth(i));
                let ids = e.map_or(Vec::new(), |e| e.keychains);
                let (note, ok) = check_address(&w, &ids, &t);
                d.set_check_note(note.into());
                d.set_check_ok(ok);
            }
        }));
        let lines = |rows: slint::ModelRc<Field>| -> Option<SharedString> {
            let all: Vec<String> = rows
                .iter()
                .map(|f| format!("{}: {}", f.key, f.value))
                .collect();
            Some(all.join("\n").into())
        };
        d.on_copy_accounts(with_app!(self.me, |a| {
            a.info_copy("Copied.", |d| lines(d.get_own_accounts()));
        }));
        d.on_copy_places(with_app!(self.me, |a| {
            a.info_copy("Copied.", |d| {
                let kind = d.get_pay_type();
                let rows = lines(d.get_pay_places())?;
                Some(if kind.is_empty() {
                    rows
                } else {
                    format!("{kind}\n{rows}").into()
                })
            });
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
        let own = own_key(w).filter(|_| multisig.is_none());
        let mut list = if own.is_some() || multisig.is_some() {
            Vec::new()
        } else {
            restore::of_wallet(w)
        };
        list.retain(|l| l != restore::ONLY_HERE);
        let mut places = Vec::new();
        if own.is_some() {
            places = accounts(w);
        }
        d.set_own_accounts(vm(places
            .iter()
            .map(|(t, p)| field(t.label(), full_path(p)))
            .collect()));
        let note = restore::unusual(&places, w.chain.coin_type());
        d.set_own_note(note.unwrap_or_default().into());
        d.set_own_key(vm(own.into_iter().collect()));
        d.set_spare(
            multisig
                .map_or(String::new(), |(_, p)| spare_text(p))
                .into(),
        );
        d.set_restore(restore_text(&list).into());
        let password = if encrypted {
            " Keep its password too: without it the file does not open."
        } else {
            ""
        };
        d.set_records(format!("{}{password}", restore::ONLY_HERE).into());

        let exports = backup::exports(w);
        let grouped = exports.iter().any(|e| e.setup_file);
        let row = |(i, e): (usize, &Export)| {
            let first = i == 0 || exports[i - 1].setup_file != e.setup_file;
            ExportTo {
                name: e.name.into(),
                takes: e.takes.into(),
                hw: export_icon(e.name),
                device: e.setup_file,
                heading: match (grouped && first, e.setup_file) {
                    (false, _) => "",
                    (_, false) => "Wallet applications",
                    (_, true) => "Register on a hardware wallet",
                }
                .into(),
            }
        };
        d.set_exports(vm(exports.iter().enumerate().map(row).collect()));
        if d.get_export_at() >= 0 {
            show_export(d, w, d.get_export_at());
        }
        d.set_backup(fmt::shown(backup::backup_text(w)).into());

        let (server, status) = match server.split_once(" · ") {
            Some((a, b)) => (a.to_string(), Some(b.to_string())),
            None => (server, None),
        };
        let mut connection = vec![field("Server", server)];
        connection.extend(status.iter().flat_map(|s| connection_fields(s)));
        connection.extend(self.transport(w).map(|t| field("Transport", t)));
        d.set_connection(vm(connection));
        let (keys, signer) = private_keys(w);
        let mut protection = vec![field(
            "File encryption",
            if encrypted {
                "Argon2id (256 MiB, 3 passes) + XChaCha20-Poly1305"
            } else {
                "None"
            },
        )];
        for (i, k) in keys.into_iter().enumerate() {
            let name = if i == 0 { "Private signing keys" } else { "" };
            protection.push(field(name, k));
        }
        protection.push(field("Gallium Signer", signer));
        d.set_protection(vm(protection));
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
        // 7: Electrum's again, with how to pay from there. From 10 on a Passport's.
        let (w, page) = match page {
            10.. => (example_device(), page - 10),
            _ => (example_vault(), page),
        };
        let server = "electrum.example.org:50002 · connected (tls, protocol 1.4), 40 scripts, headers checked to 980539".to_string();
        self.fill_info(d, &w, "family-vault-1a2b3c.gallium", false, server);
        d.set_drives(vm(vec!["NO NAME".into()]));
        let export = match page {
            5 | 7 => 1,
            6 => 5,
            _ => -1,
        };
        d.set_check_note("".into());
        d.set_pay_open(page == 7);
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

/// A Passport's wallet of one account.
#[cfg(any(test, feature = "screenshot"))]
fn example_device() -> Wallet {
    use bitcoin::bip32::{Xpriv, Xpub};
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let m = Xpriv::new_master(bitcoin::Network::Bitcoin, &[1; 32]).expect("a seed");
    let path: DerivationPath = "84'/0'/0'".parse().expect("a path");
    let key = MultiKey {
        fingerprint: m.fingerprint(&secp),
        xpub: Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).expect("a key")),
        path,
    };
    let chain = gallium_core::types::Chain::Mainnet;
    let mut w = Wallet::watch_only("Passport", chain);
    let item = gallium_core::watch::parse_item(&key.expr(), chain).expect("a key");
    w.add_watch(&item, ScriptType::P2wpkh, 0)
        .expect("an account");
    let mut data = w.snapshot("demo");
    data.device = Some("passport".into());
    Wallet::restore(&data, "demo").expect("a wallet").0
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
            risk.contains("holds no private signing keys. Spending takes 2 signing keys."),
            "{risk}"
        );
        let (keys, signer) = private_keys(&w);
        assert!(
            keys[0].starts_with("Trezor [") && keys[1].starts_with("Tangem ["),
            "{keys:?}"
        );
        assert!(
            keys[2].starts_with("Held elsewhere") && keys.len() == 3,
            "{keys:?}"
        );
        assert!(
            !signer.contains("holds the keys") && signer.contains("never receives"),
            "{signer}"
        );

        let (seed, _) = Wallet::demo(Chain::Mainnet);
        assert_eq!(
            file_risk(&seed),
            "Anyone with this file can spend your bitcoin."
        );
        assert_eq!(private_keys(&seed).0, ["In the wallet file"]);
        assert!(private_keys(&seed).1.contains("holds the keys"));

        let watch = Wallet::watch_only("w", Chain::Mainnet);
        assert!(file_risk(&watch).ends_with("It holds no signing keys."));
        assert!(private_keys(&watch).0[0].contains("only watches"));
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
        let path = |name: &str| {
            rows.iter()
                .find(|r| r.name.ends_with(name))
                .unwrap()
                .path
                .clone()
        };
        assert_eq!(path("Trezor"), "m/48'/0'/0'/2'");
        assert_eq!(path("Tangem"), "m/87'/0'/0'");
        let two = Policy::new(2, p.keys[..2].to_vec(), p.script_type, w.network()).unwrap();
        assert_eq!(rule_text(&two), "2 of 2 · both keys must sign");
        assert!(spare_text(&two).contains("if any key is lost"));
        assert!(spare_text(p).contains("1 can be lost"));
        assert!(tested_text(&w, p).ends_with("Fewer than that are tested."));
    }

    /// Paying elsewhere: what each key needs there, by where it is, and
    /// nothing said of a key a wallet does not have.
    #[test]
    fn to_pay_from_another_wallet() {
        let mut w = example_vault();
        let rows = pay_keys(&w);
        assert!(
            rows[0].name == "Key 1 · Trezor" && rows[0].keep.contains("add your Trezor itself")
        );
        assert!(rows[1].keep.contains("add your Tangem itself"));
        assert!(rows[2].keep.starts_with("Whoever has it"));
        let said = pay_texts(&w);
        assert!(said.intro.contains("requires 2 signatures") && said.intro.contains("at least 2"));
        assert!(
            said.mind.contains("could spend your bitcoin")
                && said.mind.contains("hardware wallet's")
        );
        assert!(said.last.contains("at least 2 of your 3 signing keys"));
        let (kind, places) = pay_places(&w);
        assert_eq!(kind, "Native SegWit (P2WSH)");
        let of = |i: usize| (places[i].key.as_str(), places[i].value.as_str());
        assert_eq!(of(0), ("Key 1 · Trezor", "m/48'/0'/0'/2'"));
        assert_eq!(of(1), ("Key 2 · Tangem", "m/87'/0'/0'"));
        // A key file's: the words, not the file.
        let fp = rows[1].key.to_string();
        w.key_devices.insert(fp, format!("{KEY_FILE_PREFIX}x"));
        assert!(pay_keys(&w)[1].keep.contains("Gallium's own format"));

        assert!(pay_texts(&example_device()).mind.contains("offline"));
        let device = pay_keys(&example_device());
        assert!(device.len() == 1 && device[0].keep.contains("add your Passport itself"));
        let (seed, _) = Wallet::demo(Chain::Mainnet);
        let rows = pay_keys(&seed);
        assert!(rows.len() == 1 && rows[0].keep.contains("Shamir (SLIP39)"));
        assert_eq!(pay_places(&seed).1.len(), accounts(&seed).len());
        assert!(pay_texts(&seed).last.contains("sign a transaction there"));
        assert!(pay_keys(&Wallet::watch_only("w", Chain::Mainnet)).is_empty());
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

    /// A device's wallet: one key to keep, its account, no list beside it.
    #[test]
    fn a_devices_wallet_has_its_key_and_account() {
        let w = example_device();
        let k = own_key(&w).unwrap();
        assert_eq!((k.name.as_str(), k.key_file), ("Passport", false));
        assert!(k.keep.contains("the backup does not hold it"));
        assert_eq!(accounts(&w).len(), 1);
        assert_eq!(full_path(&accounts(&w)[0].1), "m/84'/0'/0'");
        assert!(own_key(&example_vault()).is_none());
        let info = keychain_info(&w.keychains()[0]);
        assert_eq!((info.path.as_str(), &info.key), ("m/84'/0'/0'", &k.key));
    }

    #[test]
    fn an_address_from_the_other_wallet() {
        let w = example_vault();
        let id = w.keychains()[0].id;
        let of = |change, n: usize| w.first_addresses(id, change, n + 1).pop().unwrap();
        let check = |text: &str| check_address(&w, &[id], text);
        let first = of(false, 0);
        assert!(
            check(&format!(" {first}\n"))
                .0
                .contains("receiving address 0")
        );
        assert!(check(&first.to_uppercase()).1);
        assert!(check(&of(true, 4)).0.contains("change address 4"));
        // Of several accounts: which.
        let (demo, _) = Wallet::demo(Chain::Mainnet);
        let ids: Vec<_> = demo.keychains().iter().map(|k| k.id).collect();
        let second = demo.first_addresses(ids[1], false, 2).remove(1);
        let said = check_address(&demo, &ids, &second).0;
        assert!(said.contains(&format!(
            "receiving address 1 of {}",
            demo.keychains()[1].name
        )));
        // Another wallet's, another account's, another network's, none.
        let other = example_device().first_addresses(0, false, 1).remove(0);
        assert!(!check(&other).1 && check(&other).0.starts_with("Not one of"));
        assert!(!check_address(&w, &[], &first).1);
        let test = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        assert!(check(test).0.contains("another network"));
        for bad in ["", "bc1q", "not an address", &first[1..]] {
            assert!(!check(bad).1, "{bad}");
        }
    }

    /// The words are `gallium_chain`'s; others are shown as they come.
    #[test]
    fn the_connections_parts() {
        let parts = |s: &str| -> Vec<(String, String)> {
            let f = connection_fields(s);
            f.iter()
                .map(|f| (f.key.to_string(), f.value.to_string()))
                .collect()
        };
        let all = parts("connected (tcp, protocol 1.4), 61 scripts, headers checked to 980539");
        let is = |i: usize, k: &str, v: &str| assert_eq!(all[i], (k.to_string(), v.to_string()));
        is(0, "Status", "Connected");
        is(1, "Protocol", "Electrum 1.4");
        is(2, "Watching", "61 scripts");
        is(3, "Checked", "Headers up to 980539");
        let one = parts("disconnected: timed out");
        assert_eq!(
            one,
            [("Status".to_string(), "Disconnected: timed out".to_string())]
        );
    }
}
