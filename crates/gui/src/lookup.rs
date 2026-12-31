//! "Accounts found" in the wallet wizard: a typed seed's standard accounts
//! (or private keys' addresses) looked up on the server before its wallet
//! exists.
//!
//! The signer sends the extended public keys of accounts 0 to 4 of every
//! script type. Account 0 of each type is looked up first (its first 20
//! receive and 20 change addresses); account n+1 only when account n has
//! history (BIP44). When the last one has, the app asks the signer for the
//! next ones ([`missing`]) and looks those up. What the server says is unverified: it only decides which
//! boxes start ticked.

use std::str::FromStr;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use bitcoin::ScriptBuf;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use gallium_chain::electrum::look_up;
use gallium_chain::net::Target;
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::Wallet;
use gallium_pipe::{AccountKey, AccountSpec, HeldKey, KeySpec};

use crate::FoundAccount;
use crate::fmt::{self, Unit};

/// Longest wait for one round of lookups.
const LIMIT: Duration = Duration::from_secs(90);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Look {
    /// Being looked up.
    Pending,
    /// Not looked up (no server, or account n-1 has no history).
    Skipped,
    Done {
        txs: usize,
        balance: i64,
    },
}

#[derive(Clone, Debug)]
pub struct Found {
    /// The account (for a single key: only its script type is used).
    pub key: AccountKey,
    pub script: ScriptType,
    pub look: Look,
    pub checked: bool,
    /// A single private key: its number in the list and public key.
    pub single: Option<(usize, bitcoin::PublicKey)>,
    /// From a device's export, which holds what its user chose there:
    /// looked up and shown whatever the accounts before it have.
    pub exported: bool,
}

impl Found {
    fn used(&self) -> bool {
        matches!(self.look, Look::Done { txs, .. } if txs > 0)
    }

    /// Shown in the list: account 0 of every type and every exported one,
    /// others once used.
    fn shown(&self) -> bool {
        self.key.account == 0 || self.exported || self.used()
    }

    /// The address of a single key in this script type.
    pub fn key_address(&self, chain: Chain) -> Option<bitcoin::Address> {
        let (_, pk) = self.single?;
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        self.script.address(&secp, &pk, chain.network())
    }

    pub fn spec(&self) -> AccountSpec {
        AccountSpec {
            script_type: self.key.script_type.clone(),
            account: self.key.account,
            path: None,
        }
    }

    fn name(&self) -> String {
        if self.key.old_mpk.is_some() {
            return gallium_core::keys::ELECTRUM_OLD_NAME.into();
        }
        let n = self.script.label().split(" (").next().unwrap_or_default();
        if let Some((i, _)) = self.single {
            return format!("Key {} {n}", i + 1);
        }
        match self.key.account {
            0 => n.to_string(),
            a => format!("{n} #{a}"),
        }
    }
}

/// The accounts the signer sent, none looked up yet.
pub fn found(keys: Vec<AccountKey>) -> Vec<Found> {
    keys.into_iter()
        .filter_map(|key| {
            let script = ScriptType::parse(&key.script_type)?;
            Some(Found {
                script,
                look: if key.account == 0 {
                    Look::Pending
                } else {
                    Look::Skipped
                },
                checked: false,
                single: None,
                exported: false,
                key,
            })
        })
        .collect()
}

/// [`found`] for the accounts of a device's export (a file, a QR code).
pub fn exported(keys: Vec<AccountKey>) -> Vec<Found> {
    let mut out = found(keys);
    for f in &mut out {
        f.exported = true;
        f.look = Look::Pending;
    }
    out
}

/// How many accounts of a type are asked for at once when the ones so far
/// all have history.
const MORE: u32 = 5;
/// Account number the search stops at, whatever the server says: it could
/// claim history without end.
pub const LAST: u32 = 100;

/// The accounts to look at next: those after each type's last known one, if
/// that has history or, with `every`, in any case (the user asked). Empty:
/// every type ended with an unused account (or at [`LAST`], or has just
/// one).
pub fn missing(found: &[Found], every: bool) -> Vec<AccountSpec> {
    let mut out = Vec::new();
    for f in found {
        let next = f.key.account.saturating_add(1);
        if !(every || f.used())
            || f.single.is_some()
            || f.key.old_mpk.is_some()
            || next >= LAST
            || found
                .iter()
                .any(|o| o.script == f.script && o.key.account == next)
        {
            continue;
        }
        out.extend((next..(next + MORE).min(LAST)).map(|account| AccountSpec {
            script_type: f.key.script_type.clone(),
            account,
            path: None,
        }));
    }
    out
}

/// Whether the search ended at [`LAST`], with history to the end.
pub fn stopped(found: &[Found]) -> bool {
    found.iter().any(|f| f.used() && f.key.account + 1 >= LAST)
}

/// Adds the accounts the signer sent for `asked`: the first one of each type
/// is looked up next; with `every`, all not looked up yet, also those after
/// an unused one. Returns whether there is one.
pub fn add(
    found: &mut Vec<Found>,
    asked: &[AccountSpec],
    keys: Vec<AccountKey>,
    every: bool,
) -> bool {
    for key in keys {
        let known = |n: u32, found: &[Found]| {
            found
                .iter()
                .position(|f| f.key.script_type == key.script_type && f.key.account == n)
        };
        let wanted = asked
            .iter()
            .any(|a| a.script_type == key.script_type && a.account == key.account);
        let (Some(script), true, None) = (
            ScriptType::parse(&key.script_type),
            wanted,
            known(key.account, found),
        ) else {
            continue;
        };
        let next = key
            .account
            .checked_sub(1)
            .and_then(|n| known(n, found))
            .is_some_and(|i| found[i].used());
        found.push(Found {
            script,
            look: if next { Look::Pending } else { Look::Skipped },
            checked: false,
            single: None,
            exported: false,
            key,
        });
    }
    // Shown type by type, in order.
    let types: Vec<ScriptType> = found.iter().fold(Vec::new(), |mut t, f| {
        if !t.contains(&f.script) {
            t.push(f.script);
        }
        t
    });
    found.sort_by_key(|f| (types.iter().position(|t| *t == f.script), f.key.account));
    if every {
        for f in found.iter_mut().filter(|f| f.look == Look::Skipped) {
            f.look = Look::Pending;
        }
    }
    found.iter().any(|f| f.look == Look::Pending)
}

/// How many entries were looked up, and how many of them have history.
pub fn counts(found: &[Found]) -> (usize, usize) {
    (
        found
            .iter()
            .filter(|f| matches!(f.look, Look::Done { .. }))
            .count(),
        found.iter().filter(|f| f.used()).count(),
    )
}

/// Kept private keys, each in every script type it can have (an
/// uncompressed key: legacy only), none looked up yet.
pub fn found_keys(keys: &[HeldKey]) -> Vec<Found> {
    let mut out = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let Ok(pk) = bitcoin::PublicKey::from_str(&k.pubkey) else {
            continue;
        };
        let types: &[ScriptType] = if pk.compressed {
            &ScriptType::ALL
        } else {
            &[ScriptType::P2pkh]
        };
        for &t in types {
            out.push(Found {
                key: AccountKey {
                    script_type: t.short().into(),
                    account: 0,
                    path: String::new(),
                    xpub: String::new(),
                    fingerprint: String::new(),
                    old_mpk: None,
                },
                script: t,
                look: Look::Pending,
                checked: false,
                single: Some((i, pk)),
                exported: false,
            });
        }
    }
    out
}

/// The ticked single keys, with their script types.
pub fn key_specs(found: &[Found]) -> Vec<KeySpec> {
    let mut out: Vec<KeySpec> = Vec::new();
    for f in found.iter().filter(|f| f.checked) {
        let Some((_, pk)) = f.single else { continue };
        let pubkey = pk.to_string();
        match out.iter_mut().find(|k| k.pubkey == pubkey) {
            Some(k) => k.script_types.push(f.script.short().into()),
            None => out.push(KeySpec {
                pubkey,
                script_types: vec![f.script.short().into()],
            }),
        }
    }
    out
}

/// Nothing to look up with (demo, no server): every account is
/// "not looked up", and the default is ticked. After a first lookup its
/// results and the ticks stay.
pub fn skip_all(found: &mut [Found]) {
    let first = counts(found).0 == 0;
    for f in found.iter_mut().filter(|f| f.look == Look::Pending) {
        f.look = Look::Skipped;
    }
    if first {
        default_ticks(found);
    }
}

/// Ticks the used accounts; with none, Native SegWit account 0 (or the
/// only account, an Electrum seed's). Single
/// keys: each key's used types; a key without history, Native SegWit
/// (legacy if uncompressed).
pub fn default_ticks(found: &mut [Found]) {
    if found.iter().any(|f| f.single.is_some()) {
        let used: Vec<usize> = found
            .iter()
            .filter(|f| f.used())
            .filter_map(|f| f.single.map(|s| s.0))
            .collect();
        for f in found.iter_mut() {
            let Some((i, pk)) = f.single else { continue };
            f.checked = if used.contains(&i) {
                f.used()
            } else {
                f.script
                    == if pk.compressed {
                        ScriptType::P2wpkh
                    } else {
                        ScriptType::P2pkh
                    }
            };
        }
        return;
    }
    let any = found.iter().any(Found::used);
    let only = found.len() == 1;
    // With nothing used: the first Native SegWit account there is.
    let first = found
        .iter()
        .filter(|f| f.script == ScriptType::P2wpkh)
        .map(|f| f.key.account)
        .min();
    for f in found.iter_mut() {
        f.checked = if any {
            f.used()
        } else {
            only || (f.script == ScriptType::P2wpkh && Some(f.key.account) == first)
        };
    }
}

/// The scripts to look up for an entry: a single key's one address, or
/// an account's first 20 receive and 20 change addresses.
fn entry_scripts(f: &Found, chain: Chain) -> Result<Vec<ScriptBuf>, String> {
    match f.single {
        Some(_) => Ok(f
            .key_address(chain)
            .map(|a| vec![a.script_pubkey()])
            .unwrap_or_default()),
        None => scripts(&f.key, chain),
    }
}

/// The scripts of an account's first 20 receive and 20 change addresses
/// (an old Electrum seed's, from its master public key).
fn scripts(k: &AccountKey, chain: Chain) -> Result<Vec<ScriptBuf>, String> {
    if let Some(mpk) = &k.old_mpk {
        // An old Electrum seed (legacy): not BIP32.
        let mpk = gallium_core::electrum::OldMpk::from_hex(mpk)
            .ok_or("not an old Electrum seed's master public key")?;
        let mut w = Wallet::watch_only("lookup", chain);
        w.add_electrum_old(mpk);
        return Ok(w.watched_scripts());
    }
    let t = ScriptType::parse(&k.script_type).ok_or("unknown script type")?;
    let xpub = Xpub::from_str(&k.xpub).map_err(|e| e.to_string())?;
    let path = DerivationPath::from_str(&format!("m/{}", k.path)).map_err(|e| e.to_string())?;
    let fp = Fingerprint::from_str(&k.fingerprint).map_err(|e| e.to_string())?;
    let mut w = Wallet::watch_only("lookup", chain);
    w.add_account_xpub("lookup", xpub, path, fp, t);
    Ok(w.watched_scripts())
}

/// One finished account: its index in the list, transactions, balance.
pub type Result1 = (usize, usize, i64);

/// Looks the entries up on a thread; the answer comes once, at the end.
pub fn start(
    target: Target,
    chain: Chain,
    found: Vec<Found>,
) -> Receiver<Result<Vec<Result1>, String>> {
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("account-lookup".into())
        .spawn(move || {
            let _ = tx.send(run(&target, chain, &found));
        })
        .expect("spawn lookup");
    rx
}

/// The coins of single keys (a brain wallet), on a thread.
pub fn start_coins(
    target: Target,
    chain: Chain,
    found: Vec<Found>,
) -> Receiver<Result<Vec<gallium_core::sweep::SweepCoin>, String>> {
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("sweep-lookup".into())
        .spawn(move || {
            let entries: Vec<(&Found, ScriptBuf)> = found
                .iter()
                .filter_map(|f| Some((f, f.key_address(chain)?.script_pubkey())))
                .collect();
            let scripts: Vec<ScriptBuf> = entries.iter().map(|e| e.1.clone()).collect();
            let r = gallium_chain::electrum::unspent(&target, &scripts, LIMIT).map(|coins| {
                coins
                    .into_iter()
                    .filter_map(|c| {
                        let f = entries[c.script].0;
                        Some(gallium_core::sweep::SweepCoin {
                            outpoint: c.outpoint,
                            parent: c.parent,
                            key: f.single?.1,
                            script_type: f.script,
                            height: c.height,
                        })
                    })
                    .collect()
            });
            let _ = tx.send(r);
        })
        .expect("spawn lookup");
    rx
}

/// The amount on each of `addresses` (unspent coins, each checked
/// against its transaction), on a thread: a SATSCARD's slots before one
/// is unsealed.
pub fn start_balances(
    target: Target,
    addresses: Vec<bitcoin::Address>,
) -> Receiver<Result<Vec<u64>, String>> {
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("balance-lookup".into())
        .spawn(move || {
            let scripts: Vec<ScriptBuf> = addresses.iter().map(|a| a.script_pubkey()).collect();
            let r = gallium_chain::electrum::unspent(&target, &scripts, LIMIT).map(|coins| {
                let mut total = vec![0u64; scripts.len()];
                for c in coins {
                    if let (Some(t), Some(o)) = (
                        total.get_mut(c.script),
                        c.parent.output.get(c.outpoint.vout as usize),
                    ) {
                        *t = t.saturating_add(o.value.to_sat());
                    }
                }
                total
            });
            let _ = tx.send(r);
        })
        .expect("spawn lookup");
    rx
}

fn run(target: &Target, chain: Chain, found: &[Found]) -> Result<Vec<Result1>, String> {
    let keys: Vec<&AccountKey> = found.iter().map(|f| &f.key).collect();
    let mut out = Vec::new();
    let mut round: Vec<usize> = (0..keys.len())
        .filter(|&i| found[i].look == Look::Pending)
        .collect();
    while !round.is_empty() {
        let mut all = Vec::new();
        let mut spans = Vec::new();
        for &i in &round {
            let s = entry_scripts(&found[i], chain)?;
            spans.push((i, all.len(), s.len()));
            all.extend(s);
        }
        let uses = look_up(target, &all, LIMIT)?;
        let mut next = Vec::new();
        for (i, from, n) in spans {
            let mut txids: Vec<_> = uses[from..from + n]
                .iter()
                .flat_map(|u| u.txids.iter().copied())
                .collect();
            txids.sort();
            txids.dedup();
            let balance = uses[from..from + n].iter().map(|u| u.balance).sum();
            out.push((i, txids.len(), balance));
            if !txids.is_empty() && found[i].single.is_none() {
                let k = &keys[i];
                if let Some(j) = keys
                    .iter()
                    .position(|o| o.script_type == k.script_type && o.account == k.account + 1)
                    // Not one that is looked up anyway.
                    && found[j].look != Look::Pending
                {
                    next.push(j);
                }
            }
        }
        round = next;
    }
    Ok(out)
}

/// Applies the lookup of accounts added later ([`add`]) and ticks the used
/// ones; the others stay as they are.
pub fn apply_more(found: &mut [Found], results: &[Result1]) {
    for &(i, txs, balance) in results {
        if let Some(f) = found.get_mut(i) {
            f.look = Look::Done { txs, balance };
            f.checked = txs > 0;
        }
    }
    skip_all(found);
}

/// Applies a finished lookup and ticks the used accounts.
pub fn apply(found: &mut [Found], results: &[Result1]) {
    for f in found.iter_mut() {
        f.look = Look::Skipped;
    }
    for &(i, txs, balance) in results {
        if let Some(f) = found.get_mut(i) {
            f.look = Look::Done { txs, balance };
        }
    }
    default_ticks(found);
}

/// The address prefix of a script type, for a row's round mark.
pub fn mark(t: ScriptType, coin: u32) -> &'static str {
    match (t, coin) {
        (ScriptType::P2wpkh, 0) => "bc1q",
        (ScriptType::P2tr, 0) => "bc1p",
        (ScriptType::P2shP2wpkh, 0) => "3",
        (ScriptType::P2pkh, 0) => "1",
        (ScriptType::P2wpkh, _) => "tb1q",
        (ScriptType::P2tr, _) => "tb1p",
        (ScriptType::P2shP2wpkh, _) => "2",
        (ScriptType::P2pkh, _) => "m/n",
        (ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti, _) => "M",
    }
}

/// The rows to show, and which entry of `found` each one is.
pub fn rows(found: &[Found], chain: Chain, unit: Unit) -> (Vec<FoundAccount>, Vec<usize>) {
    let coin = chain.coin_type();
    let mut rows = Vec::new();
    let mut index = Vec::new();
    for (i, f) in found.iter().enumerate().filter(|(_, f)| f.shown()) {
        let mark = mark(f.script, coin);
        let detail = match &f.look {
            Look::Pending => "looking up…".to_string(),
            Look::Skipped => "not looked up".to_string(),
            Look::Done { txs: 0, .. } => "no history".to_string(),
            Look::Done { txs, balance } => {
                let n = format!(
                    "{} transaction{}",
                    fmt::count(*txs as u64),
                    if *txs == 1 { "" } else { "s" }
                );
                if *balance > 0 {
                    format!(
                        "{n} · {} {} (as the server says)",
                        fmt::plain(*balance as u64, unit),
                        fmt::unit_name(unit)
                    )
                } else {
                    format!("{n} · empty now")
                }
            }
        };
        let title = match f.single {
            Some(_) => format!(
                "{} · {}",
                f.name(),
                f.key_address(chain)
                    .map(|a| crate::fmt::shown(a.to_string()))
                    .unwrap_or_default()
            ),
            None if f.key.old_mpk.is_some() => format!(
                "{} · {}, uncompressed keys, not BIP32",
                f.name(),
                f.script.label()
            ),
            None => format!("{} · m/{}", f.name(), f.key.path),
        };
        rows.push(FoundAccount {
            mark: mark.into(),
            title: title.into(),
            detail: detail.into(),
            badge: if f.used() { "used" } else { "" }.into(),
            checked: f.checked,
        });
        index.push(i);
    }
    (rows, index)
}

/// "Native SegWit, Taproot #1, m/84'/0'/7'".
pub fn summary(found: &[Found], other: &str) -> String {
    let mut parts: Vec<String> = found
        .iter()
        .filter(|f| f.checked)
        .map(|f| f.name())
        .collect();
    if !other.trim().is_empty() {
        parts.push(other.trim().to_string());
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";

    fn key(t: &str, account: u32) -> AccountKey {
        // The BIP84 test zpub's key, whatever the type: only the list
        // logic is tested here.
        AccountKey {
            script_type: t.into(),
            account,
            path: format!("84'/0'/{account}'"),
            xpub: gallium_core::watch::parse_xpub(ZPUB).unwrap().0.to_string(),
            fingerprint: "73c5da0a".into(),
            old_mpk: None,
        }
    }

    /// An export's accounts are all looked up, shown and can be ticked;
    /// a seed's later ones wait for the ones before them.
    #[test]
    fn every_exported_account_shows() {
        let only_one = || vec![key("segwit", 1), key("nested", 1)];
        let seed = found(only_one());
        assert!(seed.iter().all(|f| !f.shown() && f.look == Look::Skipped));
        let mut file = exported(only_one());
        assert!(file.iter().all(|f| f.shown() && f.look == Look::Pending));
        default_ticks(&mut file);
        assert_eq!([file[0].checked, file[1].checked], [true, false]);
    }

    #[test]
    fn ticks_and_rows() {
        let mut f = found(vec![
            key("segwit", 0),
            key("segwit", 1),
            key("taproot", 0),
            key("nested", 0),
        ]);
        assert_eq!(f[0].look, Look::Pending);
        assert_eq!(f[1].look, Look::Skipped);
        // Nothing used: native segwit 0.
        apply(&mut f, &[(0, 0, 0), (2, 0, 0), (3, 0, 0)]);
        assert!(f[0].checked && !f[2].checked);
        assert_eq!(rows(&f, Chain::Mainnet, Unit::Btc).0.len(), 3);
        // Nested and segwit #1 used: those, and segwit #1 is shown.
        apply(&mut f, &[(0, 0, 0), (1, 2, 1000), (2, 0, 0), (3, 5, 0)]);
        assert!(!f[0].checked && f[1].checked && f[3].checked);
        let (r, idx) = rows(&f, Chain::Mainnet, Unit::Sat);
        assert_eq!(idx, vec![0, 1, 2, 3]);
        assert_eq!(r[1].badge, "used");
        assert!(r[1].detail.contains("2 transactions"));
        assert_eq!(
            summary(&f, " m/84'/0'/9' "),
            "Native SegWit #1, Nested SegWit, m/84'/0'/9'"
        );
    }

    /// Accounts go on until one without history, at most to [`LAST`].
    #[test]
    fn looks_past_the_first_accounts() {
        let mut f = found(
            (0..5)
                .map(|n| key("segwit", n))
                .chain([key("nested", 0)])
                .collect(),
        );
        apply(&mut f, &[(0, 1, 0), (1, 1, 0), (5, 0, 0)]);
        assert!(missing(&f, false).is_empty());
        apply(
            &mut f,
            &[
                (0, 1, 0),
                (1, 1, 0),
                (2, 1, 0),
                (3, 1, 0),
                (4, 1, 9),
                (5, 0, 0),
            ],
        );
        let asked = missing(&f, false);
        let numbers: Vec<u32> = asked.iter().map(|a| a.account).collect();
        assert_eq!(numbers, [5, 6, 7, 8, 9]);
        assert!(asked.iter().all(|a| a.script_type == "segwit"));
        // The user unticks one meanwhile: it stays so.
        f[0].checked = false;
        // Nothing that was not asked for is added.
        assert!(!add(
            &mut f,
            &asked,
            vec![key("segwit", 20), key("taproot", 5), key("segwit", 0)],
            false
        ));
        assert_eq!(f.len(), 6);
        assert!(add(
            &mut f,
            &asked,
            (5..10).map(|n| key("segwit", n)).collect(),
            false
        ));
        let order: Vec<u32> = f.iter().map(|f| f.key.account).collect();
        assert_eq!(order, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0]);
        let pending: Vec<usize> = (0..f.len())
            .filter(|&i| f[i].look == Look::Pending)
            .collect();
        assert_eq!(pending, [5]);
        apply_more(&mut f, &[(5, 2, 7), (6, 0, 0)]);
        assert!(missing(&f, false).is_empty() && !stopped(&f));
        assert_eq!(counts(&f), (8, 6));
        assert!(!f[0].checked && f[4].checked && f[5].checked && !f[6].checked);
        // A failed further lookup keeps what the first one found.
        skip_all(&mut f);
        assert_eq!(counts(&f), (8, 6));
        assert!(!f[0].checked && f[5].checked);
        // A server that claims history without end.
        let mut f = found(vec![key("segwit", 0)]);
        apply(&mut f, &[(0, 1, 0)]);
        while !missing(&f, false).is_empty() {
            let asked = missing(&f, false);
            let keys = asked.iter().map(|a| key("segwit", a.account)).collect();
            assert!(add(&mut f, &asked, keys, false));
            let all: Vec<Result1> = (0..f.len()).map(|i| (i, 1, 0)).collect();
            apply_more(&mut f, &all);
        }
        assert_eq!(f.len(), LAST as usize);
        assert!(stopped(&f));
    }

    /// At the user's word also after accounts without history.
    #[test]
    fn looks_further_when_asked() {
        let mut f = found((0..5).map(|n| key("segwit", n)).collect());
        apply(&mut f, &[(0, 0, 0)]);
        assert!(missing(&f, false).is_empty());
        let asked = missing(&f, true);
        assert_eq!(asked.len(), 5);
        assert_eq!(asked[0].account, 5);
        let keys = asked.iter().map(|a| key("segwit", a.account)).collect();
        assert!(add(&mut f, &asked, keys, true));
        // Accounts 1 to 4 too, which the first lookup left out.
        assert_eq!(f[0].look, Look::Done { txs: 0, balance: 0 });
        assert!(f[1..].iter().all(|f| f.look == Look::Pending));
        let results: Vec<Result1> = (1..10).map(|i| (i, usize::from(i == 7), 0)).collect();
        apply_more(&mut f, &results);
        assert_eq!(counts(&f), (10, 1));
        assert!(f[7].checked && !f[6].checked);
        assert_eq!(missing(&f, true)[0].account, 10);
    }

    #[test]
    fn scripts_of_an_account() {
        let s = scripts(&key("segwit", 0), Chain::Mainnet).unwrap();
        assert_eq!(s.len(), 40);
        let first = bitcoin::Address::from_script(&s[0], bitcoin::Network::Bitcoin).unwrap();
        assert_eq!(
            first.to_string(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
    }

    /// Against a real server: `GALLIUM_SERVER=host:port cargo test -p
    /// gallium-gui real_server -- --ignored --nocapture`. The test seed
    /// "abandon … about" has public history on mainnet.
    #[test]
    #[ignore]
    fn real_server() {
        let server = std::env::var("GALLIUM_SERVER").expect("GALLIUM_SERVER=host:port");
        let (host, port) = server.rsplit_once(':').unwrap();
        let target = Target {
            host: host.into(),
            port: port.parse().unwrap(),
            tls: false,
            certs: gallium_chain::net::CertStore::new(),
            proxy: None,
            isolation: String::new(),
        };
        let keys: Vec<AccountKey> = [("segwit", ZPUB)]
            .iter()
            .flat_map(|(t, _)| (0..3).map(move |n| key(t, n)))
            .collect();
        // Only account 0 has the real key; 1 and 2 reuse it (not looked
        // up unless the one before has history).
        let r = run(&target, Chain::Mainnet, &found(keys)).unwrap();
        eprintln!("{r:?}");
        assert!(r[0].1 > 0, "the test seed has history");
    }

    #[test]
    fn single_keys() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
        let c = bitcoin::PrivateKey::new(sk, bitcoin::Network::Bitcoin);
        let mut u = c;
        u.compressed = false;
        let held: Vec<HeldKey> = [c, u]
            .iter()
            .map(|k| HeldKey {
                pubkey: k.public_key(&secp).to_string(),
                compressed: k.compressed,
            })
            .collect();
        let mut f = found_keys(&held);
        assert_eq!(f.len(), 5);
        // Nothing used: segwit for the compressed key, legacy for the other.
        apply(&mut f, &[]);
        let specs = key_specs(&f);
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].script_types, vec!["segwit"]);
        assert_eq!(specs[1].script_types, vec!["legacy"]);
        // The compressed key used as legacy and taproot: those two.
        let legacy = f
            .iter()
            .position(|x| x.script == ScriptType::P2pkh)
            .unwrap();
        let tr = f.iter().position(|x| x.script == ScriptType::P2tr).unwrap();
        apply(&mut f, &[(legacy, 1, 0), (tr, 2, 5)]);
        let specs = key_specs(&f);
        assert_eq!(specs[0].script_types, vec!["taproot", "legacy"]);
        let (r, _) = rows(&f, Chain::Mainnet, Unit::Sat);
        assert_eq!(r.len(), 5);
        assert!(r[0].title.starts_with("Key 1 Native SegWit · bc1q"));
        assert_eq!(summary(&f, ""), "Key 1 Taproot, Key 1 Legacy, Key 2 Legacy");
    }
}
