//! "Accounts found" in the wallet wizard: a typed seed's standard accounts
//! looked up on the server before its wallet exists.
//!
//! The signer sends the extended public keys of accounts 0 to 4 of every
//! script type. Account 0 of each type is looked up first (its first 20
//! receive and 20 change addresses); account n+1 only when account n has
//! history. What the server says is unverified: it only decides which
//! boxes start ticked.

use std::str::FromStr;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use bitcoin::ScriptBuf;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use illidium_chain::electrum::look_up;
use illidium_chain::net::Target;
use illidium_core::types::{Chain, ScriptType};
use illidium_core::wallet::Wallet;
use illidium_pipe::{AccountKey, AccountSpec};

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
    pub key: AccountKey,
    pub script: ScriptType,
    pub look: Look,
    pub checked: bool,
}

impl Found {
    fn used(&self) -> bool {
        matches!(self.look, Look::Done { txs, .. } if txs > 0)
    }

    /// Shown in the list: account 0 of every type, others once used.
    fn shown(&self) -> bool {
        self.key.account == 0 || self.used()
    }

    pub fn spec(&self) -> AccountSpec {
        AccountSpec {
            script_type: self.key.script_type.clone(),
            account: self.key.account,
            path: None,
        }
    }

    fn name(&self) -> String {
        let n = self.script.label().split(" (").next().unwrap_or_default();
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
                key,
            })
        })
        .collect()
}

/// Nothing to look up with (demo, no server): every account is
/// "not looked up", and the default is ticked.
pub fn skip_all(found: &mut [Found]) {
    for f in found.iter_mut() {
        f.look = Look::Skipped;
    }
    default_ticks(found);
}

/// Ticks the used accounts; with none, Native SegWit account 0.
pub fn default_ticks(found: &mut [Found]) {
    let any = found.iter().any(Found::used);
    for f in found.iter_mut() {
        f.checked = if any {
            f.used()
        } else {
            f.script == ScriptType::P2wpkh && f.key.account == 0
        };
    }
}

/// The scripts of an account's first 20 receive and 20 change addresses.
fn scripts(k: &AccountKey, chain: Chain) -> Result<Vec<ScriptBuf>, String> {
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

/// Looks the accounts up on a thread; the answer comes once, at the end.
pub fn start(
    target: Target,
    chain: Chain,
    keys: Vec<AccountKey>,
) -> Receiver<Result<Vec<Result1>, String>> {
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("account-lookup".into())
        .spawn(move || {
            let _ = tx.send(run(&target, chain, &keys));
        })
        .expect("spawn lookup");
    rx
}

fn run(target: &Target, chain: Chain, keys: &[AccountKey]) -> Result<Vec<Result1>, String> {
    let mut out = Vec::new();
    let mut round: Vec<usize> = (0..keys.len()).filter(|&i| keys[i].account == 0).collect();
    while !round.is_empty() {
        let mut all = Vec::new();
        let mut spans = Vec::new();
        for &i in &round {
            let s = scripts(&keys[i], chain)?;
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
            if !txids.is_empty() {
                let k = &keys[i];
                if let Some(j) = keys
                    .iter()
                    .position(|o| o.script_type == k.script_type && o.account == k.account + 1)
                {
                    next.push(j);
                }
            }
        }
        round = next;
    }
    Ok(out)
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

/// The rows to show, and which entry of `found` each one is.
pub fn rows(found: &[Found], coin: u32, unit: Unit) -> (Vec<FoundAccount>, Vec<usize>) {
    let mut rows = Vec::new();
    let mut index = Vec::new();
    for (i, f) in found.iter().enumerate().filter(|(_, f)| f.shown()) {
        let mark = match (f.script, coin) {
            (ScriptType::P2wpkh, 0) => "bc1q",
            (ScriptType::P2tr, 0) => "bc1p",
            (ScriptType::P2shP2wpkh, 0) => "3",
            (ScriptType::P2pkh, 0) => "1",
            (ScriptType::P2wpkh, _) => "tb1q",
            (ScriptType::P2tr, _) => "tb1p",
            (ScriptType::P2shP2wpkh, _) => "2",
            (ScriptType::P2pkh, _) => "m/n",
        };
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
        rows.push(FoundAccount {
            mark: mark.into(),
            title: format!("{} · m/{}", f.name(), f.key.path).into(),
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

/// The script type of a typed path, from its first number (the BIP
/// purpose): 44 legacy, 49 nested, 86 taproot, anything else native
/// segwit.
pub fn path_type(path: &str) -> ScriptType {
    let first = path
        .trim()
        .trim_start_matches("m/")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_end_matches(['\'', 'h', 'H']);
    match first {
        "44" => ScriptType::P2pkh,
        "49" => ScriptType::P2shP2wpkh,
        "86" => ScriptType::P2tr,
        _ => ScriptType::P2wpkh,
    }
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
            xpub: illidium_core::watch::parse_xpub(ZPUB)
                .unwrap()
                .0
                .to_string(),
            fingerprint: "73c5da0a".into(),
        }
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
        assert_eq!(rows(&f, 0, Unit::Btc).0.len(), 3);
        // Nested and segwit #1 used: those, and segwit #1 is shown.
        apply(&mut f, &[(0, 0, 0), (1, 2, 1000), (2, 0, 0), (3, 5, 0)]);
        assert!(!f[0].checked && f[1].checked && f[3].checked);
        let (r, idx) = rows(&f, 0, Unit::Sat);
        assert_eq!(idx, vec![0, 1, 2, 3]);
        assert_eq!(r[1].badge, "used");
        assert!(r[1].detail.contains("2 transactions"));
        assert_eq!(
            summary(&f, " m/84'/0'/9' "),
            "Native SegWit #1, Nested SegWit, m/84'/0'/9'"
        );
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

    /// Against a real server: `ILLIDIUM_SERVER=host:port cargo test -p
    /// illidium-gui real_server -- --ignored --nocapture`. The test seed
    /// "abandon … about" has public history on mainnet.
    #[test]
    #[ignore]
    fn real_server() {
        let server = std::env::var("ILLIDIUM_SERVER").expect("ILLIDIUM_SERVER=host:port");
        let (host, port) = server.rsplit_once(':').unwrap();
        let target = Target {
            host: host.into(),
            port: port.parse().unwrap(),
            tls: false,
            pin: None,
            proxy: None,
            isolation: String::new(),
        };
        let keys: Vec<AccountKey> = [("segwit", ZPUB)]
            .iter()
            .flat_map(|(t, _)| (0..3).map(move |n| key(t, n)))
            .collect();
        // Only account 0 has the real key; 1 and 2 reuse it (not looked
        // up unless the one before has history).
        let r = run(&target, Chain::Mainnet, &keys).unwrap();
        eprintln!("{r:?}");
        assert!(r[0].1 > 0, "the test seed has history");
    }

    #[test]
    fn path_types() {
        assert_eq!(path_type("m/44'/0'/0'"), ScriptType::P2pkh);
        assert_eq!(path_type("49h/0h/0h"), ScriptType::P2shP2wpkh);
        assert_eq!(path_type("m/86'/1'/0'"), ScriptType::P2tr);
        assert_eq!(path_type("m/0'/5"), ScriptType::P2wpkh);
    }
}
