//! Wallet state as plain data, for saving and loading.
//!
//! Two parts: what defines the wallet (keys, accounts, compartments, labels,
//! freezes) and a cache of chain data tagged with the backend it came from.
//! A cache from another backend (e.g. the demo chain, when the wallet is
//! later opened on mainnet) is dropped and resynced, never mixed in.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{
    Address, Amount, NetworkKind, OutPoint, PrivateKey, PublicKey, Transaction, TxOut, Txid,
};
use serde::{Deserialize, Serialize};

use crate::events::TxStatus;
use crate::keys::{AddrPath, KeychainId, KeychainKind};
use crate::secrets::{Secrets, SecretsData};
use crate::types::{Chain, Compartment, ScriptType};
use crate::wallet::{Alert, Wallet, WalletError, WalletTx};
use crate::watch::WatchItem;

pub const DATA_VERSION: u32 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletData {
    pub version: u32,
    pub name: String,
    pub chain: String,
    pub demo: bool,
    #[serde(default)]
    pub has_seed: bool,
    /// The hardware wallet holding the keys (see `Wallet::device`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Multisig keys on hardware wallets (see `Wallet::key_devices`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub key_devices: std::collections::BTreeMap<String, String>,
    /// Version 1 kept secrets here; read for migration, never written.
    #[serde(default, skip_serializing)]
    pub mnemonic: Option<String>,
    #[serde(default, skip_serializing)]
    pub master: Option<String>,
    pub keychains: Vec<KeychainData>,
    pub compartments: Vec<CompartmentData>,
    /// Addresses that differ from a freshly derived one.
    pub addresses: Vec<AddressMeta>,
    pub frozen_coins: Vec<String>,
    pub coin_compartments: Vec<(String, u32)>,
    pub tx_labels: Vec<(String, String)>,
    pub seen_coins: Vec<String>,
    pub alerts: Vec<AlertData>,
    /// What was checked and when (see `checks::Check`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub checks: std::collections::BTreeMap<String, u64>,
    pub dust_threshold: u64,
    pub gap_limit: u32,
    pub reveal_counter: u64,
    pub cache: Option<ChainCache>,
    /// Secrets: in the clear (unencrypted wallets) or sealed with their own
    /// password-derived key (encrypted wallets). Filled in by the caller.
    #[serde(default)]
    pub vault: Option<VaultData>,
    /// The signer's policy and approval log (see `policy`): in the file,
    /// never sent to the main app, never taken from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<crate::policy::SignerRecord>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plain: Option<SecretsData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed: Option<SealedVault>,
}

/// Secrets encrypted with a random vault key, which is itself sealed in
/// one or more slots (like LUKS): any one slot opens the vault. A slot
/// needs all of its factors (a password, later a security key or card).
/// A password slot has its own salt, so the file key kept in memory for
/// autosave cannot open the vault.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedVault {
    pub cipher: String,
    pub nonce: String,
    pub ct: String,
    #[serde(default)]
    pub slots: Vec<Slot>,
    /// A vault written before slots (sealed straight under the password's
    /// key): read once, re-sealed with slots when the wallet is opened.
    #[serde(flatten, default)]
    pub v1: Option<VaultV1>,
}

/// Why the last address is not removed.
pub const LAST_WATCHED: &str =
    "it is all this wallet has: delete the wallet instead (on the start screen)";

impl WalletData {
    /// Takes a single watched address (not one of an account) out of the
    /// wallet; the chain cache goes too. False if it is not watched.
    pub fn drop_watched(&mut self, address: &str) -> bool {
        let here = |k: &KeychainData| k.kind == "address" && k.address.as_deref() == Some(address);
        let Some(at) = self.keychains.iter().position(here) else {
            return false;
        };
        self.keychains.remove(at);
        // Keychains are known by their place.
        let at = at as u32;
        self.addresses.retain(|a| a.keychain != at);
        for a in self.addresses.iter_mut().filter(|a| a.keychain > at) {
            a.keychain -= 1;
        }
        self.cache = None;
        true
    }
}

/// The key derivation of a vault written before slots.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultV1 {
    pub kdf: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Slot {
    /// All of them are needed to open this slot.
    pub factors: Vec<Factor>,
    pub nonce: String,
    /// The vault key, encrypted with the key the factors give.
    pub wrapped: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Factor {
    /// A password through Argon2id.
    Password {
        kdf: String,
        m_kib: u32,
        t: u32,
        p: u32,
        salt: String,
    },
}

impl SealedVault {
    /// Whether a password alone opens it (one of its slots).
    pub fn opens_with_password(&self) -> bool {
        self.slots
            .iter()
            .any(|s| matches!(s.factors.as_slice(), [Factor::Password { .. }]))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeychainData {
    pub name: String,
    /// "account", "imported", "address" (watched, no key), "multisig" or
    /// "electrum_old" (an old Electrum seed, legacy: `pubkey` is its
    /// master public key, 128 hex digits).
    pub kind: String,
    pub path: Option<String>,
    pub script_type: Option<String>,
    #[serde(default)]
    pub xpub: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Version 1 only (migration).
    #[serde(default, skip_serializing)]
    pub wif: Option<String>,
    pub script_types: Vec<String>,
    pub derived: [u32; 2],
    /// Multisig: the threshold and every key as `[fp/path]xpub`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompartmentData {
    pub id: u32,
    pub name: String,
    pub color: [u8; 3],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AddressMeta {
    pub keychain: u32,
    /// None for imported keys.
    pub change: Option<bool>,
    pub index: Option<u32>,
    pub script_type: String,
    pub compartment: u32,
    pub label: String,
    pub revealed: bool,
    pub revealed_seq: u64,
    pub frozen: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertData {
    pub time: u64,
    pub text: String,
    pub txid: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainCache {
    /// Where the data came from, e.g. "demo" or "electrum:host:port".
    pub backend: String,
    pub tip_height: u32,
    pub tip_time: u64,
    /// Transactions, binary-encoded (see `encode_txs`), base64.
    pub txs: String,
}

/// Change to an address a restored wallet would not find by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FarChange {
    pub index: u32,
    /// The last one used, if any.
    pub last: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    #[error("unsupported wallet data version {0}")]
    Version(u32),
    #[error("corrupt wallet data: {0}")]
    Corrupt(String),
}

fn corrupt(e: impl std::fmt::Display) -> RestoreError {
    RestoreError::Corrupt(e.to_string())
}

// Binary transaction records: [len u32][tx][n u32]{[0] | [1][len u32][txout]}*
// [status u8][height u32][time u64][seen u64][flags u8]
fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn encode_txs<'a>(txs: impl Iterator<Item = &'a WalletTx>) -> Vec<u8> {
    let mut out = Vec::new();
    for t in txs {
        put_bytes(&mut out, &serialize(&t.tx));
        out.extend_from_slice(&(t.prevouts.len() as u32).to_le_bytes());
        for p in &t.prevouts {
            match p {
                Some(p) => {
                    out.push(1);
                    put_bytes(&mut out, &serialize(p));
                }
                None => out.push(0),
            }
        }
        let (st, h, time) = match t.status {
            TxStatus::Mempool => (0u8, 0u32, 0u64),
            TxStatus::Confirmed { height, time } => (1, height, time),
        };
        out.push(st);
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&time.to_le_bytes());
        out.extend_from_slice(&t.seen.to_le_bytes());
        out.push(t.ours as u8 | (t.server_dropped as u8) << 1);
    }
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RestoreError> {
        if self.0.len() < n {
            return Err(corrupt("truncated transaction cache"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, RestoreError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, RestoreError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64, RestoreError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn bytes(&mut self) -> Result<&'a [u8], RestoreError> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

fn decode_txs(b: &[u8]) -> Result<Vec<WalletTx>, RestoreError> {
    let mut r = Reader(b);
    let mut out = Vec::new();
    while !r.0.is_empty() {
        let tx: Transaction = deserialize(r.bytes()?).map_err(corrupt)?;
        let n = r.u32()? as usize;
        let mut prevouts = Vec::with_capacity(n.min(10_000));
        for _ in 0..n {
            prevouts.push(match r.u8()? {
                0 => None,
                _ => Some(deserialize::<TxOut>(r.bytes()?).map_err(corrupt)?),
            });
        }
        let st = r.u8()?;
        let height = r.u32()?;
        let time = r.u64()?;
        let seen = r.u64()?;
        let flags = r.u8()?;
        out.push(WalletTx {
            txid: tx.compute_txid(),
            tx,
            prevouts,
            status: if st == 1 {
                TxStatus::Confirmed { height, time }
            } else {
                TxStatus::Mempool
            },
            seen,
            ours: flags & 1 != 0,
            server_dropped: flags & 2 != 0,
            conflicted: false,
            replaced_by: None,
        });
    }
    Ok(out)
}

impl Wallet {
    /// Adds a keychain from its saved form (public data only), with its
    /// addresses up to the saved derivation counts. `legacy`: secrets of a
    /// version-1 file, whose accounts have no xpub yet.
    pub fn add_keychain_data(
        &mut self,
        k: &KeychainData,
        legacy: Option<&Secrets>,
    ) -> Result<KeychainId, RestoreError> {
        if k.derived.iter().any(|&n| n > crate::wallet::MAX_DERIVED) {
            return Err(corrupt(format!("{:?} addresses derived", k.derived)));
        }
        let st = |s: &str| {
            ScriptType::parse_single(s).ok_or_else(|| corrupt(format!("script type {s}")))
        };
        match k.kind.as_str() {
            "account" => {
                let path =
                    DerivationPath::from_str(k.path.as_deref().unwrap_or("")).map_err(corrupt)?;
                let t = st(k.script_type.as_deref().unwrap_or(""))?;
                let (xpub, fp) = match (&k.xpub, &k.fingerprint) {
                    (Some(x), Some(f)) => (
                        Xpub::from_str(x).map_err(corrupt)?,
                        Fingerprint::from_str(f).map_err(corrupt)?,
                    ),
                    // Version 1: derive from the master key.
                    _ => {
                        let master = legacy
                            .and_then(|s| s.master.as_ref())
                            .ok_or_else(|| corrupt("account without xpub"))?;
                        let acct = crate::secrets::derive_key(&self.secp, master, &path)
                            .map_err(corrupt)?;
                        (
                            Xpub::from_priv(&self.secp, &acct),
                            master.fingerprint(&self.secp),
                        )
                    }
                };
                if xpub.network != NetworkKind::from(self.network()) {
                    return Err(corrupt("account key for another network"));
                }
                let id = self.add_account_xpub(&k.name, xpub, path, fp, t);
                self.derive_to(id, false, k.derived[0]);
                self.derive_to(id, true, k.derived[1]);
                Ok(id)
            }
            "imported" => {
                let pk = match (&k.pubkey, &k.wif) {
                    (Some(p), _) => PublicKey::from_str(p).map_err(corrupt)?,
                    (None, Some(wif)) => PrivateKey::from_wif(wif)
                        .map_err(corrupt)?
                        .public_key(&self.secp),
                    _ => return Err(corrupt("imported key without public key")),
                };
                let types = k
                    .script_types
                    .iter()
                    .map(|s| st(s))
                    .collect::<Result<Vec<_>, _>>()?;
                let id = self.import_pubkey(pk, &types, 0).map_err(corrupt)?;
                self.keychains[id as usize].name = k.name.clone();
                Ok(id)
            }
            "electrum_old" => {
                let mpk = k
                    .pubkey
                    .as_deref()
                    .and_then(crate::electrum::OldMpk::from_hex)
                    .ok_or_else(|| corrupt("old Electrum seed without its master public key"))?;
                let id = self.add_electrum_old(mpk);
                self.keychains[id as usize].name = k.name.clone();
                self.derive_to(id, false, k.derived[0]);
                self.derive_to(id, true, k.derived[1]);
                Ok(id)
            }
            "address" => {
                let a = Address::from_str(k.address.as_deref().unwrap_or(""))
                    .map_err(corrupt)?
                    .require_network(self.network())
                    .map_err(corrupt)?;
                let id = self
                    .add_watch(&WatchItem::Address(a), ScriptType::P2wpkh, 0)
                    .map_err(corrupt)?;
                self.keychains[id as usize].name = k.name.clone();
                Ok(id)
            }
            "multisig" => {
                let t = k
                    .script_type
                    .as_deref()
                    .and_then(ScriptType::parse)
                    .filter(|t| t.is_multisig())
                    .ok_or_else(|| corrupt("multisig script type"))?;
                let keys = k
                    .keys
                    .iter()
                    .map(|e| crate::multisig::parse_key(e).map_err(corrupt))
                    .collect::<Result<Vec<_>, _>>()?;
                let m = k.threshold.ok_or_else(|| corrupt("multisig threshold"))? as usize;
                let p =
                    crate::multisig::Policy::new(m, keys, t, self.network()).map_err(corrupt)?;
                let id = self.add_multisig(p).map_err(corrupt)?;
                self.keychains[id as usize].name = k.name.clone();
                self.derive_to(id, false, k.derived[0]);
                self.derive_to(id, true, k.derived[1]);
                Ok(id)
            }
            other => Err(corrupt(format!("keychain kind {other}"))),
        }
    }

    /// Everything needed to reopen this wallet. `backend` tags the chain
    /// cache (e.g. "demo").
    pub fn snapshot(&self, backend: &str) -> WalletData {
        let keychains = self
            .keychains
            .iter()
            .map(|k| match &k.kind {
                KeychainKind::Account {
                    xpub,
                    path,
                    master_fingerprint,
                    script_type,
                } => KeychainData {
                    name: k.name.clone(),
                    kind: "account".into(),
                    path: Some(format!("m/{path}")),
                    script_type: Some(script_type.short().into()),
                    xpub: Some(xpub.to_string()),
                    fingerprint: Some(master_fingerprint.to_string()),
                    pubkey: None,
                    address: None,
                    wif: None,
                    script_types: Vec::new(),
                    derived: k.derived,
                    threshold: None,
                    keys: Vec::new(),
                },
                KeychainKind::Imported {
                    pubkey,
                    script_types,
                } => KeychainData {
                    name: k.name.clone(),
                    kind: "imported".into(),
                    path: None,
                    script_type: None,
                    xpub: None,
                    fingerprint: None,
                    pubkey: Some(pubkey.to_string()),
                    address: None,
                    wif: None,
                    script_types: script_types.iter().map(|t| t.short().into()).collect(),
                    derived: k.derived,
                    threshold: None,
                    keys: Vec::new(),
                },
                KeychainKind::ElectrumOld { mpk } => KeychainData {
                    name: k.name.clone(),
                    kind: "electrum_old".into(),
                    path: None,
                    script_type: Some(ScriptType::P2pkh.short().into()),
                    xpub: None,
                    fingerprint: Some(mpk.fingerprint().to_string()),
                    pubkey: Some(mpk.to_hex()),
                    address: None,
                    wif: None,
                    script_types: Vec::new(),
                    derived: k.derived,
                    threshold: None,
                    keys: Vec::new(),
                },
                KeychainKind::Multisig(p) => KeychainData {
                    name: k.name.clone(),
                    kind: "multisig".into(),
                    path: None,
                    script_type: Some(p.script_type.short().into()),
                    xpub: None,
                    fingerprint: None,
                    pubkey: None,
                    address: None,
                    wif: None,
                    script_types: Vec::new(),
                    derived: k.derived,
                    threshold: Some(p.threshold as u32),
                    keys: p.keys.iter().map(|k| k.expr()).collect(),
                },
                KeychainKind::Watched { address } => KeychainData {
                    name: k.name.clone(),
                    kind: "address".into(),
                    path: None,
                    script_type: None,
                    xpub: None,
                    fingerprint: None,
                    pubkey: None,
                    address: Some(address.to_string()),
                    wif: None,
                    script_types: Vec::new(),
                    derived: k.derived,
                    threshold: None,
                    keys: Vec::new(),
                },
            })
            .collect();
        let addresses = self
            .addrs
            .iter()
            .filter(|a| a.revealed || a.frozen || !a.label.is_empty() || a.compartment != 0)
            .map(|a| {
                let (change, index) = match a.path {
                    AddrPath::Derived { change, index } => (Some(change), Some(index)),
                    AddrPath::Imported | AddrPath::Watched => (None, None),
                };
                AddressMeta {
                    keychain: a.keychain,
                    change,
                    index,
                    script_type: a.script_type.short().into(),
                    compartment: a.compartment,
                    label: a.label.clone(),
                    revealed: a.revealed,
                    revealed_seq: a.revealed_seq,
                    frozen: a.frozen,
                }
            })
            .collect();
        let mut txs: Vec<&WalletTx> = self.txs.values().collect();
        txs.sort_by_key(|t| (t.status.height().unwrap_or(u32::MAX), t.seen, t.txid));
        WalletData {
            version: DATA_VERSION,
            name: self.name.clone(),
            chain: self.chain.name().into(),
            demo: self.demo,
            has_seed: self.has_seed,
            device: self.device.clone(),
            key_devices: self.key_devices.clone(),
            mnemonic: None,
            master: None,
            keychains,
            compartments: self
                .compartments
                .iter()
                .map(|c| CompartmentData {
                    id: c.id,
                    name: c.name.clone(),
                    color: c.color,
                })
                .collect(),
            addresses,
            frozen_coins: self.frozen.iter().map(|o| o.to_string()).collect(),
            coin_compartments: self
                .utxo_compartment
                .iter()
                .map(|(o, c)| (o.to_string(), *c))
                .collect(),
            tx_labels: self
                .tx_labels
                .iter()
                .map(|(t, l)| (t.to_string(), l.clone()))
                .collect(),
            seen_coins: self.seen_utxos.iter().map(|o| o.to_string()).collect(),
            alerts: self
                .alerts
                .iter()
                .map(|a| AlertData {
                    time: a.time,
                    text: a.text.clone(),
                    txid: a.txid.map(|t| t.to_string()),
                })
                .collect(),
            checks: self
                .checks
                .iter()
                .map(|(c, t)| (c.to_string(), *t))
                .collect(),
            dust_threshold: self.dust_threshold.to_sat(),
            gap_limit: self.gap_limit,
            reveal_counter: self.reveal_counter,
            cache: Some(ChainCache {
                backend: backend.into(),
                tip_height: self.tip.0,
                tip_time: self.tip.1,
                txs: B64.encode(encode_txs(txs.into_iter())),
            }),
            vault: None,
            signer: None,
        }
    }

    /// Rebuilds a wallet (public data only). The chain cache is used only if
    /// it came from `backend`; otherwise the wallet starts empty and resyncs.
    /// For a version-1 file, also returns the secrets it contained, to be
    /// moved into a vault.
    pub fn restore(
        d: &WalletData,
        backend: &str,
    ) -> Result<(Wallet, Option<Secrets>), RestoreError> {
        if d.version != DATA_VERSION && d.version != 1 {
            return Err(RestoreError::Version(d.version));
        }
        let chain =
            Chain::parse(&d.chain).ok_or_else(|| corrupt(format!("network {}", d.chain)))?;
        let legacy = match legacy_secrets(d) {
            Some(sd) => Some(Secrets::from_data(&sd).map_err(corrupt)?),
            None => None,
        };
        let mut w = Wallet::empty(&d.name, chain);
        w.demo = d.demo;
        w.has_seed = d.has_seed || d.mnemonic.is_some();
        w.device = d.device.clone();
        w.key_devices = d.key_devices.clone();
        if d.gap_limit > crate::wallet::MAX_GAP_LIMIT {
            return Err(corrupt(format!("gap limit {}", d.gap_limit)));
        }
        w.gap_limit = d.gap_limit.max(1);
        w.dust_threshold = Amount::from_sat(d.dust_threshold);
        w.compartments = d
            .compartments
            .iter()
            .map(|c| Compartment {
                id: c.id,
                name: c.name.clone(),
                color: c.color,
            })
            .collect();
        if w.compartments.is_empty() {
            return Err(corrupt("no compartments"));
        }
        for k in &d.keychains {
            w.add_keychain_data(k, legacy.as_ref())?;
        }
        for (c, t) in &d.checks {
            if let Ok(c) = c.parse() {
                w.set_checked(c, *t);
            }
        }
        // Address metadata, matched by (keychain, path, type).
        let index: HashMap<(u32, Option<bool>, Option<u32>, ScriptType), usize> = w
            .addrs
            .iter()
            .map(|a| {
                let (c, i) = match a.path {
                    AddrPath::Derived { change, index } => (Some(change), Some(index)),
                    AddrPath::Imported | AddrPath::Watched => (None, None),
                };
                ((a.keychain, c, i, a.script_type), a.id)
            })
            .collect();
        for m in &d.addresses {
            let Some(t) = ScriptType::parse(&m.script_type) else {
                continue;
            };
            if let Some(&id) = index.get(&(m.keychain, m.change, m.index, t)) {
                let a = &mut w.addrs[id];
                a.compartment = m.compartment;
                a.label = m.label.clone();
                a.revealed = m.revealed;
                a.revealed_seq = m.revealed_seq;
                a.frozen = m.frozen;
            }
        }
        w.reveal_counter = d.reveal_counter;
        let op = |s: &String| OutPoint::from_str(s).map_err(corrupt);
        w.frozen = d.frozen_coins.iter().map(op).collect::<Result<_, _>>()?;
        w.seen_utxos = d.seen_coins.iter().map(op).collect::<Result<_, _>>()?;
        w.utxo_compartment = d
            .coin_compartments
            .iter()
            .map(|(o, c)| Ok((op(o)?, *c)))
            .collect::<Result<_, RestoreError>>()?;
        w.tx_labels = d
            .tx_labels
            .iter()
            .map(|(t, l)| Ok((Txid::from_str(t).map_err(corrupt)?, l.clone())))
            .collect::<Result<_, RestoreError>>()?;
        w.alerts = d
            .alerts
            .iter()
            .zip(0..)
            .map(|(a, id)| Alert {
                id,
                time: a.time,
                text: a.text.clone(),
                txid: a.txid.as_deref().and_then(|t| Txid::from_str(t).ok()),
            })
            .collect();
        w.next_alert = w.alerts.len() as u64;
        if let Some(c) = &d.cache
            && c.backend == backend
        {
            let bytes = B64.decode(&c.txs).map_err(corrupt)?;
            for t in decode_txs(&bytes)? {
                w.txs.insert(t.txid, t);
            }
            w.tip = (c.tip_height, c.tip_time);
        }
        w.recompute();
        Ok((w, legacy))
    }

    /// This wallet without a single watched address, and without what it knew
    /// only by way of it. Ids of addresses and keychains change. Not the last
    /// thing a wallet has: that one is to be deleted.
    pub fn without_watched(&self, address: &str) -> Result<Wallet, WalletError> {
        const SAME: &str = "same";
        let mut d = self.snapshot(SAME);
        let cache = d.cache.take();
        if !d.drop_watched(address) {
            return Err(WalletError::Key("this address is not watched".into()));
        }
        if d.keychains.is_empty() {
            return Err(WalletError::Key(LAST_WATCHED.into()));
        }
        d.cache = cache;
        let (mut w, _) = Wallet::restore(&d, SAME).map_err(|e| WalletError::Key(e.to_string()))?;
        let ours = |o: &TxOut| w.by_spk.contains_key(&o.script_pubkey);
        let pays = |t: &WalletTx| t.tx.output.iter().any(ours);
        let gone: HashSet<Txid> = w
            .txs
            .values()
            .filter(|t| {
                let spends = t.tx.input.iter().zip(&t.prevouts).any(|(i, p)| {
                    let from = i.previous_output;
                    let parent = w.txs.get(&from.txid);
                    let known = parent.and_then(|t| t.tx.output.get(from.vout as usize));
                    known.or(p.as_ref()).is_some_and(ours)
                });
                !spends && !pays(t)
            })
            .map(|t| t.txid)
            .collect();
        // Coins that were on it.
        let coins: HashSet<OutPoint> = self
            .outputs
            .iter()
            .filter(|(_, (a, _))| self.addrs[*a].address.to_string() == address)
            .map(|(op, _)| *op)
            .collect();
        w.txs.retain(|t, _| !gone.contains(t));
        w.tx_labels.retain(|t, _| !gone.contains(t));
        w.alerts
            .retain(|a| a.txid.is_none_or(|t| !gone.contains(&t)));
        w.frozen.retain(|o| !coins.contains(o));
        w.seen_utxos.retain(|o| !coins.contains(o));
        w.utxo_compartment.retain(|o, _| !coins.contains(o));
        // Whoever follows this wallet sees that it changed.
        w.version = self.version;
        w.recompute();
        Ok(w)
    }

    /// The last change address of each account that a transaction in `cache`
    /// pays, counting only transactions this wallet's own keys signed.
    /// `cache` may come from anyone: those signatures are what cannot be made
    /// up, so it can only make the answer lower, never higher.
    pub fn last_signed_change(&self, cache: &ChainCache) -> HashMap<KeychainId, u32> {
        let mut last = HashMap::new();
        let Some(txs) = B64
            .decode(&cache.txs)
            .ok()
            .and_then(|b| decode_txs(&b).ok())
        else {
            return last;
        };
        // Every change address paid, the highest first.
        let mut paid: Vec<(u32, KeychainId, &WalletTx)> = txs
            .iter()
            .flat_map(|t| t.tx.output.iter().map(move |o| (t, o)))
            .filter_map(|(t, o)| {
                let a = self.addr(self.addr_by_spk(&o.script_pubkey)?.id);
                match a.path {
                    AddrPath::Derived {
                        change: true,
                        index,
                    } => Some((index, a.keychain, t)),
                    _ => None,
                }
            })
            .collect();
        paid.sort_by_key(|(index, ..)| std::cmp::Reverse(*index));
        // Made-up ones must not keep the signer busy.
        let mut tries = 1_000u32;
        for (index, kc, t) in paid {
            if last.contains_key(&kc) {
                continue;
            }
            for (i, p) in t.prevouts.iter().enumerate() {
                let Some(a) = p.as_ref().and_then(|p| self.addr_by_spk(&p.script_pubkey)) else {
                    continue;
                };
                if tries == 0 {
                    return last;
                }
                tries -= 1;
                let (st, pk) = (a.script_type, a.pubkey.as_ref());
                if crate::verify::signs_all(&t.tx, i, st)
                    && crate::verify::verify_input(&self.secp, &t.tx, i, &t.prevouts, st, pk)
                        .is_ok()
                {
                    last.insert(kc, index);
                    break;
                }
            }
        }
        last
    }

    /// Whether change to `spk` goes further past the last change address
    /// used (see [`Self::last_signed_change`]) than a wallet restored from
    /// the seed looks: its number and the last one's.
    pub fn far_change(
        &self,
        spk: &bitcoin::ScriptBuf,
        last: &HashMap<KeychainId, u32>,
    ) -> Option<FarChange> {
        let a = self.addr_by_spk(spk)?;
        let AddrPath::Derived {
            change: true,
            index,
        } = a.path
        else {
            return None;
        };
        let last = last.get(&a.keychain).copied();
        let next = last.map_or(0, |l| l.saturating_add(1));
        (index >= next.saturating_add(crate::wallet::RESTORE_GAP as u32))
            .then_some(FarChange { index, last })
    }

    /// This wallet's transactions with their confirmation heights, so a
    /// demo chain can adopt a reopened wallet's history.
    pub fn transactions(&self) -> impl Iterator<Item = (&Transaction, Option<u32>)> {
        self.txs.values().map(|t| (&t.tx, t.status.height()))
    }

    /// This wallet's transactions with their status, so a chain client
    /// starting on a reopened wallet fetches only what is new.
    /// Those no server has said it has (`server_dropped`) are left out: the
    /// client reports only changes, and must report them when it sees them.
    pub fn known_txs(&self) -> Vec<(Transaction, TxStatus)> {
        self.txs
            .values()
            .filter(|t| !t.server_dropped)
            .map(|t| (t.tx.clone(), t.status))
            .collect()
    }
}

/// Secrets stored by a version-1 file (before the vault existed).
pub fn legacy_secrets(d: &WalletData) -> Option<SecretsData> {
    if d.version != 1 {
        return None;
    }
    Some(SecretsData {
        mnemonic: d.mnemonic.clone(),
        electrum: None,
        master: d.master.clone(),
        old: None,
        imported: d.keychains.iter().filter_map(|k| k.wif.clone()).collect(),
        more: Vec::new(),
    })
}
