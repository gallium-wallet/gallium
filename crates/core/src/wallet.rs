//! Wallet state: keychains, addresses, transactions, UTXOs, compartments.
//!
//! Everything derived (UTXO set, per-transaction summaries, balances) is
//! recomputed from the transactions in `recompute`, so applying events in any
//! order (history arriving out of order, reorgs) always ends in the same state.
//! The GUI reads the precomputed summaries; `version` changes whenever they do.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::secp256k1::rand::RngCore;
use bitcoin::secp256k1::{All, Secp256k1, rand};
use bitcoin::{
    Address, Amount, OutPoint, PrivateKey, PublicKey, ScriptBuf, Transaction, TxOut, Txid,
};

use crate::events::{ChainEvent, TxStatus};
use crate::keys::{AddrPath, Keychain, KeychainId, KeychainKind};
use crate::secrets::Secrets;
use crate::types::{COMPARTMENT_COLORS, Chain, Compartment, CompartmentId, ScriptType};
use crate::watch::WatchItem;

pub type AddrId = usize;

/// The compartment every wallet starts with and unassigned coins fall into.
pub const DEFAULT_COMPARTMENT: CompartmentId = 0;

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("invalid seed words: {0}")]
    Mnemonic(String),
    #[error("invalid private key: {0}")]
    Key(String),
    #[error("{0} cannot be used with an uncompressed key")]
    Uncompressed(&'static str),
    #[error("no master key: this wallet was not created from a seed")]
    NoMaster,
    #[error("key derivation failed: {0}")]
    Derivation(String),
    #[error("this key is already in the wallet")]
    Duplicate,
}

#[derive(Clone, Debug)]
pub struct AddressInfo {
    pub id: AddrId,
    pub keychain: KeychainId,
    pub path: AddrPath,
    pub script_type: ScriptType,
    pub address: Address,
    pub spk: ScriptBuf,
    /// None for watched addresses (no key known).
    pub pubkey: Option<PublicKey>,
    pub compartment: CompartmentId,
    pub label: String,
    /// Shown to the user (handed out as receive/change address or imported).
    pub revealed: bool,
    /// Order in which addresses were handed out (0: never), newest highest.
    pub revealed_seq: u64,
    /// Coins on this address are frozen while the address is.
    pub frozen: bool,
    /// Number of transactions paying to this address.
    pub tx_count: u32,
}

impl AddressInfo {
    /// Nested segwit (single key): the script its P2SH address commits to,
    /// which a PSBT must carry for others to sign.
    pub fn redeem_script(&self) -> Option<ScriptBuf> {
        if self.script_type != ScriptType::P2shP2wpkh {
            return None;
        }
        let key = bitcoin::CompressedPublicKey::try_from(self.pubkey?).ok()?;
        Some(ScriptBuf::new_p2wpkh(&key.wpubkey_hash()))
    }

    pub fn is_change(&self) -> bool {
        matches!(self.path, AddrPath::Derived { change: true, .. })
    }

    /// Sort key for the derivation path: (change, index); imported last.
    pub fn path_key(&self) -> (u32, u32) {
        match self.path {
            AddrPath::Derived { change, index } => (change as u32, index),
            AddrPath::Imported => (2, 0),
            AddrPath::Watched => (3, 0),
        }
    }

    pub fn path_string(&self) -> String {
        match self.path {
            AddrPath::Derived { change, index } => format!("{}/{}", change as u32, index),
            AddrPath::Imported => "imported".into(),
            AddrPath::Watched => "watched".into(),
        }
    }
}

/// How many unused receive addresses in a row other wallets, and a new
/// Gallium wallet of the same seed, look past (BIP44's gap limit).
pub const RESTORE_GAP: usize = 20;

/// The highest gap limit a wallet file may hold (Gallium uses 20).
pub const MAX_GAP_LIMIT: u32 = 1_000;
/// The most addresses derived on one chain (receive or change) of an
/// account or multisig. Both limits are checked when wallet data is
/// restored: the counts come from the file, and every address is derived
/// on open, by the app and by the signer.
pub const MAX_DERIVED: u32 = 1_000_000;

#[derive(Clone, Debug)]
pub struct WalletTx {
    pub txid: Txid,
    pub tx: Transaction,
    /// Outputs spent by each input, taken only from verified parents.
    pub prevouts: Vec<Option<TxOut>>,
    pub status: TxStatus,
    pub seen: u64,
    /// Signed by this wallet. The server cannot remove or replace it.
    pub ours: bool,
    /// No server has this transaction of ours (it is gone, or none said it
    /// got it); kept anyway.
    pub server_dropped: bool,
    /// Loses a conflict (double spend) with another transaction; its effects
    /// are not counted.
    pub conflicted: bool,
    /// The conflict was lost to this transaction of ours (a fee bump or a
    /// cancel; for a child of a replaced one, what replaced its parent):
    /// expected, no alert.
    pub replaced_by: Option<Txid>,
}

/// Something the user must know about: the server sent data that failed
/// verification, or coins moved in a way this wallet did not do.
#[derive(Clone, Debug)]
pub struct Alert {
    /// Counts up within a run; not saved.
    pub(crate) id: u64,
    pub time: u64,
    pub text: String,
    pub txid: Option<Txid>,
}

impl WalletTx {
    pub fn time(&self) -> u64 {
        match self.status {
            TxStatus::Confirmed { time, .. } => time,
            TxStatus::Mempool => self.seen,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub addr: AddrId,
    pub compartment: CompartmentId,
    pub height: Option<u32>,
    pub frozen: bool,
    /// Received from someone else (as opposed to our own change).
    pub external: bool,
    /// Mined: see [`crate::types::mature`].
    pub coinbase: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKind {
    Incoming,
    Outgoing,
    Internal,
}

#[derive(Clone, Debug)]
pub struct TxSummary {
    pub txid: Txid,
    pub height: Option<u32>,
    pub time: u64,
    pub kind: TxKind,
    /// Net change of the wallet balance in sats.
    pub delta: i64,
    pub fee: Option<u64>,
    pub vsize: usize,
    /// Compartments whose coins or addresses this transaction touches.
    pub compartments: Vec<CompartmentId>,
    /// Inputs came from more than one compartment.
    pub mixed: bool,
    pub counterparty: Option<String>,
    pub balance_after: i64,
    pub label: String,
    pub ours: bool,
    pub conflicted: bool,
    /// Replaced by this transaction of ours (see `WalletTx::replaced_by`).
    pub replaced_by: Option<Txid>,
    pub server_dropped: bool,
}

/// What a transaction moved, beyond its [`TxSummary`], as far as it can be
/// told (see [`Wallet::tx_parts`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxParts {
    /// Compartments of our coins it spent, and of what it paid to our
    /// addresses, change aside.
    pub from: Vec<CompartmentId>,
    pub to: Vec<CompartmentId>,
    /// Payments to others; 0 if others paid in too (whose they are cannot
    /// be told then).
    pub recipients: usize,
    /// Paid to our own addresses, change aside.
    pub to_self: u64,
    pub inputs: usize,
    pub outputs: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Balance {
    pub confirmed: u64,
    pub unconfirmed: u64,
    pub frozen: u64,
    /// Coins on watched addresses of a wallet with keys: shown, never
    /// spent, and not part of `total`.
    pub watched: u64,
    pub coins: usize,
}

impl Balance {
    pub fn total(&self) -> u64 {
        self.spendable().saturating_add(self.frozen)
    }
    pub fn spendable(&self) -> u64 {
        self.confirmed.saturating_add(self.unconfirmed)
    }
}

/// Who an input or output belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Mine {
        addr: AddrId,
        compartment: CompartmentId,
        change: bool,
    },
    External,
}

#[derive(Clone, Debug)]
pub struct FlowItem {
    pub address: Option<String>,
    pub amount: Option<u64>,
    pub owner: Owner,
    pub label: String,
}

/// Inputs → outputs of a transaction, as shown in the flow view.
#[derive(Clone, Debug)]
pub struct Flow {
    pub inputs: Vec<FlowItem>,
    pub outputs: Vec<FlowItem>,
    pub fee: Option<u64>,
    pub vsize: f64,
}

pub struct Wallet {
    pub name: String,
    pub chain: Chain,
    /// Demo wallets only ever talk to the simulated chain.
    pub demo: bool,
    /// Created from seed words (they live in the vault, not here).
    pub(crate) has_seed: bool,
    /// The hardware wallet that holds the keys (`"passport"`), if any:
    /// the wallet then has no keys of its own but can still sign. Or the
    /// seed's own key file (`"keyfile:<id>"`, see `types::key_file_id`).
    pub device: Option<String>,
    /// Multisig keys held by hardware wallets: master fingerprint (hex)
    /// → device id (`"trezor"`). They sign there; other keys sign on the
    /// signer (seeds in the file) or elsewhere (Copy PSBT).
    pub key_devices: BTreeMap<String, String>,
    pub(crate) keychains: Vec<Keychain>,
    pub(crate) compartments: Vec<Compartment>,
    pub(crate) addrs: Vec<AddressInfo>,
    pub(crate) by_spk: HashMap<ScriptBuf, AddrId>,
    /// (keychain, change) → address ids by index.
    pub(crate) chains: HashMap<(KeychainId, bool), Vec<AddrId>>,
    pub(crate) txs: HashMap<Txid, WalletTx>,
    pub(crate) frozen: HashSet<OutPoint>,
    pub(crate) reveal_counter: u64,
    pub(crate) utxo_compartment: HashMap<OutPoint, CompartmentId>,
    pub(crate) tx_labels: HashMap<Txid, String>,
    pub(crate) seen_utxos: HashSet<OutPoint>,
    pub(crate) alerts: Vec<Alert>,
    /// The id of the next alert.
    pub(crate) next_alert: u64,
    /// What was checked and when (see `checks`).
    pub(crate) checks: BTreeMap<crate::checks::Check, u64>,
    /// Unsolicited incoming coins below this are frozen automatically.
    pub dust_threshold: Amount,
    pub gap_limit: u32,
    pub(crate) tip: (u32, u64),
    pub(crate) secp: Secp256k1<All>,

    // Derived by `recompute`.
    history: Vec<TxSummary>,
    history_index: HashMap<Txid, usize>,
    pub(crate) utxos: BTreeMap<OutPoint, Utxo>,
    /// Every output we ever received: outpoint → (address, value).
    pub(crate) outputs: HashMap<OutPoint, (AddrId, u64)>,
    balances: HashMap<CompartmentId, Balance>,
    pub(crate) version: u64,
}

impl Wallet {
    pub(crate) fn empty(name: &str, chain: Chain) -> Self {
        Wallet {
            name: name.into(),
            chain,
            demo: false,
            has_seed: false,
            device: None,
            key_devices: BTreeMap::new(),
            keychains: Vec::new(),
            compartments: vec![Compartment {
                id: DEFAULT_COMPARTMENT,
                name: "Default".into(),
                color: COMPARTMENT_COLORS[0],
            }],
            addrs: Vec::new(),
            by_spk: HashMap::new(),
            chains: HashMap::new(),
            txs: HashMap::new(),
            frozen: HashSet::new(),
            reveal_counter: 0,
            utxo_compartment: HashMap::new(),
            tx_labels: HashMap::new(),
            seen_utxos: HashSet::new(),
            alerts: Vec::new(),
            next_alert: 0,
            checks: BTreeMap::new(),
            dust_threshold: Amount::from_sat(1000),
            gap_limit: 20,
            tip: (0, 0),
            secp: Secp256k1::new(),
            history: Vec::new(),
            history_index: HashMap::new(),
            utxos: BTreeMap::new(),
            outputs: HashMap::new(),
            balances: HashMap::new(),
            version: 1,
        }
    }

    /// A wallet from BIP39 words, with one standard account per script type.
    /// Returns the wallet (public data only) and its secrets.
    pub fn from_mnemonic(
        name: &str,
        chain: Chain,
        words: &str,
        passphrase: &str,
        types: &[ScriptType],
    ) -> Result<(Self, Secrets), WalletError> {
        let m = bip39::Mnemonic::parse_normalized(words)
            .map_err(|e| WalletError::Mnemonic(e.to_string()))?;
        let seed = zeroize::Zeroizing::new(m.to_seed_normalized(passphrase));
        let master = crate::secrets::master_key(chain.network(), seed.as_ref())
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        let secrets = Secrets {
            mnemonic: Some(zeroize::Zeroizing::new(m.to_string())),
            electrum: None,
            master: Some(master),
            old: None,
            imported: Vec::new(),
            more: Vec::new(),
        };
        let mut w = Wallet::empty(name, chain);
        w.has_seed = true;
        for &t in types {
            w.add_account(t, 0, &secrets)?;
        }
        w.recompute();
        Ok((w, secrets))
    }

    /// An empty wallet with a seed (kept in [`Secrets`] by the caller):
    /// its accounts are added with [`Wallet::add_account`] or
    /// [`Wallet::add_account_path`].
    pub fn seeded(name: &str, chain: Chain) -> Self {
        let mut w = Wallet::empty(name, chain);
        w.has_seed = true;
        w.recompute();
        w
    }

    /// A fresh random wallet for demo mode: all four script types, a few
    /// compartments and two imported keys (one uncompressed).
    pub fn demo(chain: Chain) -> (Self, Secrets) {
        let mut entropy = zeroize::Zeroizing::new([0u8; 16]);
        rand::thread_rng().fill_bytes(entropy.as_mut());
        let m = bip39::Mnemonic::from_entropy(entropy.as_ref()).expect("16 bytes is valid entropy");
        let words = zeroize::Zeroizing::new(m.to_string());
        let (mut w, mut secrets) = Wallet::from_mnemonic(
            "Demo wallet",
            chain,
            &words,
            "",
            &[
                ScriptType::P2wpkh,
                ScriptType::P2tr,
                ScriptType::P2shP2wpkh,
                ScriptType::P2pkh,
            ],
        )
        .expect("generated mnemonic is valid");
        w.demo = true;
        for name in ["Savings", "Exchange (KYC)", "P2P"] {
            w.add_compartment(name);
        }
        let net = chain.network();
        let k1 = PrivateKey::new(
            bitcoin::secp256k1::SecretKey::new(&mut rand::thread_rng()),
            net,
        );
        let mut k2 = PrivateKey::new(
            bitcoin::secp256k1::SecretKey::new(&mut rand::thread_rng()),
            net,
        );
        k2.compressed = false;
        let secp = w.secp.clone();
        w.import_pubkey(
            k1.public_key(&secp),
            &[ScriptType::P2pkh, ScriptType::P2wpkh],
            DEFAULT_COMPARTMENT,
        )
        .expect("fresh key");
        w.import_pubkey(
            k2.public_key(&secp),
            &[ScriptType::P2pkh],
            DEFAULT_COMPARTMENT,
        )
        .expect("fresh key");
        secrets.add_keys(&[k1, k2]);
        w.recompute();
        (w, secrets)
    }

    // ------------------------------------------------------------ keychains

    /// Adds the standard account m/purpose'/coin'/account' for a script type.
    pub fn add_account(
        &mut self,
        script_type: ScriptType,
        account: u32,
        secrets: &Secrets,
    ) -> Result<KeychainId, WalletError> {
        let path = DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(script_type.purpose()).expect("valid"),
            ChildNumber::from_hardened_idx(self.chain.coin_type()).expect("valid"),
            ChildNumber::from_hardened_idx(account)
                .map_err(|e| WalletError::Derivation(e.to_string()))?,
        ]);
        let name = format!("{} #{}", script_type.label(), account);
        self.add_account_path(&name, path, script_type, secrets)
    }

    /// Adds an account at any derivation path (custom paths). Needs the
    /// master key once, to derive the account's xpub.
    pub fn add_account_path(
        &mut self,
        name: &str,
        path: DerivationPath,
        script_type: ScriptType,
        secrets: &Secrets,
    ) -> Result<KeychainId, WalletError> {
        if script_type.is_multisig() {
            return Err(WalletError::Key("multisig needs all its keys".into()));
        }
        let master = secrets.master.as_ref().ok_or(WalletError::NoMaster)?;
        let account = crate::secrets::derive_key(&self.secp, master, &path)
            .map_err(|e| WalletError::Derivation(e.to_string()))?;
        let xpub = Xpub::from_priv(&self.secp, &account);
        let fp = master.fingerprint(&self.secp);
        Ok(self.add_account_xpub(name, xpub, path, fp, script_type))
    }

    /// Adds an account from its xpub (also how saved wallets are reopened
    /// without secrets).
    pub fn add_account_xpub(
        &mut self,
        name: &str,
        xpub: Xpub,
        path: DerivationPath,
        master_fingerprint: Fingerprint,
        script_type: ScriptType,
    ) -> KeychainId {
        let id = self.keychains.len() as KeychainId;
        self.keychains.push(Keychain {
            id,
            name: name.into(),
            kind: KeychainKind::Account {
                xpub,
                path,
                master_fingerprint,
                script_type,
            },
            derived: [0, 0],
        });
        self.derive_to(id, false, self.gap_limit);
        self.derive_to(id, true, self.gap_limit);
        id
    }

    /// Adds an old Electrum seed's keychain (legacy) from its master
    /// public key: receive and change chains of uncompressed P2PKH
    /// keys, as Electrum 1.x made them.
    pub fn add_electrum_old(&mut self, mpk: crate::electrum::OldMpk) -> KeychainId {
        let id = self.keychains.len() as KeychainId;
        self.keychains.push(Keychain {
            id,
            name: crate::keys::ELECTRUM_OLD_NAME.into(),
            kind: KeychainKind::ElectrumOld { mpk },
            derived: [0, 0],
        });
        self.derive_to(id, false, self.gap_limit);
        self.derive_to(id, true, self.gap_limit);
        id
    }

    /// Imports a WIF private key, watched in the given script types. The key
    /// goes into `secrets` (which the caller saves in the vault).
    pub fn import_wif(
        &mut self,
        wif: &str,
        types: &[ScriptType],
        compartment: CompartmentId,
        secrets: &mut Secrets,
    ) -> Result<KeychainId, WalletError> {
        let key = PrivateKey::from_wif(wif.trim()).map_err(|e| WalletError::Key(e.to_string()))?;
        if key.network != self.chain.network().into() {
            return Err(WalletError::Key(format!(
                "a key for another network than {}",
                self.chain.name()
            )));
        }
        let pk = key.public_key(&self.secp);
        let id = self.import_pubkey(pk, types, compartment)?;
        secrets.add_keys(&[key]);
        self.recompute();
        Ok(id)
    }

    /// Watches an imported key by its public key; the private key stays
    /// with the signer.
    pub fn import_pubkey(
        &mut self,
        pk: PublicKey,
        types: &[ScriptType],
        compartment: CompartmentId,
    ) -> Result<KeychainId, WalletError> {
        if types.iter().any(|t| t.is_multisig()) {
            return Err(WalletError::Key("a single key cannot be multisig".into()));
        }
        if let Some(t) = types
            .iter()
            .find(|t| !pk.compressed && !t.allows_uncompressed())
        {
            return Err(WalletError::Uncompressed(t.label()));
        }
        if self
            .addrs
            .iter()
            .any(|a| a.pubkey == Some(pk) && a.path == AddrPath::Imported)
        {
            return Err(WalletError::Duplicate);
        }
        let id = self.keychains.len() as KeychainId;
        let n = self.keychains.iter().filter(|k| !k.is_account()).count() + 1;
        self.keychains.push(Keychain {
            id,
            name: format!("Imported key #{n}"),
            kind: KeychainKind::Imported {
                pubkey: pk,
                script_types: types.to_vec(),
            },
            derived: [0, 0],
        });
        for &t in types {
            let address = t
                .address(&self.secp, &pk, self.chain.network())
                .expect("checked above");
            self.push_addr(
                id,
                AddrPath::Imported,
                t,
                address,
                Some(pk),
                compartment,
                true,
            );
        }
        Ok(id)
    }

    /// An empty watch-only wallet: no seed, no keys; things to watch are
    /// added with [`Wallet::add_watch`].
    pub fn watch_only(name: &str, chain: Chain) -> Self {
        let mut w = Wallet::empty(name, chain);
        w.recompute();
        w
    }

    /// Watches an account (by its extended public key) or a single
    /// address (in `compartment`). `default_type` is used for plain xpubs,
    /// whose prefix does not say which addresses to derive.
    pub fn add_watch(
        &mut self,
        item: &WatchItem,
        default_type: ScriptType,
        compartment: CompartmentId,
    ) -> Result<KeychainId, WalletError> {
        match item {
            WatchItem::Account {
                xpub,
                script_type,
                origin,
            } => {
                let t = script_type.unwrap_or(default_type);
                if self.keychains.iter().any(|k| {
                    matches!(&k.kind, KeychainKind::Account { xpub: x, script_type: st, .. }
                        if x == xpub && *st == t)
                }) {
                    return Err(WalletError::Duplicate);
                }
                // Without an origin the xpub is its own root: paths in
                // PSBTs are then relative to it.
                let (fp, path) = origin
                    .clone()
                    .unwrap_or_else(|| (xpub.fingerprint(), DerivationPath::master()));
                let name = match &self.device {
                    Some(d) => format!("{} [{fp}] on {}", t.label(), crate::types::device_name(d)),
                    None => format!("{} watch-only [{}]", t.label(), xpub.fingerprint()),
                };
                // Its addresses start in the default compartment, like
                // any account's; they can be moved afterwards.
                let id = self.add_account_xpub(&name, *xpub, path, fp, t);
                self.recompute();
                Ok(id)
            }
            WatchItem::Multisig(p) => self.add_multisig(p.clone()),
            WatchItem::Address(address) => {
                let t = crate::watch::address_script_type(address)
                    .ok_or_else(|| WalletError::Key("unsupported address type".into()))?;
                if self.by_spk.contains_key(&address.script_pubkey()) {
                    return Err(WalletError::Duplicate);
                }
                let id = self.keychains.len() as KeychainId;
                // One may have been removed.
                let name = (1..)
                    .map(|n| format!("Watched address #{n}"))
                    .find(|n| self.keychains.iter().all(|k| k.name != *n))
                    .expect("a free number");
                self.keychains.push(Keychain {
                    id,
                    name,
                    kind: KeychainKind::Watched {
                        address: address.clone(),
                    },
                    derived: [0, 0],
                });
                self.push_addr(
                    id,
                    AddrPath::Watched,
                    t,
                    address.clone(),
                    None,
                    compartment,
                    true,
                );
                self.recompute();
                Ok(id)
            }
        }
    }

    /// Adds a multisig account (its keys stay wherever they are: on the
    /// signer, on devices, with other people).
    pub fn add_multisig(
        &mut self,
        policy: crate::multisig::Policy,
    ) -> Result<KeychainId, WalletError> {
        if policy
            .keys
            .iter()
            .any(|k| k.xpub.network != self.network().into())
        {
            return Err(WalletError::Key("a key is for another network".into()));
        }
        if self
            .keychains
            .iter()
            .any(|k| k.policy().is_some_and(|p| *p == policy))
        {
            return Err(WalletError::Duplicate);
        }
        let id = self.keychains.len() as KeychainId;
        self.keychains.push(Keychain {
            id,
            name: format!("Multisig {}", policy.size()),
            kind: KeychainKind::Multisig(policy),
            derived: [0, 0],
        });
        self.derive_to(id, false, self.gap_limit);
        self.derive_to(id, true, self.gap_limit);
        self.recompute();
        Ok(id)
    }

    /// Whether this wallet can (with its signer or cosigners) spend from
    /// an address: it has its key, or it is multisig.
    pub fn can_spend(&self, addr: AddrId) -> bool {
        let a = &self.addrs[addr];
        a.pubkey.is_some() || self.keychains[a.keychain as usize].is_multisig()
    }

    /// Whether a transaction built here may spend from an address: one
    /// this wallet can sign for, or any address of a wallet with no keys
    /// at all (its transactions are signed elsewhere: Copy PSBT). A wallet
    /// with keys leaves its watched addresses alone, so its own signer is
    /// never handed inputs it cannot sign.
    pub fn can_build(&self, addr: AddrId) -> bool {
        self.can_spend(addr) || self.is_watch_only()
    }

    /// Whether the signer itself holds the single private key of an
    /// address (not a hardware wallet's, not a multisig, not watched), so
    /// it can be exported.
    pub fn can_export_key(&self, addr: AddrId) -> bool {
        let a = &self.addrs[addr];
        a.pubkey.is_some()
            && self.hardware().is_none()
            && !self.keychains[a.keychain as usize].is_multisig()
    }

    /// The private key of one of our addresses, written as Electrum does
    /// (`p2wpkh:WIF`; taproot as `p2tr:` with the untweaked key). None when
    /// the key is not in `secrets`.
    pub fn export_key(
        &self,
        addr: AddrId,
        secrets: &Secrets,
    ) -> Option<zeroize::Zeroizing<String>> {
        if !self.can_export_key(addr) {
            return None;
        }
        let a = &self.addrs[addr];
        let prefix = match a.script_type {
            ScriptType::P2pkh => "p2pkh",
            ScriptType::P2shP2wpkh => "p2wpkh-p2sh",
            ScriptType::P2wpkh => "p2wpkh",
            ScriptType::P2tr => "p2tr",
            ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => return None,
        };
        let mut k = self.keychains[a.keychain as usize].private_key(&self.secp, a.path, secrets)?;
        let ok = Some(k.public_key(&self.secp)) == a.pubkey;
        let wif = zeroize::Zeroizing::new(k.to_wif());
        k.inner.non_secure_erase();
        ok.then(|| zeroize::Zeroizing::new(format!("{prefix}:{}", wif.as_str())))
    }

    /// The accounts of a hardware wallet's wallet, as its device reviews
    /// them (see `device::review_accounts`).
    pub fn device_accounts(&self) -> Vec<crate::device::AccountXpub> {
        self.keychains
            .iter()
            .filter_map(|k| match &k.kind {
                KeychainKind::Account {
                    xpub,
                    path,
                    master_fingerprint,
                    ..
                } => Some(crate::device::AccountXpub {
                    fingerprint: *master_fingerprint,
                    path: path.clone(),
                    xpub: *xpub,
                }),
                _ => None,
            })
            .collect()
    }

    /// The hardware wallet holding the keys, if any (not a key file).
    pub fn hardware(&self) -> Option<&str> {
        self.device
            .as_deref()
            .filter(|d| crate::types::is_hardware(d))
    }

    /// The key file holding the seed (its id), for a wallet whose seed is
    /// in a key file of its own.
    pub fn key_file(&self) -> Option<&str> {
        self.device.as_deref().and_then(crate::types::key_file_id)
    }

    /// A wallet of single private keys (no seed, device or accounts),
    /// or an empty one made for them: the only kind more private keys
    /// can be imported into.
    pub fn is_key_wallet(&self) -> bool {
        !self.has_seed
            && self.device.is_none()
            && self
                .keychains
                .iter()
                .all(|k| matches!(k.kind, KeychainKind::Imported { .. }))
    }

    /// True when nothing in this wallet has a key: it can only watch.
    pub fn is_watch_only(&self) -> bool {
        !self.has_seed
            && self.device.is_none()
            && !self
                .keychains
                .iter()
                .any(|k| matches!(k.kind, KeychainKind::Imported { .. }))
    }

    #[allow(clippy::too_many_arguments)]
    fn push_addr(
        &mut self,
        keychain: KeychainId,
        path: AddrPath,
        script_type: ScriptType,
        address: Address,
        pubkey: Option<PublicKey>,
        compartment: CompartmentId,
        revealed: bool,
    ) -> AddrId {
        let id = self.addrs.len();
        let spk = address.script_pubkey();
        let revealed_seq = if revealed {
            self.reveal_counter += 1;
            self.reveal_counter
        } else {
            0
        };
        self.by_spk.insert(spk.clone(), id);
        self.addrs.push(AddressInfo {
            id,
            keychain,
            path,
            script_type,
            address,
            spk,
            pubkey,
            compartment,
            label: String::new(),
            revealed,
            revealed_seq,
            frozen: false,
            tx_count: 0,
        });
        id
    }

    /// Derives addresses on one chain of an account until `count` exist,
    /// at most `MAX_DERIVED`, so a wallet never saves more than it opens.
    pub(crate) fn derive_to(&mut self, kc: KeychainId, change: bool, count: u32) -> bool {
        let count = count.min(MAX_DERIVED);
        let k = &self.keychains[kc as usize];
        let Some(script_type) = k.script_type() else {
            return false;
        };
        let have = k.derived[change as usize];
        if have >= count {
            return false;
        }
        for index in have..count {
            let path = AddrPath::Derived { change, index };
            let (address, pk) = self.keychains[kc as usize]
                .derive_address(&self.secp, change, index, self.chain.network())
                .expect("account keys derive");
            let id = self.push_addr(
                kc,
                path,
                script_type,
                address,
                pk,
                DEFAULT_COMPARTMENT,
                false,
            );
            self.chains.entry((kc, change)).or_default().push(id);
        }
        self.keychains[kc as usize].derived[change as usize] = count;
        true
    }

    /// Keeps `gap_limit` unused, unrevealed addresses after the last used one
    /// on every chain. Returns whether new addresses were derived.
    fn ensure_lookahead(&mut self) -> bool {
        let mut grew = false;
        for kc in 0..self.keychains.len() as KeychainId {
            for change in [false, true] {
                let Some(ids) = self.chains.get(&(kc, change)) else {
                    continue;
                };
                let last_used = ids
                    .iter()
                    .rposition(|&id| self.addrs[id].revealed || self.addrs[id].tx_count > 0)
                    .map(|i| i as u32 + 1)
                    .unwrap_or(0);
                grew |= self.derive_to(kc, change, last_used.saturating_add(self.gap_limit));
            }
        }
        grew
    }

    /// Derives `n` more addresses on the receive (or `change`) chain of
    /// every account. Returns whether there are new ones.
    pub fn derive_more(&mut self, change: bool, n: u32) -> bool {
        let mut grew = false;
        for kc in 0..self.keychains.len() as KeychainId {
            let have = self.keychains[kc as usize].derived[change as usize];
            if self.chains.contains_key(&(kc, change)) {
                grew |= self.derive_to(kc, change, have.saturating_add(n));
            }
        }
        if grew {
            self.version += 1;
        }
        grew
    }

    /// How many accounts (or multisigs) derive their addresses.
    pub fn derived_accounts(&self) -> usize {
        self.chains.keys().filter(|(_, change)| !change).count()
    }

    /// Whether a chain has an address further than [`RESTORE_GAP`] past its
    /// last used one: a wallet restored from the seed does not look there.
    pub fn beyond_restore(&self, change: bool) -> bool {
        self.chains
            .iter()
            .filter(|((_, c), _)| *c == change)
            .any(|(_, ids)| {
                let used = ids.iter().rposition(|&id| self.addrs[id].tx_count > 0);
                ids.len() > used.map_or(0, |i| i + 1) + RESTORE_GAP
            })
    }

    /// The next fresh address on a chain, without handing it out.
    pub fn peek_fresh(&self, kc: KeychainId, change: bool) -> Option<AddrId> {
        self.chains
            .get(&(kc, change))?
            .iter()
            .copied()
            .find(|&id| !self.addrs[id].revealed && self.addrs[id].tx_count == 0)
    }

    /// The first `n` addresses of a chain, used or not.
    pub fn first_addresses(&self, kc: KeychainId, change: bool, n: usize) -> Vec<String> {
        self.chains
            .get(&(kc, change))
            .into_iter()
            .flatten()
            .take(n)
            .map(|&id| self.addrs[id].address.to_string())
            .collect()
    }

    /// How many receive addresses in a row are unused right before the next
    /// one. From [`RESTORE_GAP`] on, a wallet restored from the seed does
    /// not look that far by itself (BIP44).
    pub fn unused_before_next(&self, kc: KeychainId) -> usize {
        let Some(ids) = self.chains.get(&(kc, false)) else {
            return 0;
        };
        let next = self.peek_fresh(kc, false);
        ids.iter()
            .take_while(|id| Some(**id) != next)
            .fold(0, |n, &id| match self.addrs[id].tx_count {
                0 => n + 1,
                _ => 0,
            })
    }

    /// Hands out the next fresh address on a chain and assigns it to a compartment.
    pub fn reveal(
        &mut self,
        kc: KeychainId,
        change: bool,
        compartment: CompartmentId,
    ) -> Option<AddrId> {
        let id = self.peek_fresh(kc, change)?;
        self.mark_revealed(id, compartment);
        self.ensure_lookahead();
        self.version += 1;
        Some(id)
    }

    pub(crate) fn mark_revealed(&mut self, id: AddrId, compartment: CompartmentId) {
        self.reveal_counter += 1;
        let a = &mut self.addrs[id];
        a.revealed = true;
        a.revealed_seq = self.reveal_counter;
        a.compartment = compartment;
    }

    /// Freezes or unfreezes an address: its coins (present and future) are
    /// not spent while it is frozen.
    pub fn set_address_frozen(&mut self, addr: AddrId, frozen: bool) {
        self.addrs[addr].frozen = frozen;
        for u in self.utxos.values_mut() {
            if u.addr == addr {
                u.frozen = frozen || self.frozen.contains(&u.outpoint);
            }
        }
        self.recompute_balances();
        self.version += 1;
    }

    // ------------------------------------------------------------ compartments

    fn next_compartment(&self) -> CompartmentId {
        self.compartments.iter().map(|c| c.id).max().unwrap_or(0) + 1
    }

    /// The colour a new compartment gets.
    pub fn next_compartment_color(&self) -> [u8; 3] {
        COMPARTMENT_COLORS[self.next_compartment() as usize % COMPARTMENT_COLORS.len()]
    }

    pub fn add_compartment(&mut self, name: &str) -> CompartmentId {
        let id = self.next_compartment();
        let color = self.next_compartment_color();
        self.compartments.push(Compartment {
            id,
            name: name.into(),
            color,
        });
        self.version += 1;
        id
    }

    pub fn rename_compartment(&mut self, id: CompartmentId, name: &str) {
        if let Some(c) = self.compartments.iter_mut().find(|c| c.id == id) {
            c.name = name.into();
            self.version += 1;
        }
    }

    pub fn set_compartment_color(&mut self, id: CompartmentId, color: [u8; 3]) {
        if let Some(c) = self.compartments.iter_mut().find(|c| c.id == id)
            && c.color != color
        {
            c.color = color;
            self.version += 1;
        }
    }

    pub fn compartments(&self) -> &[Compartment] {
        &self.compartments
    }

    pub fn compartment(&self, id: CompartmentId) -> Option<&Compartment> {
        self.compartments.iter().find(|c| c.id == id)
    }

    /// Moves an address (and its coins without their own assignment) to a compartment.
    pub fn set_address_compartment(&mut self, addr: AddrId, c: CompartmentId) {
        self.addrs[addr].compartment = c;
        self.recompute();
    }

    /// Moves several addresses at once (one recompute).
    pub fn set_addresses_compartment(&mut self, addrs: &[AddrId], c: CompartmentId) {
        for a in addrs {
            self.addrs[*a].compartment = c;
        }
        self.recompute();
    }

    /// Moves one coin to a compartment, independently of its address.
    pub fn set_utxo_compartment(&mut self, op: OutPoint, c: CompartmentId) {
        self.utxo_compartment.insert(op, c);
        self.recompute();
    }

    /// Moves several coins at once (one recompute).
    pub fn set_utxos_compartment(&mut self, ops: &[OutPoint], c: CompartmentId) {
        for op in ops {
            self.utxo_compartment.insert(*op, c);
        }
        self.recompute();
    }

    /// Frozen itself, whatever its address is (see [`Utxo::frozen`]).
    pub fn coin_frozen(&self, op: &OutPoint) -> bool {
        self.frozen.contains(op)
    }

    pub fn set_frozen(&mut self, op: OutPoint, frozen: bool) {
        if frozen {
            self.frozen.insert(op);
        } else {
            self.frozen.remove(&op);
        }
        if let Some(u) = self.utxos.get_mut(&op) {
            u.frozen = frozen || self.addrs[u.addr].frozen;
        }
        self.recompute_balances();
        self.version += 1;
    }

    pub fn set_tx_label(&mut self, txid: Txid, label: &str) {
        if label.is_empty() {
            self.tx_labels.remove(&txid);
        } else {
            self.tx_labels.insert(txid, label.into());
        }
        if let Some(&i) = self.history_index.get(&txid) {
            self.history[i].label = label.into();
        }
        self.version += 1;
    }

    pub fn set_address_label(&mut self, addr: AddrId, label: &str) {
        self.addrs[addr].label = label.into();
        self.version += 1;
    }

    // ------------------------------------------------------------ queries

    /// Changes whenever anything the GUI shows changes.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Something of it changed that is to be saved.
    pub(crate) fn touch(&mut self) {
        self.version += 1;
    }

    /// Whether the wallet was created from seed words (shown from the vault).
    pub fn has_seed(&self) -> bool {
        self.has_seed
    }

    pub fn keychains(&self) -> &[Keychain] {
        &self.keychains
    }

    pub fn addresses(&self) -> &[AddressInfo] {
        &self.addrs
    }

    pub fn addr(&self, id: AddrId) -> &AddressInfo {
        &self.addrs[id]
    }

    pub fn addr_by_spk(&self, spk: &ScriptBuf) -> Option<&AddressInfo> {
        self.by_spk.get(spk).map(|&id| &self.addrs[id])
    }

    /// Oldest first.
    pub fn history(&self) -> &[TxSummary] {
        &self.history
    }

    pub fn tx(&self, txid: &Txid) -> Option<&WalletTx> {
        self.txs.get(txid)
    }

    pub fn summary(&self, txid: &Txid) -> Option<&TxSummary> {
        self.history_index.get(txid).map(|&i| &self.history[i])
    }

    /// What a transaction of the history moved. Change is what goes to a
    /// change address, or back to an address it spent from. Compartments are
    /// those the coins are in now.
    pub fn tx_parts(&self, txid: &Txid) -> Option<TxParts> {
        let t = self.txs.get(txid)?;
        let mut p = TxParts {
            inputs: t.tx.input.len(),
            outputs: t.tx.output.len(),
            ..TxParts::default()
        };
        let (mut from, mut to) = (BTreeSet::new(), BTreeSet::new());
        let mut spent_from = BTreeSet::new();
        let mut all_ours = true;
        for (i, inp) in t.tx.input.iter().enumerate() {
            let op = inp.previous_output;
            let addr = match self.outputs.get(&op) {
                Some(&(addr, _)) => Some(addr),
                // Its parent lost a double spend too.
                None => t
                    .prevouts
                    .get(i)
                    .and_then(|o| o.as_ref())
                    .and_then(|o| self.by_spk.get(&o.script_pubkey).copied()),
            };
            match addr {
                Some(addr) => {
                    from.insert(self.coin_compartment(&op, addr));
                    spent_from.insert(addr);
                }
                None => all_ours = false,
            }
        }
        for (vout, o) in t.tx.output.iter().enumerate() {
            match self.by_spk.get(&o.script_pubkey) {
                Some(&addr) if self.addrs[addr].is_change() || spent_from.contains(&addr) => {}
                Some(&addr) => {
                    to.insert(self.coin_compartment(&OutPoint::new(*txid, vout as u32), addr));
                    p.to_self = p.to_self.saturating_add(o.value.to_sat());
                }
                None if all_ours && !o.script_pubkey.is_op_return() => p.recipients += 1,
                None => {}
            }
        }
        p.from = from.into_iter().collect();
        p.to = to.into_iter().collect();
        Some(p)
    }

    /// What each transaction of [`Wallet::history`] changed in the
    /// compartment `c`, and what was in it after; and whether coins of
    /// watched addresses are counted (see [`Wallet::history_has_watched`]).
    /// A coin counts where it is now: moved to another compartment, it was
    /// there from the start.
    pub fn compartment_history(&self, c: CompartmentId) -> (Vec<(i64, i64)>, bool) {
        let here = |op: &OutPoint| {
            self.outputs
                .get(op)
                .filter(|&&(addr, _)| self.coin_compartment(op, addr) == c)
        };
        let mut balance = 0i64;
        let mut watched = false;
        let rows = self
            .history
            .iter()
            .map(|s| {
                let t = &self.txs[&s.txid];
                // One that lost a double spend changed nothing.
                if t.conflicted {
                    return (0, balance);
                }
                let mut delta = 0i64;
                for i in &t.tx.input {
                    if let Some(&(_, v)) = here(&i.previous_output) {
                        delta = delta.saturating_sub_unsigned(v);
                    }
                }
                for vout in 0..t.tx.output.len() {
                    if let Some(&(addr, v)) = here(&OutPoint::new(s.txid, vout as u32)) {
                        delta = delta.saturating_add_unsigned(v);
                        watched |= !self.can_build(addr);
                    }
                }
                balance = balance.saturating_add(delta);
                (delta, balance)
            })
            .collect();
        (rows, watched)
    }

    /// For a transaction that lost a double spend: the one that spent a coin
    /// of it instead. None if it lost only with its parent.
    pub fn spent_instead(&self, txid: &Txid) -> Option<Txid> {
        let t = self.txs.get(txid).filter(|t| t.conflicted)?;
        let coins: HashSet<OutPoint> = t.tx.input.iter().map(|i| i.previous_output).collect();
        self.txs
            .values()
            .find(|o| {
                !o.conflicted
                    && o.tx
                        .input
                        .iter()
                        .any(|i| coins.contains(&i.previous_output))
            })
            .map(|o| o.txid)
    }

    /// Whether the history counts coins that [`Balance::total`] leaves out:
    /// those of watched addresses of a wallet with keys.
    pub fn history_has_watched(&self) -> bool {
        self.addrs
            .iter()
            .enumerate()
            .any(|(id, a)| a.tx_count > 0 && !self.can_build(id))
    }

    pub fn utxos(&self) -> impl Iterator<Item = &Utxo> {
        self.utxos.values()
    }

    pub fn utxo(&self, op: &OutPoint) -> Option<&Utxo> {
        self.utxos.get(op)
    }

    pub fn balance(&self, c: CompartmentId) -> Balance {
        self.balances.get(&c).copied().unwrap_or_default()
    }

    pub fn total_balance(&self) -> Balance {
        self.balances
            .values()
            .fold(Balance::default(), |a, b| Balance {
                confirmed: a.confirmed.saturating_add(b.confirmed),
                unconfirmed: a.unconfirmed.saturating_add(b.unconfirmed),
                frozen: a.frozen.saturating_add(b.frozen),
                watched: a.watched.saturating_add(b.watched),
                coins: a.coins + b.coins,
            })
    }

    /// Time of the newest block the backend reported (unix seconds).
    pub fn tip_time(&self) -> u64 {
        self.tip.1
    }

    pub fn tip(&self) -> u32 {
        self.tip.0
    }

    pub fn confirmations(&self, height: Option<u32>) -> u32 {
        match height {
            Some(h) if self.tip.0 >= h => self.tip.0 - h + 1,
            _ => 0,
        }
    }

    /// Every script the backend must watch.
    pub fn watched_scripts(&self) -> Vec<ScriptBuf> {
        self.addrs.iter().map(|a| a.spk.clone()).collect()
    }

    pub fn network(&self) -> bitcoin::Network {
        self.chain.network()
    }

    /// The compartment a coin of ours belongs to.
    pub(crate) fn coin_compartment(&self, op: &OutPoint, addr: AddrId) -> CompartmentId {
        self.utxo_compartment
            .get(op)
            .copied()
            .unwrap_or(self.addrs[addr].compartment)
    }

    /// The compartment of our coin `op` paying `spk`, if `spk` is ours.
    pub fn compartment_of_coin(&self, op: &OutPoint, spk: &ScriptBuf) -> Option<CompartmentId> {
        let addr = *self.by_spk.get(spk)?;
        Some(self.coin_compartment(op, addr))
    }

    pub(crate) fn owner_of_output(&self, op: &OutPoint, spk: &ScriptBuf) -> Owner {
        match self.by_spk.get(spk) {
            Some(&addr) => Owner::Mine {
                addr,
                compartment: self.coin_compartment(op, addr),
                change: self.addrs[addr].is_change(),
            },
            None => Owner::External,
        }
    }

    /// The flow view of a wallet transaction.
    pub fn flow(&self, txid: &Txid) -> Option<Flow> {
        let wtx = self.txs.get(txid)?;
        let fee = self.summary(txid).and_then(|s| s.fee);
        Some(self.flow_of(&wtx.tx, &wtx.prevouts, fee))
    }

    /// The flow view of any transaction, with the outputs it spends: whose
    /// they are, and where its own go, as this wallet sees it.
    pub fn flow_of(&self, tx: &Transaction, prevouts: &[Option<TxOut>], fee: Option<u64>) -> Flow {
        let txid = tx.compute_txid();
        let net = self.network();
        let addr_str = |spk: &ScriptBuf| Address::from_script(spk, net).ok().map(|a| a.to_string());
        let inputs = tx
            .input
            .iter()
            .zip(prevouts)
            .map(|(i, p)| {
                let (owner, address, amount) = match p {
                    Some(p) => (
                        self.owner_of_output(&i.previous_output, &p.script_pubkey),
                        addr_str(&p.script_pubkey),
                        Some(p.value.to_sat()),
                    ),
                    None => match self.outputs.get(&i.previous_output) {
                        Some(&(addr, v)) => (
                            self.owner_of_output(&i.previous_output, &self.addrs[addr].spk),
                            Some(self.addrs[addr].address.to_string()),
                            Some(v),
                        ),
                        None => (Owner::External, None, None),
                    },
                };
                let label = match owner {
                    Owner::Mine { addr, .. } => self.addrs[addr].label.clone(),
                    Owner::External => String::new(),
                };
                FlowItem {
                    address,
                    amount,
                    owner,
                    label,
                }
            })
            .collect();
        let outputs = tx
            .output
            .iter()
            .enumerate()
            .map(|(vout, o)| {
                let op = OutPoint::new(txid, vout as u32);
                let owner = self.owner_of_output(&op, &o.script_pubkey);
                let label = match owner {
                    Owner::Mine { addr, .. } => self.addrs[addr].label.clone(),
                    Owner::External => String::new(),
                };
                FlowItem {
                    address: addr_str(&o.script_pubkey),
                    amount: Some(o.value.to_sat()),
                    owner,
                    label,
                }
            })
            .collect();
        Flow {
            inputs,
            outputs,
            fee,
            vsize: tx.vsize() as f64,
        }
    }

    /// The wallet's transaction that spent `coin`, if it has one (not one
    /// that lost to another).
    pub fn spender(&self, coin: &OutPoint) -> Option<Txid> {
        self.txs
            .values()
            .find(|t| !t.conflicted && t.tx.input.iter().any(|i| i.previous_output == *coin))
            .map(|t| t.txid)
    }

    // ------------------------------------------------------------ events

    pub fn alerts(&self) -> &[Alert] {
        &self.alerts
    }

    pub(crate) fn alert(&mut self, text: String, txid: Option<Txid>) {
        let time = self.tip.1;
        let id = self.next_alert;
        self.next_alert += 1;
        self.alerts.push(Alert {
            id,
            time,
            text,
            txid,
        });
    }

    /// Whether every output of `txid` to this wallet is below the dust
    /// threshold (frozen by itself when it came from someone else).
    pub(crate) fn only_dust(&self, txid: &Txid) -> bool {
        self.txs.get(txid).is_some_and(|t| {
            (0..t.tx.output.len() as u32)
                .filter_map(|v| self.outputs.get(&OutPoint::new(*txid, v)))
                .all(|&(_, value)| value < self.dust_threshold.to_sat())
        })
    }

    /// Records a transaction this wallet signed, before it is broadcast, so
    /// nothing the server says later can make the wallet forget or replace it.
    pub fn record_own(&mut self, tx: &Transaction, prevouts: &[TxOut], now: u64) {
        let txid = tx.compute_txid();
        // Sent after a failed try that went out: it may be known already,
        // and confirmed.
        let (status, seen) = match self.txs.get(&txid) {
            Some(t) => (t.status, t.seen),
            None => (TxStatus::Mempool, now),
        };
        self.txs.insert(
            txid,
            WalletTx {
                txid,
                tx: tx.clone(),
                prevouts: prevouts.iter().cloned().map(Some).collect(),
                status,
                seen,
                ours: true,
                server_dropped: false,
                conflicted: false,
                replaced_by: None,
            },
        );
        self.recompute();
    }

    /// Records a transaction of ours that a server was given and did not
    /// answer: it may go through, so its coins count as spent. Until a server
    /// says it has it, it is marked like one a server no longer has.
    pub fn record_unsure(&mut self, tx: &Transaction, prevouts: &[TxOut], now: u64) {
        let txid = tx.compute_txid();
        let seen = self.txs.get(&txid).is_some_and(|t| !t.server_dropped);
        self.record_own(tx, prevouts, now);
        if !seen && let Some(t) = self.txs.get_mut(&txid) {
            t.server_dropped = true;
            self.recompute();
        }
    }

    /// Input values of `tx`, from wallet transactions and from those
    /// `parents` whose computed txid matches the input. Returns the values and
    /// how many supplied parents matched nothing (tampered or irrelevant).
    fn prevouts_for(
        &self,
        tx: &Transaction,
        parents: &[Transaction],
    ) -> (Vec<Option<TxOut>>, usize) {
        let verified: HashMap<Txid, &Transaction> =
            parents.iter().map(|p| (p.compute_txid(), p)).collect();
        let wanted: HashSet<Txid> = tx.input.iter().map(|i| i.previous_output.txid).collect();
        let prevouts = tx
            .input
            .iter()
            .map(|i| {
                let op = i.previous_output;
                if let Some(t) = self.txs.get(&op.txid) {
                    return t.tx.output.get(op.vout as usize).cloned();
                }
                let p = verified.get(&op.txid)?;
                p.output.get(op.vout as usize).cloned()
            })
            .collect();
        let unmatched = verified.keys().filter(|t| !wanted.contains(*t)).count();
        (prevouts, unmatched)
    }

    /// Checks every input that spends one of our coins. `Err` names the
    /// first input that is not validly signed by our key, and whether it
    /// spends a watched address (whose script may be one this wallet
    /// cannot check, e.g. a multisig behind P2SH).
    fn check_our_inputs(
        &self,
        tx: &Transaction,
        prevouts: &[Option<TxOut>],
    ) -> Result<(), (String, bool)> {
        for (i, p) in prevouts.iter().enumerate() {
            let Some(p) = p else { continue };
            let Some(&addr) = self.by_spk.get(&p.script_pubkey) else {
                continue;
            };
            let a = &self.addrs[addr];
            crate::verify::verify_input(
                &self.secp,
                tx,
                i,
                prevouts,
                a.script_type,
                a.pubkey.as_ref(),
            )
            .map_err(|e| {
                (
                    format!("input {i} ({}): {e}", a.address),
                    a.pubkey.is_none(),
                )
            })?;
        }
        Ok(())
    }

    /// Applies backend events, verifying everything that can be verified.
    /// Returns whether the watched script set grew (the backend must then be
    /// given the new scripts).
    pub fn apply(&mut self, events: Vec<ChainEvent>) -> bool {
        if events.is_empty() {
            return false;
        }
        for ev in events {
            match ev {
                ChainEvent::Tip { height, time } => self.tip = (height, time),
                ChainEvent::Tx {
                    tx,
                    parents,
                    status,
                    seen,
                } => {
                    let txid = tx.compute_txid();
                    if !crate::types::amounts_valid(&tx) {
                        self.alert(
                            format!(
                                "The server sent an impossible transaction {txid} (amounts above 21 million BTC). It was ignored."
                            ),
                            Some(txid),
                        );
                        continue;
                    }
                    let parents: Vec<Transaction> = parents
                        .into_iter()
                        .filter(crate::types::amounts_valid)
                        .collect();
                    let (prevouts, unmatched) = self.prevouts_for(&tx, &parents);
                    if unmatched > 0 {
                        self.alert(
                            format!(
                                "The server sent {unmatched} parent transaction(s) for {txid} that do not match its inputs. \
                                 They were ignored; input values and the fee stay unknown."
                            ),
                            Some(txid),
                        );
                    }
                    if let Some(existing) = self.txs.get_mut(&txid) {
                        // Same txid: same inputs and outputs. Only the status can change.
                        existing.status = status;
                        existing.server_dropped = false;
                        for (slot, p) in existing.prevouts.iter_mut().zip(prevouts) {
                            if slot.is_none() {
                                *slot = p;
                            }
                        }
                        continue;
                    }
                    // An unconfirmed spend of our coins must be signed by our keys.
                    // (Confirmed ones are covered by the merkle proof, milestone 2.)
                    if status == TxStatus::Mempool
                        && let Err((e, watched)) = self.check_our_inputs(&tx, &prevouts)
                    {
                        if watched {
                            self.alert(
                                format!(
                                    "Unconfirmed transaction {txid} spends a watched address, but its signature \
                                     could not be checked ({e}). It is left out until it confirms."
                                ),
                                Some(txid),
                            );
                            continue;
                        }
                        self.alert(
                            format!(
                                "Rejected unconfirmed transaction {txid} from the server: it claims to spend your coins \
                                 but is not validly signed by your keys ({e})."
                            ),
                            Some(txid),
                        );
                        continue;
                    }
                    self.txs.insert(
                        txid,
                        WalletTx {
                            txid,
                            tx,
                            prevouts,
                            status,
                            seen,
                            ours: false,
                            server_dropped: false,
                            conflicted: false,
                            replaced_by: None,
                        },
                    );
                }
                ChainEvent::Status { txid, status } => {
                    if let Some(t) = self.txs.get_mut(&txid) {
                        t.status = status;
                    }
                }
                ChainEvent::Dropped { txid } => match self.txs.get_mut(&txid) {
                    Some(t) if t.ours => {
                        // A confirmed one the server no longer lists was
                        // reorganised out: it must not keep winning over
                        // what spent its coins instead.
                        t.status = TxStatus::Mempool;
                        // Gone because it lost a conflict: said by the
                        // conflict (an alert only if someone else won).
                        if !t.server_dropped && !t.conflicted {
                            t.server_dropped = true;
                            self.alert(
                                format!(
                                    "The server says your transaction {txid} left the mempool. \
                                     It is kept here; its coins stay reserved until it confirms or you replace it."
                                ),
                                Some(txid),
                            );
                        }
                    }
                    Some(_) => {
                        self.txs.remove(&txid);
                    }
                    None => {}
                },
                ChainEvent::BadProof {
                    txid,
                    height,
                    server,
                } => self.alert(
                    format!(
                        "Server {server} says {txid} confirmed in block {height}, but its proof does not match \
                         the checked block header: the claim is false. The transaction is shown as unconfirmed. \
                         Consider removing this server."
                    ),
                    Some(txid),
                ),
            }
        }
        self.recompute()
    }

    /// Rebuilds UTXOs, summaries and balances from the transactions.
    /// Returns whether new addresses were derived.
    pub fn recompute(&mut self) -> bool {
        let mut grew_any = false;
        loop {
            self.recompute_once();
            // New lookahead addresses may match outputs already in history.
            let grew = self.ensure_lookahead();
            grew_any |= grew;
            if !grew {
                break;
            }
        }
        self.version += 1;
        grew_any
    }

    /// Marks the losers of double spends: confirmed beats unconfirmed, ours
    /// beats someone else's, earlier beats later. Descendants of a loser lose
    /// too. Alerts when coins of ours are spent by a transaction we did not
    /// sign that wins against one we did.
    fn resolve_conflicts(&mut self) {
        let mut ids: Vec<Txid> = self.txs.keys().copied().collect();
        ids.sort_by_key(|id| {
            let t = &self.txs[id];
            // Among our own transactions the newest (a fee bump) wins.
            let age = if t.ours {
                -(t.seen as i128)
            } else {
                t.seen as i128
            };
            (t.status.height().is_none(), !t.ours, age, *id)
        });
        let mut claimed: HashMap<OutPoint, Txid> = HashMap::new();
        let mut lost: HashMap<Txid, Txid> = HashMap::new();
        for id in &ids {
            let t = &self.txs[id];
            if let Some(winner) =
                t.tx.input
                    .iter()
                    .find_map(|i| claimed.get(&i.previous_output))
            {
                lost.insert(*id, *winner);
                continue;
            }
            for i in &t.tx.input {
                claimed.insert(i.previous_output, *id);
            }
        }
        // Children of losers spend outputs that do not exist.
        loop {
            let mut more = Vec::new();
            for (id, t) in &self.txs {
                if !lost.contains_key(id)
                    && let Some(parent) =
                        t.tx.input
                            .iter()
                            .find(|i| lost.contains_key(&i.previous_output.txid))
                {
                    more.push((*id, parent.previous_output.txid));
                }
            }
            if more.is_empty() {
                break;
            }
            lost.extend(more);
        }
        // Who finally won: follows a loser's winner while that lost too
        // (a child of a replaced transaction lost to its parent's loss).
        let root = |mut id: Txid| {
            for _ in 0..=lost.len() {
                match lost.get(&id) {
                    Some(w) => id = *w,
                    None => break,
                }
            }
            id
        };
        let winners: HashMap<Txid, Txid> = lost.iter().map(|(id, w)| (*id, root(*w))).collect();
        let replaced: HashMap<Txid, Txid> = winners
            .iter()
            .filter(|(_, w)| self.txs.get(*w).is_some_and(|t| t.ours))
            .map(|(id, w)| (*id, *w))
            .collect();
        // Alerts older versions raised for our own replacements (or the
        // server's "left the mempool" that followed them) go away.
        self.alerts.retain(|a| {
            let ours = a.txid.is_some_and(|t| replaced.contains_key(&t));
            // One that lost to someone else's is told as double-spent.
            let lost = a.txid.is_some_and(|t| winners.contains_key(&t));
            !(ours && a.text.contains(" was replaced by ")
                || lost && a.text.contains(" left the mempool"))
        });
        let mut new_alerts = Vec::new();
        for (id, t) in self.txs.iter_mut() {
            let was = t.conflicted;
            t.conflicted = lost.contains_key(id);
            t.replaced_by = replaced.get(id).copied();
            // Replaced by our own bump or cancel: what the user asked for.
            if t.conflicted && !was && t.ours && t.replaced_by.is_none() {
                new_alerts.push((*id, winners[id]));
            }
        }
        for (ours, winner) in new_alerts {
            let theirs = self.txs.get(&winner).is_some_and(|w| !w.ours);
            self.alert(
                if theirs {
                    format!(
                        "Your transaction {ours} was double-spent by {winner}, which this wallet did not create. \
                         It is validly signed by your keys: is this seed used in another wallet?"
                    )
                } else {
                    format!("Your transaction {ours} was replaced by {winner}.")
                },
                Some(ours),
            );
        }
    }

    fn recompute_once(&mut self) {
        self.resolve_conflicts();
        // Order: confirmed by height, then mempool; ties by first-seen time.
        // Transactions that lost a double spend are listed but not counted.
        let mut order: Vec<&WalletTx> = self.txs.values().collect();
        order.sort_by(|a, b| tx_order(&self.txs, a, b));

        self.outputs.clear();
        for a in &mut self.addrs {
            a.tx_count = 0;
        }
        for t in order.iter().filter(|t| !t.conflicted) {
            let mut paid: BTreeSet<AddrId> = BTreeSet::new();
            for (vout, o) in t.tx.output.iter().enumerate() {
                if let Some(&addr) = self.by_spk.get(&o.script_pubkey) {
                    self.outputs
                        .insert(OutPoint::new(t.txid, vout as u32), (addr, o.value.to_sat()));
                    paid.insert(addr);
                }
            }
            for addr in paid {
                self.addrs[addr].tx_count += 1;
            }
        }

        let mut spent: HashSet<OutPoint> = HashSet::new();
        let mut history = Vec::with_capacity(order.len());
        let mut balance: i64 = 0;
        for t in &order {
            let mut my_in = 0u64;
            let mut in_comps: BTreeSet<CompartmentId> = BTreeSet::new();
            let mut all_prevouts = true;
            let mut in_total = 0u64;
            for (i, inp) in t.tx.input.iter().enumerate() {
                let op = inp.previous_output;
                if let Some(&(addr, v)) = self.outputs.get(&op) {
                    if !t.conflicted {
                        spent.insert(op);
                    }
                    // Each amount is checked, but many inputs could still
                    // add up past u64: saturate.
                    my_in = my_in.saturating_add(v);
                    in_total = in_total.saturating_add(v);
                    in_comps.insert(self.coin_compartment(&op, addr));
                } else if let Some(Some(p)) = t.prevouts.get(i) {
                    in_total = in_total.saturating_add(p.value.to_sat());
                } else {
                    all_prevouts = false;
                }
            }
            let mut my_out = 0u64;
            let mut out_comps: BTreeSet<CompartmentId> = BTreeSet::new();
            let mut first_mine = None;
            let mut first_external = None;
            let mut out_total = 0u64;
            for (vout, o) in t.tx.output.iter().enumerate() {
                out_total += o.value.to_sat();
                if let Some(&addr) = self.by_spk.get(&o.script_pubkey) {
                    my_out += o.value.to_sat();
                    out_comps
                        .insert(self.coin_compartment(&OutPoint::new(t.txid, vout as u32), addr));
                    first_mine.get_or_insert(addr);
                } else if first_external.is_none() {
                    first_external = Some(&o.script_pubkey);
                }
            }
            let kind = if my_in == 0 {
                TxKind::Incoming
            } else if first_external.is_none() {
                TxKind::Internal
            } else {
                TxKind::Outgoing
            };
            let delta = (my_out as i64).saturating_sub(my_in.min(i64::MAX as u64) as i64);
            if !t.conflicted {
                balance = balance.saturating_add(delta);
            }
            let counterparty = match kind {
                TxKind::Outgoing => first_external
                    .and_then(|s| Address::from_script(s, self.chain.network()).ok())
                    .map(|a| a.to_string()),
                _ => first_mine.map(|a| self.addrs[a].address.to_string()),
            };
            let mixed = in_comps.len() > 1;
            let mut compartments: Vec<_> = in_comps.union(&out_comps).copied().collect();
            compartments.dedup();
            history.push(TxSummary {
                txid: t.txid,
                height: t.status.height(),
                time: t.time(),
                kind,
                delta,
                fee: all_prevouts.then(|| in_total.saturating_sub(out_total)),
                vsize: t.tx.vsize(),
                compartments,
                mixed,
                counterparty,
                balance_after: balance,
                label: self.tx_labels.get(&t.txid).cloned().unwrap_or_default(),
                ours: t.ours,
                conflicted: t.conflicted,
                replaced_by: t.replaced_by,
                server_dropped: t.server_dropped,
            });
        }

        // UTXOs: every output of ours not spent by a wallet transaction.
        let mut utxos = BTreeMap::new();
        for (op, &(addr, value)) in &self.outputs {
            if spent.contains(op) {
                continue;
            }
            let t = &self.txs[&op.txid];
            let external = !t
                .tx
                .input
                .iter()
                .any(|i| self.outputs.contains_key(&i.previous_output));
            // Unsolicited dust is frozen once, when first seen; the user may unfreeze it.
            if self.seen_utxos.insert(*op) && external && value < self.dust_threshold.to_sat() {
                self.frozen.insert(*op);
            }
            utxos.insert(
                *op,
                Utxo {
                    outpoint: *op,
                    txout: t.tx.output[op.vout as usize].clone(),
                    addr,
                    compartment: self.coin_compartment(op, addr),
                    height: t.status.height(),
                    frozen: self.frozen.contains(op) || self.addrs[addr].frozen,
                    external,
                    coinbase: t.tx.is_coinbase(),
                },
            );
        }

        self.history_index = history
            .iter()
            .enumerate()
            .map(|(i, s)| (s.txid, i))
            .collect();
        self.history = history;
        self.utxos = utxos;
        self.recompute_balances();
    }

    fn recompute_balances(&mut self) {
        let mut b: HashMap<CompartmentId, Balance> = HashMap::new();
        for u in self.utxos.values() {
            let e = b.entry(u.compartment).or_default();
            let v = u.txout.value.to_sat();
            e.coins += 1;
            let slot = if !self.can_build(u.addr) {
                &mut e.watched
            } else if u.frozen {
                &mut e.frozen
            } else if u.height.is_some() && crate::types::mature(u.coinbase, u.height, self.tip.0) {
                &mut e.confirmed
            } else {
                &mut e.unconfirmed
            };
            *slot = slot.saturating_add(v);
        }
        self.balances = b;
    }

    /// Demo support: hands out `per_compartment` receive and change addresses
    /// for every compartment, spread over the HD accounts, and returns their
    /// scripts as (script, compartment, is_change).
    pub fn demo_addresses(
        &mut self,
        per_compartment: usize,
    ) -> Vec<(ScriptBuf, CompartmentId, bool)> {
        let accounts: Vec<KeychainId> = self
            .keychains
            .iter()
            .filter(|k| k.is_account())
            .map(|k| k.id)
            .collect();
        let comps: Vec<CompartmentId> = self.compartments.iter().map(|c| c.id).collect();
        let mut out = Vec::new();
        for (ci, &c) in comps.iter().enumerate() {
            for i in 0..per_compartment {
                let kc = accounts[(ci + i) % accounts.len()];
                for change in [false, true] {
                    if let Some(id) = self.reveal(kc, change, c) {
                        out.push((self.addrs[id].spk.clone(), c, change));
                    }
                }
            }
        }
        out
    }
}

/// Confirmed by height, then mempool; ties by first-seen time. A
/// transaction replaced by one of ours (fee bump, cancel) never confirms:
/// it goes right before what replaced it, not among the newest forever.
fn tx_order(txs: &HashMap<Txid, WalletTx>, a: &WalletTx, b: &WalletTx) -> Ordering {
    let key = |t: &WalletTx| {
        // Follow the replacements (a few at most) to the one that stands.
        let (mut cur, mut depth) = (t, 0u8);
        while let Some(next) = cur.replaced_by.and_then(|id| txs.get(&id))
            && depth < 8
        {
            cur = next;
            depth += 1;
        }
        let place = match cur.status {
            TxStatus::Confirmed { height, .. } => (0u8, height, cur.seen),
            TxStatus::Mempool => (1u8, 0, cur.seen),
        };
        // Replaced ones before their replacement.
        (place, std::cmp::Reverse(depth))
    };
    key(a)
        .cmp(&key(b))
        .then(a.seen.cmp(&b.seen))
        .then(a.txid.cmp(&b.txid))
}
