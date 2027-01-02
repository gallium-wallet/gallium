//! The signer's wallets: files, keys, and what the main app may change.
//! No UI here. Functions marked *slow* derive keys with Argon2: run them
//! off the UI thread.
//!
//! The main app only ever sees a wallet's public data. When it saves, the
//! signer checks that the data names the same keys (accounts by xpub,
//! imported keys by public key, an old Electrum seed by its master public
//! key) as the file, plus keys the signer itself
//! added in this session. So a compromised main app cannot slip its own
//! xpub into a wallet; the vault is always the signer's own.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bitcoin::bip32::Fingerprint;
use gallium_core::persist::{DATA_VERSION, KeychainData, WalletData, legacy_secrets};
use gallium_core::policy::SignerRecord;
use gallium_core::secrets::{Secrets, derive_key, master_key};
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::Wallet;
use gallium_core::watch::WatchItem;
use gallium_pipe::{WalletFile, WalletId};
use gallium_store::{KdfParams, Key32};

use crate::vault::Vault;

/// Chain-cache tag for wallets restored inside the signer; the signer
/// never restores a cache (server data stays out of its parsers).
const NO_CACHE: &str = "signer";

pub const MAX_NAME: usize = 64;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Wallet names: 1 to 64 characters, no control characters.
pub fn check_name(name: &str) -> Result<(), String> {
    let n = name.chars().count();
    if n == 0 || n > MAX_NAME || name.chars().any(char::is_control) || name.trim() != name {
        return Err("invalid wallet name".into());
    }
    Ok(())
}

/// What makes a keychain's keys: changing any of it changes the addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyId {
    Account {
        path: String,
        xpub: String,
        fingerprint: String,
        script_type: String,
    },
    Imported {
        pubkey: String,
    },
    Address {
        address: String,
    },
    Multisig {
        script_type: String,
        threshold: u32,
        keys: Vec<String>,
    },
    /// An old Electrum seed (legacy): its master public key.
    ElectrumOld {
        mpk: String,
    },
}

fn key_id(k: &KeychainData) -> Result<KeyId, String> {
    let s = |v: &Option<String>| {
        v.clone()
            .ok_or_else(|| format!("keychain {}: incomplete", k.name))
    };
    match k.kind.as_str() {
        "account" => Ok(KeyId::Account {
            path: s(&k.path)?,
            xpub: s(&k.xpub)?,
            fingerprint: s(&k.fingerprint)?,
            script_type: s(&k.script_type)?,
        }),
        "imported" => Ok(KeyId::Imported {
            pubkey: s(&k.pubkey)?,
        }),
        "address" => Ok(KeyId::Address {
            address: s(&k.address)?,
        }),
        "multisig" => Ok(KeyId::Multisig {
            script_type: s(&k.script_type)?,
            threshold: k
                .threshold
                .ok_or_else(|| format!("keychain {}: incomplete", k.name))?,
            keys: k.keys.clone(),
        }),
        "electrum_old" => Ok(KeyId::ElectrumOld { mpk: s(&k.pubkey)? }),
        other => Err(format!("unknown keychain kind {other}")),
    }
}

pub fn key_ids(d: &WalletData) -> Result<Vec<KeyId>, String> {
    d.keychains.iter().map(key_id).collect()
}

pub struct OpenWallet {
    pub file: String,
    pub path: PathBuf,
    /// File key, if encrypted (wiped on drop).
    pub key: Option<Key32>,
    pub vault: Vault,
    /// Public data as last saved: no vault; the chain cache as received.
    public: WalletData,
    /// Keys in the file, in order.
    file_keys: Vec<KeyId>,
    /// Keys the main app may list: those in the file plus those the
    /// signer added in this session.
    allowed: Vec<KeyId>,
    /// Policy and approval log: the signer's alone.
    record: SignerRecord,
    /// Key files of this wallet unlocked this session (by id), kept like
    /// the vault's secrets; forgotten when the wallet is locked.
    pub key_files: BTreeMap<String, gallium_store::SessionVault>,
}

impl OpenWallet {
    fn new(
        file: String,
        path: PathBuf,
        key: Option<Key32>,
        vault: Vault,
        mut public: WalletData,
    ) -> Result<OpenWallet, String> {
        let file_keys = key_ids(&public)?;
        let record = public.signer.take().unwrap_or_default();
        Ok(OpenWallet {
            file,
            path,
            key,
            vault,
            allowed: file_keys.clone(),
            file_keys,
            public,
            record,
            key_files: BTreeMap::new(),
        })
    }

    pub fn name(&self) -> &str {
        &self.public.name
    }

    pub fn encrypted(&self) -> bool {
        self.key.is_some()
    }

    pub fn network(&self) -> bitcoin::Network {
        Chain::parse(&self.public.chain)
            .unwrap_or(Chain::Mainnet)
            .network()
    }

    /// The public data, as sent to the main app.
    pub fn public(&self) -> &WalletData {
        &self.public
    }

    /// Accepts new public data from the main app after checking it (see
    /// the module docs).
    pub fn update(&mut self, d: WalletData) -> Result<(), String> {
        if d.version != DATA_VERSION {
            return Err(format!("data version {} (want {DATA_VERSION})", d.version));
        }
        if d.vault.is_some()
            || d.mnemonic.is_some()
            || d.master.is_some()
            || d.keychains.iter().any(|k| k.wif.is_some())
        {
            return Err("secrets are kept by the signer, not sent to it".into());
        }
        if d.signer.is_some() {
            return Err("the signer's policy and log are kept by the signer".into());
        }
        if d.name != self.public.name
            || d.chain != self.public.chain
            || d.demo != self.public.demo
            || d.has_seed != self.public.has_seed
            || d.device != self.public.device
            || d.key_devices != self.public.key_devices
        {
            return Err("name, network and kind of a wallet cannot change".into());
        }
        let keys = key_ids(&d)?;
        if !keys.starts_with(&self.file_keys) {
            return Err("the wallet's keys cannot be changed or removed".into());
        }
        if let Some(k) = keys
            .iter()
            .find(|k| !self.allowed.contains(k) && !self.in_vault(k))
        {
            // The app's text: cut by characters, as bytes could split one.
            let short = |s: &str| s.chars().take(12).collect::<String>();
            let what = match k {
                KeyId::Account { xpub, .. } => format!("account {}…", short(xpub)),
                KeyId::Imported { pubkey } => format!("key {}…", short(pubkey)),
                KeyId::Address { address } => format!("address {address}"),
                KeyId::Multisig { .. } => "multisig".to_string(),
                KeyId::ElectrumOld { mpk } => format!("old Electrum seed {}…", short(mpk)),
            };
            return Err(format!("the signer does not know {what}: not saved"));
        }
        // What an address of the wallet is (see `Device::review`) cannot be
        // taken back: coins sent there would not be found again.
        if d.keychains
            .iter()
            .zip(&self.public.keychains)
            .any(|(new, old)| new.derived.iter().zip(&old.derived).any(|(n, o)| n < o))
        {
            return Err("the wallet's addresses cannot be removed".into());
        }
        self.file_keys = keys;
        self.public = d;
        Ok(())
    }

    /// An imported key whose private key is in the vault: the signer added
    /// it (files written before the key list was saved with the vault
    /// can lack it).
    fn in_vault(&self, k: &KeyId) -> bool {
        let KeyId::Imported { pubkey } = k else {
            return false;
        };
        let Some(Ok(secrets)) = self.vault.unlocked() else {
            return false;
        };
        let secp = bitcoin::secp256k1::Secp256k1::new();
        secrets
            .imported
            .iter()
            .any(|p| p.public_key(&secp).to_string() == *pubkey)
    }

    /// The whole file: public data plus the vault.
    pub fn file_data(&self) -> Result<WalletData, String> {
        let mut d = self.public.clone();
        d.vault = Some(self.vault.file_data()?);
        d.signer = Some(self.record.clone());
        Ok(d)
    }

    /// The wallet rebuilt from its public data, without the chain cache.
    pub fn wallet(&self) -> Result<Wallet, String> {
        let mut d = self.public.clone();
        d.cache = None;
        // Keys added since the last save are not in `public` yet.
        Wallet::restore(&d, NO_CACHE).map(|(w, _)| w).map_err(err)
    }

    /// The last change address each account used, by the transactions in the
    /// app's saves that the wallet's own keys signed.
    pub fn last_signed_change(
        &self,
        w: &Wallet,
    ) -> std::collections::HashMap<gallium_core::keys::KeychainId, u32> {
        let cache = self.public.cache.as_ref();
        cache.map(|c| w.last_signed_change(c)).unwrap_or_default()
    }

    /// Keys the signer just added (accounts, imported keys).
    pub fn allow(&mut self, ids: impl IntoIterator<Item = KeyId>) {
        self.allowed.extend(ids);
    }

    /// Whether `address` is watched by itself and can be removed.
    pub fn can_unwatch(&self, address: &str) -> Result<(), String> {
        let id = KeyId::Address {
            address: address.into(),
        };
        if !self.allowed.contains(&id) {
            return Err("this address is not watched".into());
        }
        Ok(())
    }

    /// Takes a watched address out: the app may not list it again. It has no
    /// key, so nothing that can be spent is lost.
    pub fn unwatch(&mut self, address: &str) -> Result<(), String> {
        self.can_unwatch(address)?;
        let id = KeyId::Address {
            address: address.into(),
        };
        // Not in the file yet if it was added just now.
        self.public.drop_watched(address);
        self.file_keys.retain(|k| *k != id);
        self.allowed.retain(|k| *k != id);
        Ok(())
    }

    /// The vault's secrets plus those of the unlocked key files.
    pub fn secrets(&self) -> Option<Result<Secrets, String>> {
        let mut s = match self.vault.unlocked()? {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        for kf in self.key_files.values() {
            match kf.unlock() {
                Ok(k) => s.absorb(k),
                Err(e) => return Some(Err(err(e))),
            }
        }
        Some(Ok(s))
    }

    /// The secrets of one unlocked key file of this wallet.
    pub fn key_file_secrets(&self, id: &str) -> Option<Result<Secrets, String>> {
        self.key_files.get(id).map(|v| v.unlock().map_err(err))
    }

    /// Keeps a key file's secrets unlocked for this session.
    pub fn keep_key_file(&mut self, id: &str, s: &Secrets) -> Result<(), String> {
        let v = gallium_store::SessionVault::new(&s.to_data(self.network())).map_err(err)?;
        self.key_files.insert(id.to_string(), v);
        Ok(())
    }

    /// Locks the vault and forgets the unlocked key files.
    pub fn lock(&mut self) {
        self.vault.lock();
        self.key_files.clear();
    }

    pub fn record(&self) -> &SignerRecord {
        &self.record
    }

    pub fn record_mut(&mut self) -> &mut SignerRecord {
        &mut self.record
    }
}

/// The open wallets and the folder they live in.
pub struct Wallets {
    dir: PathBuf,
    kdf: KdfParams,
    open: BTreeMap<WalletId, OpenWallet>,
    next: WalletId,
}

impl Wallets {
    pub fn new(dir: PathBuf, kdf: KdfParams) -> Wallets {
        Wallets {
            dir,
            kdf,
            open: BTreeMap::new(),
            next: 1,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn kdf(&self) -> KdfParams {
        self.kdf
    }

    /// Where key files are looked for: the signer's own folder, then a
    /// `Gallium Keys` folder on each mounted drive.
    pub fn key_dirs(&self) -> Vec<PathBuf> {
        let mut v = vec![keys_dir(&self.dir)];
        v.extend(gallium_store::drive_key_dirs());
        v
    }

    pub fn list(&self) -> Vec<WalletFile> {
        gallium_store::list(&self.dir)
            .into_iter()
            .filter_map(|(p, h, t)| {
                Some(WalletFile {
                    file: p.file_name()?.to_str()?.to_string(),
                    name: h.name,
                    network: h.network,
                    demo: h.demo,
                    encrypted: h.encryption.is_some(),
                    modified: t
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                })
            })
            .collect()
    }

    /// The path of an existing wallet file named `file`, and its header.
    pub fn find(&self, file: &str) -> Result<(PathBuf, gallium_store::Header), String> {
        if !gallium_store::is_file_name(file) {
            return Err("not a wallet file name".into());
        }
        let path = self.dir.join(file);
        let h = gallium_store::peek(&path).map_err(err)?;
        Ok((path, h))
    }

    pub fn is_open(&self, file: &str) -> bool {
        self.open.values().any(|w| w.file == file)
    }

    pub fn insert(&mut self, w: OpenWallet) -> WalletId {
        let id = self.next;
        self.next += 1;
        self.open.insert(id, w);
        id
    }

    pub fn get(&self, id: WalletId) -> Result<&OpenWallet, String> {
        self.open
            .get(&id)
            .ok_or_else(|| "no such open wallet".into())
    }

    pub fn get_mut(&mut self, id: WalletId) -> Result<&mut OpenWallet, String> {
        self.open
            .get_mut(&id)
            .ok_or_else(|| "no such open wallet".into())
    }

    /// Closes a wallet. The master fingerprints of its keys on hardware
    /// wallets that no wallet still open uses.
    pub fn close(&mut self, id: WalletId) -> Result<Vec<Fingerprint>, String> {
        let w = self.open.remove(&id).ok_or("no such open wallet")?;
        let mut gone = device_wallets(&w);
        for other in self.open.values() {
            let used = device_wallets(other);
            gone.retain(|f| !used.contains(f));
        }
        Ok(gone)
    }

    /// The open wallets, in the order they were opened.
    pub fn ids(&self) -> Vec<WalletId> {
        self.open.keys().copied().collect()
    }

    /// Names of the open wallets, in the order they were opened.
    pub fn names(&self) -> Vec<String> {
        self.open.values().map(|w| w.name().to_string()).collect()
    }
}

/// *Slow*: a new demo wallet with a random seed, written to a new file in
/// `dir`. With a password, encrypted (file and vault); its keys stay
/// unlocked for this session.
pub fn create(
    dir: &Path,
    kdf: KdfParams,
    name: &str,
    dust: u64,
    password: Option<&str>,
) -> Result<OpenWallet, String> {
    check_name(name)?;
    let (mut w, secrets) = Wallet::demo(Chain::Mainnet);
    w.name = name.into();
    w.dust_threshold = bitcoin::Amount::from_sat(dust);
    let key = password
        .map(|pw| Key32::new(pw, kdf).map_err(err))
        .transpose()?;
    let vault = Vault::for_new(&secrets, w.network(), password, true, kdf)?;
    let file = gallium_store::new_file_name(name).map_err(err)?;
    let path = dir.join(&file);
    let public = w.snapshot(NO_CACHE);
    let ow = OpenWallet::new(file, path, key, vault, public)?;
    gallium_store::save(&ow.path, &ow.file_data()?, ow.key.as_ref()).map_err(err)?;
    Ok(ow)
}

/// *Slow* with a password: a new watch-only wallet on `chain` watching
/// `items` (plain xpubs as `default_type`), written to a new file in `dir`.
/// It has no keys; with a password its file is encrypted all the same.
#[allow(clippy::too_many_arguments)]
pub fn create_watch_only(
    dir: &Path,
    kdf: KdfParams,
    name: &str,
    chain: Chain,
    items: &[WatchItem],
    default_type: ScriptType,
    dust: u64,
    password: Option<&str>,
) -> Result<OpenWallet, String> {
    check_name(name)?;
    let mut w = watch_only_wallet(name, chain, items, default_type)?;
    w.dust_threshold = bitcoin::Amount::from_sat(dust);
    let secrets = Secrets::empty();
    let key = password
        .map(|pw| Key32::new(pw, kdf).map_err(err))
        .transpose()?;
    let vault = Vault::for_new(&secrets, w.network(), password, true, kdf)?;
    let file = gallium_store::new_file_name(name).map_err(err)?;
    let path = dir.join(&file);
    let public = w.snapshot(NO_CACHE);
    let ow = OpenWallet::new(file, path, key, vault, public)?;
    gallium_store::save(&ow.path, &ow.file_data()?, ow.key.as_ref()).map_err(err)?;
    Ok(ow)
}

/// Secrets the wizard holds between steps, encrypted in memory like an
/// open wallet's ([`gallium_store::SessionVault`]).
pub struct Sealed(Option<gallium_store::SessionVault>);

impl Sealed {
    pub fn none() -> Sealed {
        Sealed(None)
    }

    pub fn new(s: &Secrets, network: bitcoin::Network) -> Result<Sealed, String> {
        if !s.has_seed() && s.more.is_empty() && s.imported.is_empty() {
            return Ok(Sealed::none());
        }
        gallium_store::SessionVault::new(&s.to_data(network))
            .map(|v| Sealed(Some(v)))
            .map_err(err)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// The secrets, for one operation; dropped (wiped) right after.
    pub fn open(&self) -> Result<Secrets, String> {
        match &self.0 {
            Some(v) => v.unlock().map_err(err),
            None => Ok(Secrets::empty()),
        }
    }

    /// The same in the form a file is written from.
    pub fn data(&self) -> Result<gallium_core::secrets::SecretsData, String> {
        match &self.0 {
            Some(v) => v.data().map_err(err),
            None => Ok(Default::default()),
        }
    }
}

/// The master fingerprints of a wallet's keys on hardware wallets.
fn device_wallets(w: &OpenWallet) -> Vec<Fingerprint> {
    let Ok(w) = w.wallet() else { return Vec::new() };
    let mut all: Vec<Fingerprint> = w
        .key_devices
        .keys()
        .filter_map(|f| Fingerprint::from_str(f).ok())
        .collect();
    if w.hardware().is_some() {
        all.extend(w.device_accounts().iter().map(|a| a.fingerprint));
    }
    all
}

/// A seed kept between entering (or making) it and creating its wallet.
pub struct HeldSeed {
    sealed: Sealed,
    /// The words are an Electrum seed of this type.
    pub seed_type: Option<gallium_core::electrum::SeedType>,
    pub chain: Chain,
    pub fingerprint: String,
    pub passphrase: bool,
    /// Accounts read from a hardware wallet (then there are no secrets).
    pub device: Option<HeldDevice>,
    /// Read from this key file (its id): a wallet made from it signs with
    /// that file, and the seed is not copied into the wallet file.
    pub key_file: Option<String>,
    /// The seed of this open wallet, for a multisig only.
    pub wallet: Option<gallium_pipe::WalletId>,
}

/// A hardware wallet's accounts, as its export gave them.
pub struct HeldDevice {
    /// `"passport"` (see `gallium_core::types::DEVICES`).
    pub id: String,
    pub accounts: Vec<gallium_core::device::Account>,
    /// Read from an emulator (the Ledger emulator in demo mode): its
    /// wallet is a demo wallet, never a real one.
    pub emulator: bool,
    /// Read from the device's export files, which the app gave: nothing
    /// shows they are the device's but comparing its addresses.
    pub from_file: bool,
}

impl HeldSeed {
    /// *Slow* (PBKDF2): the seed of `m` with `passphrase` on `chain`.
    pub fn new(m: &bip39::Mnemonic, passphrase: &str, chain: Chain) -> Result<HeldSeed, String> {
        let seed = zeroize::Zeroizing::new(m.to_seed(passphrase));
        let master = master_key(chain.network(), &seed[..]).map_err(err)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let fingerprint = master.fingerprint(&secp).to_string();
        let secrets = Secrets {
            mnemonic: Some(zeroize::Zeroizing::new(m.to_string())),
            electrum: None,
            master: Some(master),
            old: None,
            imported: Vec::new(),
            more: Vec::new(),
        };
        Ok(HeldSeed {
            fingerprint,
            sealed: Sealed::new(&secrets, chain.network())?,
            seed_type: secrets.electrum,
            chain,
            passphrase: !passphrase.is_empty(),
            device: None,
            key_file: None,
            wallet: None,
        })
    }

    /// An Electrum seed (standard or segwit) with its extension
    /// `passphrase`, on `chain`.
    pub fn electrum(phrase: &str, passphrase: &str, chain: Chain) -> Result<HeldSeed, String> {
        use gallium_core::electrum::{self, Keys};
        let t = electrum::seed_type(phrase).ok_or("not an Electrum seed")?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let (master, old) =
            match electrum::keys(&secp, phrase, passphrase, chain.network()).map_err(err)? {
                Keys::Standard(k) | Keys::Segwit(k) => (Some(k.master.clone()), None),
                Keys::Old(k) => (None, Some(k)),
                Keys::TwoFa(_) => return Err(format!("{}: not supported yet", t.label())),
            };
        let fingerprint = match (&master, &old) {
            (Some(m), _) => m.fingerprint(&secp),
            (_, Some(o)) => o.mpk.fingerprint(),
            _ => unreachable!("one of the two"),
        };
        let secrets = Secrets {
            mnemonic: Some(zeroize::Zeroizing::new(
                electrum::normalize(phrase).to_string(),
            )),
            electrum: Some(t),
            master,
            old,
            imported: Vec::new(),
            more: Vec::new(),
        };
        Ok(HeldSeed {
            fingerprint: fingerprint.to_string(),
            sealed: Sealed::new(&secrets, chain.network())?,
            seed_type: secrets.electrum,
            chain,
            passphrase: !passphrase.is_empty(),
            device: None,
            key_file: None,
            wallet: None,
        })
    }

    /// *Slow* only for high iteration exponents: a seed from SLIP-39
    /// shares (`secret`, already decrypted with its passphrase).
    pub fn from_master_secret(
        secret: &[u8],
        passphrase: bool,
        chain: Chain,
    ) -> Result<HeldSeed, String> {
        let master = master_key(chain.network(), secret).map_err(err)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let fingerprint = master.fingerprint(&secp).to_string();
        let secrets = Secrets {
            mnemonic: None,
            electrum: None,
            master: Some(master),
            old: None,
            imported: Vec::new(),
            more: Vec::new(),
        };
        Ok(HeldSeed {
            fingerprint,
            sealed: Sealed::new(&secrets, chain.network())?,
            seed_type: secrets.electrum,
            chain,
            passphrase,
            device: None,
            key_file: None,
            wallet: None,
        })
    }

    /// The seed of a key file (unlocked), which stays in that file.
    pub fn from_key_file(
        secrets: Secrets,
        chain: Chain,
        header: &gallium_store::KeyHeader,
    ) -> Result<HeldSeed, String> {
        if !header.network.eq_ignore_ascii_case(chain.name()) {
            return Err(format!("that key file is for {}", header.network));
        }
        if !secrets.has_seed() {
            return Err("that key file holds no seed".into());
        }
        Ok(HeldSeed {
            fingerprint: header.fingerprint.clone(),
            sealed: Sealed::new(&secrets, chain.network())?,
            seed_type: secrets.electrum,
            chain,
            passphrase: false,
            device: None,
            key_file: Some(header.id.clone()),
            wallet: None,
        })
    }

    /// Why the seed of `w` cannot be a multisig's key, if it cannot.
    pub fn check_wallet(w: &Wallet) -> Result<(), String> {
        use gallium_core::keys::KeychainKind;
        if let Some(d) = w.hardware() {
            return Err(format!(
                "its keys are on {}: read the key from there",
                gallium_core::types::device_name(d)
            ));
        }
        let kinds = || w.keychains().iter().map(|k| &k.kind);
        if kinds().any(|k| matches!(k, KeychainKind::Multisig(_))) {
            return Err("a multisig wallet has no single key to give".into());
        }
        if kinds().any(|k| matches!(k, KeychainKind::ElectrumOld { .. })) {
            return Err("an old Electrum seed cannot be a multisig key".into());
        }
        if !w.has_seed() && w.key_file().is_none() {
            return Err("this wallet has no seed".into());
        }
        Ok(())
    }

    /// The seed of an open, unlocked wallet, as a key for a multisig. Its
    /// single private keys stay behind; a seed in a key file stays there.
    pub fn from_wallet(id: gallium_pipe::WalletId, ow: &OpenWallet) -> Result<HeldSeed, String> {
        let w = ow.wallet()?;
        Self::check_wallet(&w)?;
        let mut all = ow.secrets().ok_or("the keys are locked")??;
        // Its words alone would not bring the multisig key back: the
        // wizard reads BIP39 words.
        if all.electrum.is_some() {
            return Err("an Electrum seed cannot be a multisig key here".into());
        }
        let mut seed = Secrets::empty();
        seed.mnemonic = all.mnemonic.take();
        seed.master = all.master.clone();
        let fingerprint = seed.fingerprint().ok_or("this wallet has no seed")?;
        Ok(HeldSeed {
            fingerprint: fingerprint.to_string(),
            sealed: Sealed::new(&seed, w.network())?,
            seed_type: None,
            chain: w.chain,
            passphrase: false,
            device: None,
            key_file: w.key_file().map(str::to_string),
            wallet: Some(id),
        })
    }

    /// Single private keys (no seed).
    pub fn from_keys(keys: Vec<bitcoin::PrivateKey>, chain: Chain) -> Result<HeldSeed, String> {
        let mut secrets = Secrets::empty();
        secrets.imported = keys;
        Ok(HeldSeed {
            fingerprint: String::new(),
            sealed: Sealed::new(&secrets, chain.network())?,
            seed_type: None,
            chain,
            passphrase: false,
            device: None,
            key_file: None,
            wallet: None,
        })
    }

    /// A hardware wallet's accounts (no secrets: the device keeps them).
    pub fn from_device(
        id: &str,
        accounts: Vec<gallium_core::device::Account>,
        chain: Chain,
        emulator: bool,
    ) -> HeldSeed {
        let fingerprint = accounts
            .first()
            .map(|a| a.key.fingerprint.to_string())
            .unwrap_or_default();
        HeldSeed {
            sealed: Sealed::none(),
            seed_type: None,
            chain,
            fingerprint,
            passphrase: false,
            device: Some(HeldDevice {
                id: id.to_string(),
                accounts,
                emulator,
                from_file: false,
            }),
            key_file: None,
            wallet: None,
        }
    }

    /// More accounts read from the same device, kept with the others: all
    /// of the wallet the first ones are from. Returns them for the app.
    pub fn add_device_accounts(
        &mut self,
        accounts: Vec<gallium_core::device::Account>,
    ) -> Result<Vec<gallium_pipe::AccountKey>, String> {
        let d = self.device.as_mut().ok_or("not a hardware wallet")?;
        if accounts
            .iter()
            .any(|a| a.key.fingerprint.to_string() != self.fingerprint)
        {
            return Err("this is another device, or another passphrase: \
                        connect the one the first accounts are from"
                .into());
        }
        let keys = account_list(&accounts);
        for a in accounts {
            if !d.accounts.iter().any(|o| o.key.path == a.key.path) {
                d.accounts.push(a);
            }
        }
        Ok(keys)
    }

    /// The device's accounts in the form the app looks up.
    pub fn device_keys(&self) -> Vec<gallium_pipe::AccountKey> {
        self.device
            .as_ref()
            .map(|d| account_list(&d.accounts))
            .unwrap_or_default()
    }

    /// The wallet a hardware wallet's chosen accounts make: watched here,
    /// signed on the device.
    pub fn device_wallet(
        &self,
        name: &str,
        specs: &[gallium_pipe::AccountSpec],
    ) -> Result<Wallet, String> {
        let d = self.device.as_ref().ok_or("not a hardware wallet")?;
        check_name(name)?;
        if specs.is_empty() {
            return Err("choose at least one account".into());
        }
        let mut w = Wallet::watch_only(name, self.chain);
        w.device = Some(d.id.clone());
        w.demo = d.emulator;
        for spec in specs {
            let a = d
                .accounts
                .iter()
                .find(|a| match &spec.path {
                    Some(p) => parse_path(p).is_ok_and(|(_, p)| p == a.key.path),
                    None => a.script_type.short() == spec.script_type && a.number() == spec.account,
                })
                .ok_or("that account was not in the device's export: export it on the device")?;
            let item = gallium_core::watch::WatchItem::Account {
                xpub: a.key.xpub,
                script_type: Some(a.script_type),
                origin: Some((a.key.fingerprint, a.key.path.clone())),
            };
            w.add_watch(&item, a.script_type, 0).map_err(err)?;
        }
        Ok(w)
    }

    /// The public keys of kept private keys.
    pub fn held_keys(&self) -> Result<Vec<gallium_pipe::HeldKey>, String> {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        Ok(self
            .secrets()?
            .imported
            .iter()
            .map(|k| {
                let pk = k.public_key(&secp);
                gallium_pipe::HeldKey {
                    pubkey: pk.to_string(),
                    compressed: pk.compressed,
                }
            })
            .collect())
    }

    /// `[fingerprint/path]xpub` at `path` (a multisig key).
    pub fn key_at(&self, path: &str) -> Result<String, String> {
        let secrets = self.secrets()?;
        if secrets.old.is_some() {
            return Err(format!(
                "an {} is not BIP32: it cannot be a multisig key",
                gallium_core::electrum::SeedType::Old.label()
            ));
        }
        let master = secrets.master.as_ref().ok_or("no seed")?;
        let (_, dp) = parse_path(path)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let x = derive_key(&secp, master, &dp).map_err(err)?;
        let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &x);
        Ok(gallium_core::multisig::MultiKey {
            fingerprint: master.fingerprint(&secp),
            path: dp,
            xpub,
        }
        .expr())
    }

    /// Whether this seed derives one of `p`'s keys.
    pub fn holds_key_of(&self, p: &gallium_core::multisig::Policy) -> bool {
        let Ok(secrets) = self.secrets() else {
            return false;
        };
        let Some(master) = secrets.master.as_ref() else {
            return false;
        };
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let fp = master.fingerprint(&secp);
        p.keys.iter().any(|k| {
            k.fingerprint == fp
                && derive_key(&secp, master, &k.path).is_ok_and(|x| {
                    bitcoin::bip32::Xpub::from_priv(&secp, &x).public_key == k.xpub.public_key
                })
        })
    }

    /// The secrets, for one operation.
    pub fn secrets(&self) -> Result<Secrets, String> {
        self.sealed.open()
    }

    /// A sealed copy, for the steps that make the wallet.
    pub fn sealed(&self) -> Result<Sealed, String> {
        Sealed::new(&self.secrets()?, self.chain.network())
    }

    /// An Electrum seed's one account, for the main app to look up: an
    /// old seed's by its master public key.
    pub fn electrum_account_keys(&self) -> Result<Vec<gallium_pipe::AccountKey>, String> {
        let secrets = self.secrets()?;
        if let Some(old) = &secrets.old {
            return Ok(vec![gallium_pipe::AccountKey {
                script_type: ScriptType::P2pkh.short().into(),
                account: 0,
                path: String::new(),
                xpub: String::new(),
                fingerprint: self.fingerprint.clone(),
                old_mpk: Some(old.mpk.to_hex()),
            }]);
        }
        let (path, t) = secrets
            .electrum
            .and_then(gallium_core::electrum::account)
            .ok_or("not an Electrum seed of one account")?;
        let master = secrets.master.as_ref().ok_or("no master key")?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let xprv = derive_key(&secp, master, &path).map_err(err)?;
        let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &xprv);
        Ok(vec![gallium_pipe::AccountKey {
            script_type: t.short().into(),
            account: 0,
            path: path.to_string(),
            xpub: xpub.to_string(),
            fingerprint: self.fingerprint.clone(),
            old_mpk: None,
        }])
    }

    /// The standard accounts 0..`per_type` of every script type, for the
    /// main app to look up on the server.
    pub fn account_keys(&self, per_type: u32) -> Result<Vec<gallium_pipe::AccountKey>, String> {
        let wanted: Vec<(ScriptType, u32)> = ScriptType::ALL
            .into_iter()
            .flat_map(|t| (0..per_type).map(move |n| (t, n)))
            .collect();
        self.accounts_at(&wanted)
    }

    /// The standard accounts `wanted` (type, number) of a BIP32 seed.
    pub fn accounts_at(
        &self,
        wanted: &[(ScriptType, u32)],
    ) -> Result<Vec<gallium_pipe::AccountKey>, String> {
        use bitcoin::bip32::{ChildNumber, DerivationPath, Xpub};
        if self.seed_type.is_some() {
            return Err("an Electrum seed has one account".into());
        }
        let secrets = self.secrets()?;
        let master = secrets.master.as_ref().ok_or("no master key")?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let h = |i| ChildNumber::from_hardened_idx(i).map_err(err);
        wanted
            .iter()
            .map(|&(t, account)| {
                let path = DerivationPath::from(vec![
                    h(t.purpose())?,
                    h(self.chain.coin_type())?,
                    h(account)?,
                ]);
                let xprv = derive_key(&secp, master, &path).map_err(err)?;
                Ok(gallium_pipe::AccountKey {
                    script_type: t.short().into(),
                    account,
                    path: path.to_string(),
                    xpub: Xpub::from_priv(&secp, &xprv).to_string(),
                    fingerprint: self.fingerprint.clone(),
                    old_mpk: None,
                })
            })
            .collect()
    }
}

/// Accounts in the form the app looks up.
fn account_list(accounts: &[gallium_core::device::Account]) -> Vec<gallium_pipe::AccountKey> {
    accounts
        .iter()
        .map(|a| gallium_pipe::AccountKey {
            script_type: a.script_type.short().into(),
            account: a.number(),
            path: a.key.path.to_string(),
            xpub: a.key.xpub.to_string(),
            fingerprint: a.key.fingerprint.to_string(),
            old_mpk: None,
        })
        .collect()
}

/// The accounts of a [`gallium_pipe::Request::ReadAccounts`]: standard,
/// single-key ones.
pub fn wanted_accounts(
    specs: &[gallium_pipe::AccountSpec],
) -> Result<Vec<(ScriptType, u32)>, String> {
    let max = gallium_pipe::MAX_READ_ACCOUNTS;
    if specs.is_empty() || specs.len() > max {
        return Err(format!("read 1 to {max} accounts at a time"));
    }
    specs
        .iter()
        .map(|s| {
            let t = ScriptType::parse_single(&s.script_type)
                .ok_or_else(|| format!("unknown script type {}", s.script_type))?;
            if s.path.is_some() || s.account >= 1 << 31 {
                return Err("only standard accounts".to_string());
            }
            Ok((t, s.account))
        })
        .collect()
}

pub use gallium_core::path::parse as parse_path;

/// The wallet `accounts` of a seed make (for creating it, and for
/// showing its accounts before that).
pub fn seed_wallet(
    name: &str,
    chain: Chain,
    secrets: &Secrets,
    accounts: &[gallium_pipe::AccountSpec],
) -> Result<Wallet, String> {
    check_name(name)?;
    if accounts.is_empty() || accounts.len() > gallium_pipe::MAX_ACCOUNTS {
        return Err(format!(
            "1 to {} accounts at a time",
            gallium_pipe::MAX_ACCOUNTS
        ));
    }
    let mut w = Wallet::seeded(name, chain);
    if let Some(old) = &secrets.old {
        // An old Electrum seed (legacy): its one keychain, legacy P2PKH.
        let asked = accounts.iter().all(|a| {
            ScriptType::parse_single(&a.script_type) == Some(ScriptType::P2pkh)
                && a.path.as_deref().is_none_or(|p| p.trim().is_empty())
        });
        if !asked {
            return Err(format!(
                "an {} has one keychain: {}, not BIP32",
                gallium_core::electrum::SeedType::Old.label(),
                ScriptType::P2pkh.label()
            ));
        }
        w.add_electrum_old(old.mpk);
        w.recompute();
        return Ok(w);
    }
    if let Some(t) = secrets.electrum {
        // An Electrum seed's wallet has the one account Electrum gives it.
        let (path, st) = gallium_core::electrum::account(t)
            .ok_or_else(|| format!("{}: not supported yet", t.label()))?;
        let asked = accounts.iter().all(|a| {
            ScriptType::parse_single(&a.script_type) == Some(st)
                && a.path
                    .as_deref()
                    .and_then(|p| parse_path(p).ok())
                    .is_some_and(|(_, dp)| dp == path)
        });
        if !asked {
            return Err(format!(
                "an {} has one account: {} at m/{path}",
                t.label(),
                st.label()
            ));
        }
        w.add_account_path(t.label(), path, st, secrets)
            .map_err(err)?;
        w.recompute();
        return Ok(w);
    }
    let mut paths = Vec::new();
    for a in accounts {
        let t = ScriptType::parse_single(&a.script_type)
            .ok_or_else(|| format!("unknown script type {}", a.script_type))?;
        let kc = match &a.path {
            Some(p) => {
                let (p, dp) = parse_path(p)?;
                w.add_account_path(&format!("{} m/{p}", t.short()), dp, t, secrets)
            }
            None => w.add_account(t, a.account, secrets),
        }
        .map_err(err)?;
        let key = match &w.keychains()[kc as usize].kind {
            gallium_core::keys::KeychainKind::Account {
                path, script_type, ..
            } => (path.clone(), *script_type),
            _ => return Err("not an account".into()),
        };
        if paths.contains(&key) {
            return Err(format!("account {} twice", key.0));
        }
        paths.push(key);
    }
    w.recompute();
    Ok(w)
}

/// *Slow* with a password: writes the new wallet `w` with `secrets` to a
/// new file in `dir`.
pub fn write_new(
    dir: &Path,
    kdf: KdfParams,
    w: Wallet,
    secrets: &Secrets,
    dust: u64,
    password: Option<&str>,
) -> Result<OpenWallet, String> {
    write_with_key_files(dir, kdf, w, secrets, &[], dust, password)
}

/// The signer's own key files: `keys` next to the wallets folder.
pub fn keys_dir(wallets: &Path) -> PathBuf {
    wallets
        .parent()
        .map(|p| p.join("keys"))
        .unwrap_or_else(|| PathBuf::from("keys"))
}

/// *Slow*: like [`write_new`], after writing `key_files` (new key files
/// of seeds that are not in the wallet file) to the signer's keys folder.
/// The key files stay unlocked for this session, like the vault.
pub fn write_with_key_files(
    dir: &Path,
    kdf: KdfParams,
    mut w: Wallet,
    secrets: &Secrets,
    key_files: &[crate::keyfiles::PendingKeyFile],
    dust: u64,
    password: Option<&str>,
) -> Result<OpenWallet, String> {
    check_name(&w.name)?;
    let keys = keys_dir(dir);
    let mut written = Vec::new();
    for k in key_files {
        match k.write(&keys, kdf) {
            Ok(p) => written.push(p),
            Err(e) => {
                for p in &written {
                    let _ = std::fs::remove_file(p);
                }
                return Err(format!("key file: {e}"));
            }
        }
    }
    let r = write_wallet(dir, kdf, &mut w, secrets, dust, password).and_then(|mut ow| {
        for k in key_files {
            let s = k.secrets.open()?;
            ow.keep_key_file(&k.header.id, &s)?;
        }
        Ok(ow)
    });
    if r.is_err() {
        for p in &written {
            let _ = std::fs::remove_file(p);
        }
    }
    r
}

fn write_wallet(
    dir: &Path,
    kdf: KdfParams,
    w: &mut Wallet,
    secrets: &Secrets,
    dust: u64,
    password: Option<&str>,
) -> Result<OpenWallet, String> {
    w.dust_threshold = bitcoin::Amount::from_sat(dust);
    let key = password
        .map(|pw| Key32::new(pw, kdf).map_err(err))
        .transpose()?;
    let vault = Vault::for_new(secrets, w.network(), password, true, kdf)?;
    let file = gallium_store::new_file_name(&w.name).map_err(err)?;
    let path = dir.join(&file);
    let public = w.snapshot(NO_CACHE);
    let ow = OpenWallet::new(file, path, key, vault, public)?;
    gallium_store::save(&ow.path, &ow.file_data()?, ow.key.as_ref()).map_err(err)?;
    Ok(ow)
}

/// The wallet of kept private keys, each watched as its script types.
pub fn keys_wallet(
    name: &str,
    chain: Chain,
    secrets: &Secrets,
    keys: &[gallium_pipe::KeySpec],
) -> Result<Wallet, String> {
    use std::str::FromStr;
    check_name(name)?;
    if keys.is_empty() || keys.len() > gallium_pipe::MAX_KEYS {
        return Err(format!("1 to {} keys at a time", gallium_pipe::MAX_KEYS));
    }
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut w = Wallet::watch_only(name, chain);
    for k in keys {
        let pk = bitcoin::PublicKey::from_str(&k.pubkey).map_err(err)?;
        if !secrets.imported.iter().any(|s| s.public_key(&secp) == pk) {
            return Err("a key the signer does not have".into());
        }
        let types = k
            .script_types
            .iter()
            .map(|t| ScriptType::parse_single(t).ok_or_else(|| format!("unknown script type {t}")))
            .collect::<Result<Vec<_>, _>>()?;
        if types.is_empty() {
            return Err("each key needs at least one address type".into());
        }
        w.import_pubkey(pk, &types, 0).map_err(err)?;
    }
    w.recompute();
    Ok(w)
}

/// A multisig wallet from its descriptor and the kept seeds that hold
/// some of its keys; returns it with their secrets combined. Every seed
/// must be one of the keys.
pub fn multisig_wallet(
    name: &str,
    chain: Chain,
    descriptor: &str,
    seeds: &[&HeldSeed],
) -> Result<(Wallet, Secrets), String> {
    check_name(name)?;
    let policy =
        gallium_core::multisig::parse_descriptor(descriptor, chain.network()).map_err(err)?;
    let mut secrets = Secrets::empty();
    for (i, h) in seeds.iter().enumerate() {
        if h.chain != chain {
            return Err("a seed for another network".into());
        }
        if !h.holds_key_of(&policy) {
            return Err(format!(
                "seed {} [{}] is none of the multisig's keys",
                i + 1,
                h.fingerprint
            ));
        }
        if seeds[..i].iter().any(|o| o.fingerprint == h.fingerprint) {
            return Err(format!("seed [{}] twice", h.fingerprint));
        }
        secrets.absorb(h.secrets()?);
    }
    let mut w = if seeds.is_empty() {
        Wallet::watch_only(name, chain)
    } else {
        Wallet::seeded(name, chain)
    };
    w.add_multisig(policy).map_err(err)?;
    Ok((w, secrets))
}

/// *Slow* with a password: a new wallet from a seed with `accounts`,
/// written to a new file in `dir`.
#[allow(clippy::too_many_arguments)]
pub fn create_from_seed(
    dir: &Path,
    kdf: KdfParams,
    name: &str,
    chain: Chain,
    secrets: &Secrets,
    accounts: &[gallium_pipe::AccountSpec],
    dust: u64,
    password: Option<&str>,
) -> Result<OpenWallet, String> {
    let w = seed_wallet(name, chain, secrets, accounts)?;
    write_new(dir, kdf, w, secrets, dust, password)
}

/// A watch-only wallet with `items` (for creating one, and for showing
/// what it will watch before that).
pub fn watch_only_wallet(
    name: &str,
    chain: Chain,
    items: &[WatchItem],
    default_type: ScriptType,
) -> Result<Wallet, String> {
    if items.is_empty() {
        return Err("nothing to watch".into());
    }
    let mut w = Wallet::watch_only(name, chain);
    for (i, it) in items.iter().enumerate() {
        w.add_watch(it, default_type, 0)
            .map_err(|e| format!("item {}: {e}", i + 1))?;
    }
    Ok(w)
}

/// *Slow* with a password: opens a wallet file; its keys stay unlocked for
/// this session. Version-1 files (secrets in the wallet data, no xpubs)
/// are migrated here and written back.
pub fn open(
    path: &Path,
    file: &str,
    password: Option<&str>,
    kdf: KdfParams,
) -> Result<OpenWallet, String> {
    let (mut d, key) = gallium_store::load(path, password).map_err(err)?;
    check_name(&d.name)?;
    let legacy = legacy_secrets(&d).is_some();
    let vault = Vault::from_file(&mut d, password, true, kdf)?;
    if legacy {
        // Derive the xpubs from the old secrets once; keep the cache as is.
        let cache = d.cache.take();
        let (w, _) = Wallet::restore(&d, NO_CACHE).map_err(err)?;
        d = w.snapshot(NO_CACHE);
        d.cache = cache;
    }
    d.vault = None;
    let ow = OpenWallet::new(file.into(), path.into(), key, vault, d)?;
    if legacy {
        gallium_store::save(&ow.path, &ow.file_data()?, ow.key.as_ref()).map_err(err)?;
    }
    Ok(ow)
}

/// *Slow* if encrypted: gives the wallet file at `path` a new name (the
/// one in its header and data), keeping everything else and its key.
pub fn rename(path: &Path, password: Option<&str>, name: &str) -> Result<(), String> {
    check_name(name)?;
    let (mut d, key) = gallium_store::load(path, password).map_err(err)?;
    d.name = name.to_string();
    gallium_store::save(path, &d, key.as_ref()).map_err(err)
}

/// Moves the wallet file at `path` (and its backup) into the `deleted`
/// folder beside it, under a name with the time, so nothing is lost by
/// mistake. Returns the new path.
pub fn delete(path: &Path) -> Result<PathBuf, String> {
    let dir = path.parent().ok_or("no folder")?.join("deleted");
    std::fs::create_dir_all(&dir).map_err(err)?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or("bad file name")?;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let to = dir.join(format!(
        "{stem}-deleted-{secs}.{}",
        gallium_store::EXTENSION
    ));
    std::fs::rename(path, &to).map_err(err)?;
    let bak = path.with_extension(format!("{}.bak", gallium_store::EXTENSION));
    if bak.exists() {
        let _ = std::fs::rename(
            &bak,
            to.with_extension(format!("{}.bak", gallium_store::EXTENSION)),
        );
    }
    Ok(to)
}

/// *Slow*: checks `password` against the file as it is on disk and returns
/// the wallet's secrets (for changing the password of a locked wallet).
pub fn check_password(
    path: &Path,
    vault: Option<gallium_core::persist::SealedVault>,
    password: &str,
) -> Result<Option<Secrets>, String> {
    gallium_store::load(path, Some(password)).map_err(err)?;
    vault
        .map(|v| gallium_store::open_vault(&v, password, b"").map(|(s, _)| s))
        .transpose()
        .map_err(err)
}

/// *Slow*: a new file key and vault for `secrets` under `password` (none:
/// unencrypted).
pub fn rekey(
    secrets: &Secrets,
    net: bitcoin::Network,
    password: Option<&str>,
    kdf: KdfParams,
) -> Result<(Option<Key32>, Vault), String> {
    let key = password
        .map(|pw| Key32::new(pw, kdf).map_err(err))
        .transpose()?;
    Ok((key, Vault::for_new(secrets, net, password, true, kdf)?))
}

#[cfg(test)]
mod tests {
    use gallium_core::types::ScriptType;

    use super::*;

    fn tmp() -> PathBuf {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).unwrap();
        let d = std::env::temp_dir().join(format!(
            "gallium-signer-test-{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// What the wizard keeps comes back whole, sealed or copied.
    #[test]
    fn held_secrets_are_sealed() {
        let m = bip39::Mnemonic::from_entropy(&[9; 16]).unwrap();
        let held = HeldSeed::new(&m, "", Chain::Mainnet).unwrap();
        let copy = held.sealed().unwrap();
        for s in [held.secrets().unwrap(), copy.open().unwrap()] {
            let words = s.mnemonic.as_ref().map(|w| w.to_string());
            assert_eq!(words, Some(m.to_string()));
            assert_eq!(s.fingerprint().unwrap().to_string(), held.fingerprint);
        }
        assert_eq!(copy.data().unwrap().mnemonic, Some(m.to_string()));
        let none = Sealed::new(&Secrets::empty(), bitcoin::Network::Bitcoin).unwrap();
        assert!(none.is_empty() && !copy.is_empty());
        assert!(!none.open().unwrap().has_seed());
    }

    /// A wallet's seed kept for a multisig: the seed only, giving the same
    /// key as the words; refused when locked, and for wallets without a
    /// seed of that kind.
    #[test]
    fn multisig_key_from_a_wallet() {
        let base = tmp();
        let dir = base.join("wallets");
        std::fs::create_dir_all(&dir).unwrap();
        let (w, secrets) = Wallet::demo(Chain::Mainnet);
        assert!(!secrets.imported.is_empty());
        let mut ow = write_new(&dir, KdfParams::TEST, w, &secrets, 0, Some("pw")).unwrap();
        let held = HeldSeed::from_wallet(7, &ow).unwrap();
        assert_eq!((held.wallet, &held.key_file), (Some(7), &None));
        let s = held.secrets().unwrap();
        assert!(s.imported.is_empty() && s.mnemonic == secrets.mnemonic);
        let words = secrets.mnemonic.as_ref().unwrap();
        let m = bip39::Mnemonic::parse(words.as_str()).unwrap();
        let typed = HeldSeed::new(&m, "", Chain::Mainnet).unwrap();
        let path = "48'/0'/0'/2'";
        let key = held.key_at(path).unwrap();
        assert_eq!(key, typed.key_at(path).unwrap());
        ow.lock();
        assert!(HeldSeed::from_wallet(7, &ow).is_err());

        // Not a multisig's, a hardware wallet's or a watch-only one's.
        let m2 = bip39::Mnemonic::from_entropy(&[3; 16]).unwrap();
        let other = HeldSeed::new(&m2, "", Chain::Mainnet).unwrap();
        let desc = format!(
            "wsh(sortedmulti(2,{key}/<0;1>/*,{}/<0;1>/*))",
            other.key_at(path).unwrap()
        );
        let (ms, _) = multisig_wallet("Vault", Chain::Mainnet, &desc, &[&held, &other]).unwrap();
        assert!(
            HeldSeed::check_wallet(&ms)
                .unwrap_err()
                .contains("multisig")
        );
        let (mut hw, _) = Wallet::demo(Chain::Mainnet);
        hw.device = Some("trezor".into());
        assert!(HeldSeed::check_wallet(&hw).unwrap_err().contains("Trezor"));
        let watch = Wallet::watch_only("w", Chain::Mainnet);
        assert!(HeldSeed::check_wallet(&watch).is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    /// A wallet whose seed is in a key file of its own: the wallet file
    /// holds no keys; reopened, it signs only once the key file is
    /// unlocked; locking forgets it again.
    #[test]
    fn seed_in_a_key_file() {
        let base = tmp();
        let dir = base.join("wallets");
        let ws = Wallets::new(dir.clone(), KdfParams::TEST);
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = bip39::Mnemonic::parse(words).unwrap();
        let held = HeldSeed::new(&m, "", Chain::Mainnet).unwrap();
        let accounts = vec![gallium_pipe::AccountSpec {
            script_type: "segwit".into(),
            account: 0,
            path: None,
        }];
        let mut w =
            seed_wallet("Cold", Chain::Mainnet, &held.secrets().unwrap(), &accounts).unwrap();
        let pending = crate::keyfiles::PendingKeyFile::new(
            Chain::Mainnet,
            &held.fingerprint,
            "Cold",
            held.sealed().unwrap(),
            zeroize::Zeroizing::new("kpw".into()),
        )
        .unwrap();
        w.device = Some(pending.device());
        let ow = write_with_key_files(
            &dir,
            ws.kdf(),
            w,
            &Secrets::empty(),
            &[pending],
            546,
            Some("pw"),
        )
        .unwrap();
        let found = crate::keyfiles::list(&ws.key_dirs(), Some(Chain::Mainnet));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].fingerprint, held.fingerprint);
        assert_eq!(found[0].place, "this computer");
        assert!(crate::keyfiles::list(&ws.key_dirs(), Some(Chain::Signet)).is_empty());
        let raw = std::fs::read_to_string(&ow.path).unwrap();
        assert!(!raw.contains("abandon") && !raw.contains("xprv"));
        // Unlocked for the session it was made in.
        assert!(ow.secrets().unwrap().unwrap().master.is_some());
        let (file, path) = (ow.file.clone(), ow.path.clone());
        drop(ow);

        let mut back = open(&path, &file, Some("pw"), ws.kdf()).unwrap();
        assert!(back.secrets().unwrap().unwrap().master.is_none());
        let restored = back.wallet().unwrap();
        assert!(restored.hardware().is_none() && !restored.is_watch_only());
        let id = restored.key_file().unwrap().to_string();
        let (_, f) = crate::keyfiles::find(&ws.key_dirs(), &id).unwrap();
        assert!(crate::keyfiles::unlock(&f, "pw").is_err());
        let s = crate::keyfiles::unlock(&f, "kpw").unwrap();
        back.keep_key_file(&id, &s).unwrap();
        let all = back.secrets().unwrap().unwrap();
        assert_eq!(all.mnemonic.as_deref().map(|w| w.as_str()), Some(words));
        assert!(back.key_file_secrets(&id).is_some());
        // As a multisig key it stays in its key file.
        let held = HeldSeed::from_wallet(1, &back).unwrap();
        assert_eq!(held.key_file.as_ref(), Some(&id));
        back.lock();
        assert!(back.key_files.is_empty());
        let _ = std::fs::remove_dir_all(base);
    }

    /// A multisig key in a key file: its signing test needs that file
    /// unlocked, and only its own key passes.
    #[test]
    fn a_vaults_key_file_signs() {
        let base = tmp();
        let dir = base.join("wallets");
        let ws = Wallets::new(dir.clone(), KdfParams::TEST);
        let seed = |w: &str| {
            HeldSeed::new(&bip39::Mnemonic::parse(w).unwrap(), "", Chain::Testnet4).unwrap()
        };
        let a = seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        );
        let b = seed("legal winner thank year wave sausage worth useful legal winner thank yellow");
        let keys = [&a, &b].map(|h| h.key_at("48'/1'/0'/2'").unwrap());
        let desc = format!("wsh(sortedmulti(2,{}/<0;1>/*))", keys.join("/<0;1>/*,"));
        let (mut w, _) = multisig_wallet("Vault", Chain::Testnet4, &desc, &[]).unwrap();
        let pending = crate::keyfiles::PendingKeyFile::new(
            Chain::Testnet4,
            &a.fingerprint,
            "Vault",
            a.sealed().unwrap(),
            zeroize::Zeroizing::new("kpw".into()),
        )
        .unwrap();
        w.key_devices
            .insert(a.fingerprint.clone(), pending.device());
        let none = Secrets::empty();
        let ow =
            write_with_key_files(&dir, ws.kdf(), w, &none, &[pending], 546, Some("pw")).unwrap();
        let (path, file) = (ow.path.clone(), ow.file.clone());
        drop(ow);
        let mut back = open(&path, &file, Some("pw"), ws.kdf()).unwrap();
        let w = back.wallet().unwrap();
        let id = gallium_core::types::key_file_id(&w.key_devices[&a.fingerprint])
            .unwrap()
            .to_string();
        assert!(back.key_file_secrets(&id).is_none());
        let (_, f) = crate::keyfiles::find(&ws.key_dirs(), &id).unwrap();
        let s = crate::keyfiles::unlock(&f, "kpw").unwrap();
        back.keep_key_file(&id, &s).unwrap();
        let s = back.key_file_secrets(&id).unwrap().unwrap();
        crate::device::test_here(&w, Some(&a.fingerprint), &s).unwrap();
        assert!(crate::device::test_here(&w, Some(&b.fingerprint), &s).is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    /// Electrum's standard and segwit seeds (its test vectors): the one
    /// account Electrum gives each, its first addresses, and the type
    /// kept with the words in the wallet file.
    #[test]
    fn electrum_seed_wallets() {
        let dir = tmp();
        let ws = Wallets::new(dir.clone(), KdfParams::TEST);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        for (words, script, path, recv, change) in [
            (
                "cycle rocket west magnet parrot shuffle foot correct salt library feed song",
                "legacy",
                "",
                "1NNkttn1YvVGdqBW4PR6zvc3Zx3H5owKRf",
                "1KSezYMhAJMWqFbVFB2JshYg69UpmEXR4D",
            ),
            (
                "bitter grass shiver impose acquire brush forget axis eager alone wine silver",
                "segwit",
                "0'",
                "bc1q3g5tmkmlvxryhh843v4dz026avatc0zzr6h3af",
                "bc1qdy94n2q5qcp0kg7v9yzwe6wvfkhnvyzje7nx2p",
            ),
        ] {
            let held = HeldSeed::electrum(words, "", Chain::Mainnet).unwrap();
            let keys = held.electrum_account_keys().unwrap();
            assert_eq!(keys.len(), 1);
            assert_eq!(
                (keys[0].script_type.as_str(), keys[0].path.as_str()),
                (script, path)
            );
            let spec = |script: &str, path: Option<&str>| gallium_pipe::AccountSpec {
                script_type: script.into(),
                account: 0,
                path: path.map(String::from),
            };
            // Only its own account.
            assert!(
                seed_wallet(
                    "E",
                    Chain::Mainnet,
                    &held.secrets().unwrap(),
                    &[spec(script, None)]
                )
                .is_err()
            );
            assert!(
                seed_wallet(
                    "E",
                    Chain::Mainnet,
                    &held.secrets().unwrap(),
                    &[spec("segwit", Some("84'/0'/0'"))]
                )
                .is_err()
            );
            let w = seed_wallet(
                "E",
                Chain::Mainnet,
                &held.secrets().unwrap(),
                &[spec(script, Some(path))],
            )
            .unwrap();
            crate::device::test_here(&w, None, &held.secrets().unwrap()).unwrap();
            assert_eq!(w.keychains().len(), 1);
            let kc = &w.keychains()[0];
            let addr = |c| {
                kc.derive_address(&secp, c, 0, bitcoin::Network::Bitcoin)
                    .unwrap()
                    .0
                    .to_string()
            };
            assert_eq!(
                (addr(false), addr(true)),
                (recv.to_string(), change.to_string())
            );

            let ow = write_with_key_files(
                &dir,
                ws.kdf(),
                w,
                &held.secrets().unwrap(),
                &[],
                546,
                Some("pw"),
            )
            .unwrap();
            let (path, file) = (ow.path.clone(), ow.file.clone());
            drop(ow);
            let back = open(&path, &file, Some("pw"), ws.kdf()).unwrap();
            let s = back.secrets().unwrap().unwrap();
            assert_eq!(s.mnemonic.as_deref().map(|w| w.as_str()), Some(words));
            assert!(
                s.electrum
                    .is_some_and(|t| t.name() == script.replace("legacy", "standard"))
            );
        }
        // Not an Electrum seed (BIP39's test words).
        assert!(HeldSeed::electrum("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "", Chain::Mainnet).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An old Electrum seed (Electrum's test phrase): its one legacy
    /// keychain from the master public key, its first addresses, other
    /// accounts and multisig refused, the seed kept through the wallet
    /// file.
    #[test]
    fn electrum_old_seed_wallet() {
        let dir = tmp();
        let ws = Wallets::new(dir.clone(), KdfParams::TEST);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let words = "early given garden bond decay curtain companion random storm chair learn lust";
        assert!(HeldSeed::electrum(words, "x", Chain::Mainnet).is_err());
        let held = HeldSeed::electrum(words, "", Chain::Mainnet).unwrap();
        assert!(held.secrets().unwrap().master.is_none() && held.secrets().unwrap().old.is_some());
        let keys = held.electrum_account_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            (
                keys[0].script_type.as_str(),
                keys[0].path.as_str(),
                keys[0].xpub.as_str()
            ),
            ("legacy", "", "")
        );
        let mpk = keys[0].old_mpk.clone().unwrap();
        assert!(mpk.starts_with("8ecdca16d021e997"));
        assert_eq!(keys[0].fingerprint, held.fingerprint);
        assert!(held.key_at("48'/0'/0'/2'").unwrap_err().contains("legacy"));
        let spec = |script: &str, path: Option<&str>| gallium_pipe::AccountSpec {
            script_type: script.into(),
            account: 0,
            path: path.map(String::from),
        };
        for wrong in [spec("segwit", None), spec("legacy", Some("44'/0'/0'"))] {
            assert!(seed_wallet("O", Chain::Mainnet, &held.secrets().unwrap(), &[wrong]).is_err());
        }
        let w = seed_wallet(
            "O",
            Chain::Mainnet,
            &held.secrets().unwrap(),
            &[spec("legacy", Some(""))],
        )
        .unwrap();
        crate::device::test_here(&w, None, &held.secrets().unwrap()).unwrap();
        assert_eq!(w.keychains().len(), 1);
        let kc = &w.keychains()[0];
        assert!(kc.is_electrum_old() && kc.name.contains("legacy"));
        let addr = |c| {
            kc.derive_address(&secp, c, 0, bitcoin::Network::Bitcoin)
                .unwrap()
                .0
                .to_string()
        };
        assert_eq!(
            (addr(false), addr(true)),
            (
                "1BjZwfcsFcS6NKiLTWZrSCb7AQTiNDtzgK".to_string(),
                "14dEHoXTPk67jws7FtsVHfnhVpeonDdXRc".to_string()
            )
        );

        let ow = write_with_key_files(
            &dir,
            ws.kdf(),
            w,
            &held.secrets().unwrap(),
            &[],
            546,
            Some("pw"),
        )
        .unwrap();
        let (path, file) = (ow.path.clone(), ow.file.clone());
        drop(ow);
        let back = open(&path, &file, Some("pw"), ws.kdf()).unwrap();
        assert!(back.wallet().unwrap().keychains()[0].is_electrum_old());
        let s = back.secrets().unwrap().unwrap();
        assert_eq!(s.mnemonic.as_deref().map(|w| w.as_str()), Some(words));
        assert_eq!(s.electrum, Some(gallium_core::electrum::SeedType::Old));
        assert_eq!(s.old.as_ref().map(|o| o.mpk.to_hex()), Some(mpk));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rename_and_delete_files() {
        let dir = tmp();
        let ws = Wallets::new(dir.clone(), KdfParams::TEST);
        let w = create(&dir, ws.kdf(), "Old", 546, Some("pw")).unwrap();
        let file = ws.list()[0].file.clone();
        drop(w);
        let (path, _) = ws.find(&file).unwrap();
        // Encrypted: the name is protected, so the password is needed.
        assert!(rename(&path, Some("wrong"), "New").is_err());
        assert!(rename(&path, None, "New").is_err());
        assert!(rename(&path, Some("pw"), " bad ").is_err());
        rename(&path, Some("pw"), "New").unwrap();
        assert_eq!(ws.list()[0].name, "New");
        let back = open(&path, &file, Some("pw"), ws.kdf()).unwrap();
        assert_eq!(back.name(), "New");
        assert!(
            back.secrets().unwrap().unwrap().mnemonic.is_some(),
            "keys kept"
        );
        drop(back);

        let to = delete(&path).unwrap();
        assert!(!path.exists() && to.exists());
        assert!(to.starts_with(dir.join("deleted")));
        assert!(ws.list().is_empty(), "deleted files are not listed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn create_list_open_encrypted() {
        let dir = tmp();
        let ws = Wallets::new(dir.clone(), KdfParams::TEST);
        let w = create(&dir, ws.kdf(), "My wallet", 546, Some("pw")).unwrap();
        assert!(w.encrypted());
        let words = w
            .secrets()
            .unwrap()
            .unwrap()
            .mnemonic
            .as_deref()
            .unwrap()
            .to_string();
        let list = ws.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "My wallet");
        assert!(list[0].encrypted && list[0].demo);
        // Nothing secret in the file or in what the main app gets.
        let raw = std::fs::read_to_string(&w.path).unwrap();
        assert!(!raw.contains(&words) && !raw.contains("xprv"));
        let public = serde_json::to_string(w.public()).unwrap();
        assert!(public.contains("xpub") && !public.contains("xprv") && !public.contains(&words));
        assert!(w.public().vault.is_none());

        let (path, h) = ws.find(&list[0].file).unwrap();
        assert!(h.encryption.is_some());
        assert!(open(&path, &list[0].file, Some("wrong"), ws.kdf()).is_err());
        assert!(open(&path, &list[0].file, None, ws.kdf()).is_err());
        let back = open(&path, &list[0].file, Some("pw"), ws.kdf()).unwrap();
        assert_eq!(back.name(), "My wallet");
        let words2 = back
            .secrets()
            .unwrap()
            .unwrap()
            .mnemonic
            .as_deref()
            .unwrap()
            .to_string();
        assert_eq!(words, words2);
        assert!(ws.find("../x.gallium").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn watch_only_wallet_file() {
        use gallium_core::watch::parse_item;
        let dir = tmp();
        let ws = Wallets::new(dir.clone(), KdfParams::TEST);
        let z = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
        let items = vec![
            parse_item(z, Chain::Mainnet).unwrap(),
            parse_item("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", Chain::Mainnet).unwrap(),
        ];
        let mut w = create_watch_only(
            &dir,
            ws.kdf(),
            "Cold",
            Chain::Mainnet,
            &items,
            ScriptType::P2pkh,
            546,
            Some("pw"),
        )
        .unwrap();
        assert!(w.encrypted());
        let list = ws.list();
        assert!(!list[0].demo);
        let wallet = w.wallet().unwrap();
        assert!(wallet.is_watch_only());
        // BIP84 test vector: the zpub of "abandon … about".
        let first = wallet.peek_fresh(0, false).unwrap();
        assert_eq!(
            wallet.addr(first).address.to_string(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        // The main app cannot add an address of its own.
        let good = w.public().clone();
        let mut d = good.clone();
        let mut k = d.keychains[1].clone();
        k.address = Some("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into());
        d.keychains.push(k);
        assert!(w.update(d).is_err());
        w.update(good.clone()).unwrap();
        let (path, _) = ws.find(&list[0].file).unwrap();
        let back = open(&path, &list[0].file, Some("pw"), ws.kdf()).unwrap();
        assert_eq!(
            back.wallet().unwrap().addresses().len(),
            wallet.addresses().len()
        );

        // The signer takes the address out: then the app saves without it,
        // and cannot bring it back. The account stays.
        let watched = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA";
        assert!(
            w.unwatch("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
                .is_err()
        );
        let mut less = good.clone();
        assert!(less.drop_watched(watched) && !less.drop_watched(watched));
        assert!(w.update(less.clone()).is_err(), "not by the app alone");
        w.unwatch(watched).unwrap();
        assert!(w.unwatch(watched).is_err());
        assert!(w.update(good).is_err());
        w.update(less).unwrap();
        gallium_store::save(&w.path, &w.file_data().unwrap(), w.key.as_ref()).unwrap();
        let back = open(&path, &list[0].file, Some("pw"), ws.kdf()).unwrap();
        assert_eq!(back.public().keychains.len(), 1);

        // The last one too: an empty wallet, saved and opened again.
        let mut last = create_watch_only(
            &dir,
            ws.kdf(),
            "One",
            Chain::Mainnet,
            &items[1..],
            ScriptType::P2pkh,
            546,
            None,
        )
        .unwrap();
        let mut d = last.public().clone();
        assert!(d.drop_watched(watched));
        last.unwatch(watched).unwrap();
        last.update(d).unwrap();
        gallium_store::save(&last.path, &last.file_data().unwrap(), None).unwrap();
        let file = last.path.file_name().unwrap().to_str().unwrap();
        let back = open(&last.path, file, None, ws.kdf()).unwrap();
        let back = back.wallet().unwrap();
        assert!(back.is_watch_only() && back.addresses().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn updates_cannot_change_keys() {
        let dir = tmp();
        let mut w = create(&dir, KdfParams::TEST, "W", 546, None).unwrap();
        let good = w.public().clone();
        // Labels and other public data: fine.
        let mut d = good.clone();
        d.tx_labels.push(("00".repeat(32), "rent".into()));
        w.update(d).unwrap();

        // Another xpub in place of ours.
        let other = create(&dir, KdfParams::TEST, "W", 546, None).unwrap();
        let mut d = good.clone();
        d.keychains[0].xpub = other.public().keychains[0].xpub.clone();
        assert!(w.update(d).is_err());
        // A key the signer did not add.
        let mut d = good.clone();
        d.keychains.push(other.public().keychains[0].clone());
        assert!(w.update(d).is_err());
        // Nor one whose text cannot be cut after 12 bytes: refused, by name.
        let odd = format!("{}é{}", "x".repeat(11), "x".repeat(20));
        let mut d = good.clone();
        d.keychains.push(other.public().keychains[0].clone());
        d.keychains.last_mut().unwrap().xpub = Some(odd.clone());
        let e = w.update(d.clone()).unwrap_err();
        assert!(e.contains("account xxxxxxxxxxxé…"), "{e}");
        let k = d.keychains.last_mut().unwrap();
        (k.kind, k.pubkey) = ("imported".into(), Some(odd));
        let e = w.update(d).unwrap_err();
        assert!(e.contains("key xxxxxxxxxxxé…"), "{e}");
        // Removing a key.
        let mut d = good.clone();
        d.keychains.pop();
        assert!(w.update(d).is_err());
        // Fewer addresses than the signer has; more are fine.
        let mut more = good.clone();
        more.keychains[0].derived[1] += 5;
        w.update(more.clone()).unwrap();
        assert!(w.update(good.clone()).is_err());
        let good = more;
        // Secrets or a vault from the main app.
        let mut d = good.clone();
        d.vault = Some(Default::default());
        assert!(w.update(d).is_err());
        // Renaming or another network.
        let mut d = good.clone();
        d.chain = "testnet4".into();
        assert!(w.update(d).is_err());
        // The signer's policy and log.
        let mut d = good.clone();
        d.signer = Some(Default::default());
        assert!(w.update(d).is_err());

        // A key the signer added is accepted.
        let secrets = w.secrets().unwrap().unwrap();
        let mut wallet = w.wallet().unwrap();
        wallet.add_account(ScriptType::P2wpkh, 7, &secrets).unwrap();
        let d = wallet.snapshot("demo");
        assert!(w.update(d.clone()).is_err());
        w.allow(key_ids(&d).unwrap().into_iter().skip(good.keychains.len()));
        w.update(d).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn saved_file_reopens_with_its_vault() {
        let dir = tmp();
        let mut w = create(&dir, KdfParams::TEST, "W", 546, Some("pw")).unwrap();
        let mut d = w.public().clone();
        d.tx_labels.push(("11".repeat(32), "label".into()));
        w.update(d).unwrap();
        gallium_store::save(&w.path, &w.file_data().unwrap(), w.key.as_ref()).unwrap();
        w.record_mut().policy.max_send = 12_345;
        gallium_store::save(&w.path, &w.file_data().unwrap(), w.key.as_ref()).unwrap();
        let back = open(&w.path, &w.file, Some("pw"), KdfParams::TEST).unwrap();
        assert_eq!(back.public().tx_labels.len(), 1);
        assert!(back.secrets().unwrap().is_ok());
        // The policy comes back to the signer, not in the public data.
        assert_eq!(back.record().policy.max_send, 12_345);
        assert!(back.public().signer.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wallet_from_a_kept_seed() {
        use gallium_pipe::AccountSpec;
        let dir = tmp();
        let m = bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let held = HeldSeed::new(&m, "", Chain::Mainnet).unwrap();
        assert_eq!(held.fingerprint, "73c5da0a");
        let keys = held.account_keys(2).unwrap();
        assert_eq!(keys.len(), 8);
        // BIP84 test vector.
        assert_eq!(keys[0].path, "84'/0'/0'");
        let (zpub, _) = gallium_core::watch::parse_xpub("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap();
        assert_eq!(keys[0].xpub, zpub.to_string());
        let spec = |t: &str, account, path: Option<&str>| AccountSpec {
            script_type: t.into(),
            account,
            path: path.map(String::from),
        };
        let accounts = vec![
            spec("segwit", 0, None),
            spec("taproot", 0, None),
            spec("segwit", 0, Some("m/84'/0'/7'")),
        ];
        let secrets = held.secrets().unwrap();
        let mut w = create_from_seed(
            &dir,
            KdfParams::TEST,
            "Restored",
            Chain::Mainnet,
            &secrets,
            &accounts,
            546,
            Some("pw"),
        )
        .unwrap();
        let wallet = w.wallet().unwrap();
        assert!(wallet.has_seed() && !wallet.is_watch_only());
        assert_eq!(wallet.keychains().len(), 3);
        let first = wallet.peek_fresh(0, false).unwrap();
        assert_eq!(
            wallet.addr(first).address.to_string(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        // The vault has the seed; the main app's copy has none.
        let words = w
            .secrets()
            .unwrap()
            .unwrap()
            .mnemonic
            .as_deref()
            .unwrap()
            .to_string();
        assert_eq!(words, m.to_string());
        assert!(w.public().mnemonic.is_none() && w.public().vault.is_none());
        w.update(w.public().clone()).unwrap();
        let back = open(&w.path, &w.file, Some("pw"), KdfParams::TEST).unwrap();
        assert_eq!(back.wallet().unwrap().keychains().len(), 3);

        // Refused: the same account twice, nothing, a bad type or path.
        let dup = vec![
            spec("segwit", 0, None),
            spec("segwit", 0, Some("84'/0'/0'")),
        ];
        assert!(seed_wallet("W", Chain::Mainnet, &secrets, &dup).is_err());
        assert!(seed_wallet("W", Chain::Mainnet, &secrets, &[]).is_err());
        assert!(seed_wallet("W", Chain::Mainnet, &secrets, &[spec("p2sh", 0, None)]).is_err());
        assert!(
            seed_wallet(
                "W",
                Chain::Mainnet,
                &secrets,
                &[spec("segwit", 0, Some("x/y"))]
            )
            .is_err()
        );
        // With a passphrase: another wallet.
        let other = HeldSeed::new(&m, "TREZOR", Chain::Mainnet).unwrap();
        assert!(other.passphrase && other.fingerprint != held.fingerprint);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn names() {
        for ok in ["A", "Demo wallet 1", "Ünïcødé ☃"] {
            check_name(ok).unwrap();
        }
        for bad in ["", " x", "x ", "a\nb", &"x".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }

    /// Accounts past the first ones: from a seed as its wallet has them,
    /// from a device only if it is the same one.
    #[test]
    fn more_accounts() {
        let m = bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let held = HeldSeed::new(&m, "", Chain::Mainnet).unwrap();
        let spec = |n: u32, path: Option<&str>| gallium_pipe::AccountSpec {
            script_type: "segwit".into(),
            account: n,
            path: path.map(String::from),
        };
        let wanted = wanted_accounts(&[spec(7, None)]).unwrap();
        let more = held.accounts_at(&wanted).unwrap();
        assert_eq!(more, vec![held.account_keys(8).unwrap()[7].clone()]);
        let w = seed_wallet(
            "w",
            Chain::Mainnet,
            &held.secrets().unwrap(),
            &[spec(7, None)],
        );
        let w = w.unwrap();
        let gallium_core::keys::KeychainKind::Account { xpub, .. } = &w.keychains()[0].kind else {
            panic!("an account");
        };
        assert_eq!(xpub.to_string(), more[0].xpub);
        assert!(wanted_accounts(&[]).is_err());
        assert!(wanted_accounts(&[spec(0, Some("m/0'"))]).is_err());
        assert!(wanted_accounts(&[spec(1 << 31, None)]).is_err());
        assert!(wanted_accounts(&vec![spec(0, None); 41]).is_err());

        let accounts = |h: &HeldSeed, n: u32| -> Vec<gallium_core::device::Account> {
            h.accounts_at(&[(ScriptType::P2wpkh, n)])
                .unwrap()
                .iter()
                .map(|k| gallium_core::device::Account {
                    script_type: ScriptType::P2wpkh,
                    key: gallium_core::device::AccountXpub {
                        fingerprint: k.fingerprint.parse().unwrap(),
                        path: k.path.parse().unwrap(),
                        xpub: k.xpub.parse().unwrap(),
                    },
                })
                .collect()
        };
        let mut dev = HeldSeed::from_device("ledger", accounts(&held, 0), Chain::Mainnet, false);
        assert!(dev.device_wallet("w", &[spec(5, None)]).is_err());
        for _ in 0..2 {
            assert_eq!(
                dev.add_device_accounts(accounts(&held, 5)).unwrap().len(),
                1
            );
            assert_eq!(dev.device_keys().len(), 2);
        }
        assert!(dev.device_wallet("w", &[spec(5, None)]).is_ok());
        let other = HeldSeed::new(&m, "other", Chain::Mainnet).unwrap();
        assert!(dev.add_device_accounts(accounts(&other, 6)).is_err());
        assert_eq!(dev.device_keys().len(), 2);
    }

    #[test]
    fn multisig_and_keys_wallets() {
        let dir = tmp();
        let seed = |w: &str| {
            HeldSeed::new(&bip39::Mnemonic::parse(w).unwrap(), "", Chain::Testnet4).unwrap()
        };
        let a = seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        );
        let b = seed("legal winner thank year wave sausage worth useful legal winner thank yellow");
        let c =
            seed("letter advice cage absurd amount doctor acoustic avoid letter advice cage above");
        let keys: Vec<String> = [&a, &b, &c]
            .iter()
            .map(|h| h.key_at("48'/1'/0'/2'").unwrap())
            .collect();
        assert!(keys[0].starts_with("[73c5da0a/48h/1h/0h/2h]tpub"));
        let desc = format!("wsh(sortedmulti(2,{}/<0;1>/*))", keys.join("/<0;1>/*,"));
        // Two of the seeds here; the third key elsewhere.
        let (mut w, secrets) = multisig_wallet("Vault", Chain::Testnet4, &desc, &[&a, &b]).unwrap();
        w.key_devices.insert(c.fingerprint.clone(), "trezor".into());
        // The signing test, each key alone.
        for (h, not) in [(&a, &b), (&b, &a)] {
            let test = |s: &HeldSeed| {
                crate::device::test_here(&w, Some(&h.fingerprint), &s.secrets().unwrap())
            };
            test(h).unwrap();
            assert!(test(not).is_err());
        }
        assert_eq!(secrets.masters().count(), 2);
        assert!(!w.is_watch_only());
        // A seed that is none of the keys is refused.
        let d = seed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");
        assert!(multisig_wallet("Vault", Chain::Testnet4, &desc, &[&d]).is_err());
        assert!(multisig_wallet("Vault", Chain::Testnet4, &desc, &[&a, &a]).is_err());
        let first = w.addr(w.peek_fresh(0, false).unwrap()).address.to_string();
        let mut ow = write_new(&dir, KdfParams::TEST, w, &secrets, 546, Some("pw")).unwrap();
        ow.update(ow.public().clone()).unwrap();
        let back = open(&ow.path, &ow.file, Some("pw"), KdfParams::TEST).unwrap();
        let bw = back.wallet().unwrap();
        assert_eq!(
            bw.addr(bw.peek_fresh(0, false).unwrap())
                .address
                .to_string(),
            first
        );
        assert_eq!(back.secrets().unwrap().unwrap().masters().count(), 2);
        // Closed: its device key's wallet is forgotten with the last
        // wallet using it.
        let mut ws = Wallets::new(dir.clone(), KdfParams::TEST);
        ws.open.insert(1, ow);
        ws.open.insert(2, back);
        assert_eq!(ws.close(1).unwrap(), []);
        assert_eq!(
            ws.close(2).unwrap(),
            [Fingerprint::from_str(&c.fingerprint).unwrap()]
        );

        // Kept keys.
        let k1 =
            bitcoin::PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy")
                .unwrap();
        let mut k2 = k1;
        k2.compressed = false;
        let h = HeldSeed::from_keys(vec![k1, k2], Chain::Testnet4).unwrap();
        let list = h.held_keys().unwrap();
        assert!(list[0].compressed && !list[1].compressed);
        let spec = |i: usize, t: &[&str]| gallium_pipe::KeySpec {
            pubkey: list[i].pubkey.clone(),
            script_types: t.iter().map(|s| s.to_string()).collect(),
        };
        let w = keys_wallet(
            "Keys",
            Chain::Testnet4,
            &h.secrets().unwrap(),
            &[spec(0, &["segwit", "legacy"]), spec(1, &["legacy"])],
        )
        .unwrap();
        assert_eq!(w.addresses().len(), 3);
        // The signing test: every address of both, and not without keys.
        crate::device::test_here(&w, None, &h.secrets().unwrap()).unwrap();
        assert!(crate::device::test_here(&w, None, &Secrets::empty()).is_err());
        // Uncompressed keys only as legacy; unknown keys refused.
        assert!(
            keys_wallet(
                "Keys",
                Chain::Testnet4,
                &h.secrets().unwrap(),
                &[spec(1, &["segwit"])]
            )
            .is_err()
        );
        let other = HeldSeed::from_keys(vec![], Chain::Testnet4).unwrap();
        assert!(
            keys_wallet(
                "Keys",
                Chain::Testnet4,
                &other.secrets().unwrap(),
                &[spec(0, &["segwit"])]
            )
            .is_err()
        );
    }
}
