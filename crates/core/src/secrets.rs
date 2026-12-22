//! Secret key material, kept apart from the wallet.
//!
//! An open wallet holds only public data (account xpubs, public keys); it
//! works like a watch-only wallet. `Secrets` exist only for the moment an
//! operation needs them (signing, showing the seed, adding an account,
//! importing a key) and are wiped when dropped.
//!
//! Wiping is best effort: it clears these values, but copies made by the
//! allocator, the OS (swap) or the GUI toolkit are out of our control.

use bitcoin::bip32::Xpriv;
use bitcoin::{Network, PrivateKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::electrum::{OldKeys, SeedType};

/// A saved Electrum seed type; an unknown one is refused.
fn seed_type(s: Option<&str>) -> Result<Option<SeedType>, String> {
    s.map(|s| SeedType::parse(s).ok_or_else(|| format!("unknown Electrum seed type {s:?}")))
        .transpose()
}

pub struct Secrets {
    pub mnemonic: Option<Zeroizing<String>>,
    /// The words are an Electrum seed of this type (else BIP39).
    pub electrum: Option<SeedType>,
    pub master: Option<Xpriv>,
    /// An old Electrum seed's keys (legacy, not BIP32): then the words
    /// are that seed and there is no `master`.
    pub old: Option<OldKeys>,
    /// Imported keys; matched to keychains by public key.
    pub imported: Vec<PrivateKey>,
    /// More seeds, for multisig wallets holding several of their keys
    /// (matched to keys by master fingerprint).
    pub more: Vec<MoreSeed>,
}

/// A further seed of a multisig wallet.
pub struct MoreSeed {
    /// BIP39 words; none for a seed from Shamir shares.
    pub mnemonic: Option<Zeroizing<String>>,
    /// The words are an Electrum seed of this type.
    pub electrum: Option<SeedType>,
    pub master: Xpriv,
}

fn wipe(m: &mut Xpriv) {
    m.private_key.non_secure_erase();
    m.chain_code = bitcoin::bip32::ChainCode::from([0u8; 32]);
}

impl Drop for Secrets {
    fn drop(&mut self) {
        if let Some(m) = &mut self.master {
            wipe(m);
        }
        for k in &mut self.imported {
            k.inner.non_secure_erase();
        }
        for s in &mut self.more {
            wipe(&mut s.master);
        }
    }
}

/// Serializable form (WIF / xprv strings), zeroized on drop.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SecretsData {
    pub mnemonic: Option<String>,
    /// Electrum's name for the seed type ([`SeedType::name`]) when the
    /// words are an Electrum seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub electrum: Option<String>,
    pub master: Option<String>,
    /// An old Electrum seed's stretched key, as an uncompressed WIF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    pub imported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more: Vec<MoreSeedData>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct MoreSeedData {
    pub mnemonic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub electrum: Option<String>,
    pub master: String,
}

impl Drop for MoreSeedData {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
        self.master.zeroize();
    }
}

impl Drop for SecretsData {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
        self.master.zeroize();
        self.old.zeroize();
        for s in &mut self.imported {
            s.zeroize();
        }
    }
}

impl std::fmt::Debug for SecretsData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretsData(..)")
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

impl Secrets {
    pub fn empty() -> Self {
        Secrets {
            mnemonic: None,
            electrum: None,
            master: None,
            old: None,
            imported: Vec::new(),
            more: Vec::new(),
        }
    }

    /// Whether these hold a seed: a BIP32 master, or an old Electrum
    /// seed's keys.
    pub fn has_seed(&self) -> bool {
        self.master.is_some() || self.old.is_some()
    }

    /// The first seed's fingerprint: its master's, or for an old
    /// Electrum seed Electrum's (of its master public key).
    pub fn fingerprint(&self) -> Option<bitcoin::bip32::Fingerprint> {
        let secp = bitcoin::secp256k1::Secp256k1::signing_only();
        self.master
            .as_ref()
            .map(|m| m.fingerprint(&secp))
            .or_else(|| self.old.as_ref().map(|o| o.mpk.fingerprint()))
    }

    /// Every master key: the first seed's and the further ones'.
    pub fn masters(&self) -> impl Iterator<Item = &Xpriv> {
        self.master
            .iter()
            .chain(self.more.iter().map(|m| &m.master))
    }

    /// Adds `other`'s seed(s) and keys to these (a multisig wallet made
    /// from several seeds).
    /// An old Electrum seed is only ever the first seed (it is no
    /// multisig key): taken when these hold none yet.
    pub fn absorb(&mut self, mut other: Secrets) {
        if !self.has_seed()
            && let Some(old) = other.old.take()
        {
            self.old = Some(old);
            self.mnemonic = other.mnemonic.take();
            self.electrum = other.electrum.take();
        }
        if let Some(master) = other.master.take() {
            if !self.has_seed() {
                self.master = Some(master);
                self.mnemonic = other.mnemonic.take();
                self.electrum = other.electrum.take();
            } else {
                self.more.push(MoreSeed {
                    mnemonic: other.mnemonic.take(),
                    electrum: other.electrum.take(),
                    master,
                });
            }
        }
        self.more.append(&mut other.more);
        self.imported.append(&mut other.imported);
    }

    pub fn to_data(&self, network: Network) -> SecretsData {
        SecretsData {
            mnemonic: self.mnemonic.as_ref().map(|m| m.to_string()),
            electrum: self.electrum.map(|t| t.name().to_string()),
            master: self.master.map(|m| m.to_string()),
            old: self.old.as_ref().map(|o| o.to_wif().to_string()),
            imported: self
                .imported
                .iter()
                .map(|k| {
                    let mut k = *k;
                    k.network = network.into();
                    k.to_wif()
                })
                .collect(),
            more: self
                .more
                .iter()
                .map(|m| MoreSeedData {
                    mnemonic: m.mnemonic.as_ref().map(|w| w.to_string()),
                    electrum: m.electrum.map(|t| t.name().to_string()),
                    master: m.master.to_string(),
                })
                .collect(),
        }
    }

    pub fn from_data(d: &SecretsData) -> Result<Self, String> {
        use std::str::FromStr;
        let electrum = seed_type(d.electrum.as_deref())?;
        let old = d
            .old
            .as_deref()
            .map(|w| {
                OldKeys::from_wif(&bitcoin::secp256k1::Secp256k1::signing_only(), w)
                    .map_err(|e| format!("old Electrum seed key: {e}"))
            })
            .transpose()?;
        if old.is_some() != (electrum == Some(SeedType::Old))
            || (old.is_some() && d.master.is_some())
        {
            return Err("an old Electrum seed needs its key and no master key".into());
        }
        Ok(Secrets {
            mnemonic: d.mnemonic.clone().map(Zeroizing::new),
            electrum,
            old,
            master: d
                .master
                .as_deref()
                .map(Xpriv::from_str)
                .transpose()
                .map_err(|e| format!("master key: {e}"))?,
            imported: d
                .imported
                .iter()
                .map(|w| PrivateKey::from_wif(w).map_err(|e| format!("imported key: {e}")))
                .collect::<Result<_, _>>()?,
            more: d
                .more
                .iter()
                .map(|m| {
                    Ok(MoreSeed {
                        mnemonic: m.mnemonic.clone().map(Zeroizing::new),
                        electrum: seed_type(m.electrum.as_deref())?,
                        master: Xpriv::from_str(&m.master)
                            .map_err(|e| format!("master key: {e}"))?,
                    })
                })
                .collect::<Result<_, String>>()?,
        })
    }
}
