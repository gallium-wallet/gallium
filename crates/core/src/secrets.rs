//! Secret key material, kept apart from the wallet.
//!
//! An open wallet holds only public data (account xpubs, public keys); it
//! works like a watch-only wallet. `Secrets` exist only for the moment an
//! operation needs them (signing, showing the seed, adding an account,
//! importing a key) and are wiped when dropped.
//!
//! Private keys are derived with [`derive_key`] and masters made with
//! [`master_key`]: what they return is wiped by its owner, and the stack
//! they used is cleared ([`scrub_stack`]).
//!
//! Freed memory is wiped by the processes' allocator
//! (`gallium_harden::Wiping`), copies made by libraries included. Copies on
//! the stack elsewhere, in the OS (swap, its own libraries) or in memory
//! still in use are out of our control.

use bitcoin::bip32::{self, ChildNumber, Xpriv};
use bitcoin::secp256k1::{Secp256k1, Signing};
use bitcoin::{Network, PrivateKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::electrum::{OldKeys, SeedType};

/// A saved Electrum seed type; an unknown one is refused.
fn seed_type(s: Option<&str>) -> Result<Option<SeedType>, String> {
    s.map(|s| SeedType::parse(s).ok_or_else(|| format!("unknown Electrum seed type {s:?}")))
        .transpose()
}

/// Extended and stretched keys are boxed: moving a `Secrets` then copies a
/// pointer, not the key, onto each caller's stack.
pub struct Secrets {
    pub mnemonic: Option<Zeroizing<String>>,
    /// The words are an Electrum seed of this type (else BIP39).
    pub electrum: Option<SeedType>,
    pub master: Option<Box<Xpriv>>,
    /// An old Electrum seed's keys (legacy, not BIP32): then the words
    /// are that seed and there is no `master`.
    pub old: Option<OldKeys>,
    /// Imported keys; matched to keychains by public key. Add with
    /// [`Secrets::add_keys`].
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
    pub master: Box<Xpriv>,
}

/// Clears an extended key, chain code included, with writes the compiler
/// may not leave out.
pub(crate) fn wipe(m: &mut Xpriv) {
    m.private_key.non_secure_erase();
    AsMut::<[u8]>::as_mut(&mut m.chain_code).zeroize();
}

/// Clears the stack just below the caller: what the functions it called
/// left there (a derivation's HMAC state, copies of keys returned).
#[inline(never)]
pub fn scrub_stack() {
    let mut below = [0u64; 4096];
    below.zeroize();
    std::hint::black_box(&below);
}

/// A derived extended private key, wiped when dropped.
pub struct DerivedKey(Xpriv);

impl std::ops::Deref for DerivedKey {
    type Target = Xpriv;
    fn deref(&self) -> &Xpriv {
        &self.0
    }
}

impl Drop for DerivedKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The private key at `path` under `master`. Use this, not
/// `Xpriv::derive_priv`, which leaves copies behind.
pub fn derive_key<C: Signing>(
    secp: &Secp256k1<C>,
    master: &Xpriv,
    path: &impl AsRef<[ChildNumber]>,
) -> Result<DerivedKey, bip32::Error> {
    let x = master.derive_priv(secp, path).map(DerivedKey);
    scrub_stack();
    x
}

/// BIP32's master key of `seed`; the caller wipes it (as [`Secrets`] do).
pub fn master_key(network: Network, seed: &[u8]) -> Result<Box<Xpriv>, bip32::Error> {
    let m = Xpriv::new_master(network, seed).map(Box::new);
    scrub_stack();
    m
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
            .as_deref()
            .into_iter()
            .chain(self.more.iter().map(|m| &*m.master))
    }

    /// Adds `other`'s seed(s) and keys to these (a multisig wallet made
    /// from several seeds).
    /// An old Electrum seed is only ever the first seed (it is no
    /// multisig key): taken when these hold none yet.
    /// Keys are copied, not moved out, so that `other` still has them to
    /// wipe when it is dropped here.
    pub fn absorb(&mut self, mut other: Secrets) {
        if !self.has_seed()
            && let Some(old) = &other.old
        {
            self.old = Some(old.duplicate());
            self.mnemonic = other.mnemonic.take();
            self.electrum = other.electrum.take();
        }
        if let Some(master) = other.master.clone() {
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
        for m in &mut other.more {
            self.more.push(MoreSeed {
                mnemonic: m.mnemonic.take(),
                electrum: m.electrum,
                master: m.master.clone(),
            });
        }
        self.add_keys(&other.imported);
    }

    /// Adds imported keys. A list that has to grow is copied and the old
    /// one wiped, which `Vec` would not do.
    pub fn add_keys(&mut self, keys: &[PrivateKey]) {
        let len = self.imported.len() + keys.len();
        if len > self.imported.capacity() {
            let mut grown = Vec::with_capacity(len.max(2 * self.imported.len()));
            grown.extend_from_slice(&self.imported);
            for k in &mut self.imported {
                k.inner.non_secure_erase();
            }
            self.imported = grown;
        }
        self.imported.extend_from_slice(keys);
    }

    pub fn to_data(&self, network: Network) -> SecretsData {
        let d = self.data(network);
        scrub_stack();
        d
    }

    #[inline(never)]
    fn data(&self, network: Network) -> SecretsData {
        SecretsData {
            mnemonic: self.mnemonic.as_ref().map(|m| m.to_string()),
            electrum: self.electrum.map(|t| t.name().to_string()),
            master: self.master.as_ref().map(|m| m.to_string()),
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
        let s = Secrets::parse(d);
        scrub_stack();
        s
    }

    #[inline(never)]
    fn parse(d: &SecretsData) -> Result<Self, String> {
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
        let mut imported = Vec::with_capacity(d.imported.len());
        for w in &d.imported {
            imported.push(PrivateKey::from_wif(w).map_err(|e| format!("imported key: {e}"))?);
        }
        Ok(Secrets {
            mnemonic: d.mnemonic.clone().map(Zeroizing::new),
            electrum,
            old,
            master: d
                .master
                .as_deref()
                .map(|m| Xpriv::from_str(m).map(Box::new))
                .transpose()
                .map_err(|e| format!("master key: {e}"))?,
            imported,
            more: d
                .more
                .iter()
                .map(|m| {
                    Ok(MoreSeed {
                        mnemonic: m.mnemonic.clone().map(Zeroizing::new),
                        electrum: seed_type(m.electrum.as_deref())?,
                        master: Xpriv::from_str(&m.master)
                            .map(Box::new)
                            .map_err(|e| format!("master key: {e}"))?,
                    })
                })
                .collect::<Result<_, String>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn master(n: u8) -> Box<Xpriv> {
        master_key(Network::Bitcoin, &[n; 32]).unwrap()
    }

    #[test]
    fn wiped_and_derived() {
        let secp = Secp256k1::new();
        let m = master(7);
        let path = bip32::DerivationPath::from_str("m/84'/0'/0'/0/5").unwrap();
        let k = derive_key(&secp, &m, &path).unwrap();
        assert_eq!(*k, m.derive_priv(&secp, &path).unwrap());
        let mut w = *k;
        wipe(&mut w);
        assert_eq!(w.chain_code, bip32::ChainCode::from([0u8; 32]));
        assert_ne!(w.private_key, k.private_key);
    }

    #[test]
    fn absorb_takes_every_seed_and_key() {
        let key = |n| PrivateKey::new(master(n).private_key, Network::Bitcoin);
        let words = |w: &str| Some(Zeroizing::new(w.to_string()));
        let mut a = Secrets::empty();
        a.add_keys(&[key(1)]);
        let mut b = Secrets::empty();
        (b.master, b.mnemonic) = (Some(master(2)), words("two"));
        b.more.push(MoreSeed {
            mnemonic: words("three"),
            electrum: None,
            master: master(3),
        });
        b.add_keys(&[key(4)]);
        let mut c = Secrets::empty();
        (c.master, c.mnemonic) = (Some(master(5)), words("five"));
        a.absorb(b);
        a.absorb(c);
        assert!(a.masters().eq([&*master(2), &*master(3), &*master(5)]));
        assert_eq!(a.imported, [key(1), key(4)]);
        let more: Vec<_> = a
            .more
            .iter()
            .map(|m| m.mnemonic.as_ref().unwrap().as_str())
            .collect();
        assert_eq!(
            (a.mnemonic.as_ref().unwrap().as_str(), more),
            ("two", vec!["three", "five"])
        );
    }
}
