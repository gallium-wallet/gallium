//! Keychains: where addresses come from. They hold public keys only; the
//! matching private keys are looked up in `Secrets` when signing.

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{Address, PrivateKey, PublicKey};

use crate::electrum::OldMpk;
use crate::secrets::Secrets;
use crate::types::ScriptType;

pub type KeychainId = u32;

#[derive(Clone, Debug)]
pub enum KeychainKind {
    /// An HD account (e.g. m/84'/0'/0') with a receive (0) and change (1) chain.
    Account {
        xpub: Xpub,
        /// Full path of the account from the master key.
        path: DerivationPath,
        master_fingerprint: Fingerprint,
        script_type: ScriptType,
    },
    /// A single imported key, watched in one or more script types.
    Imported {
        pubkey: PublicKey,
        script_types: Vec<ScriptType>,
    },
    /// A single address, watched only: no key is known, nothing can sign.
    Watched { address: Address },
    /// A multisig account: receive and change chains like an HD account,
    /// each address from all of its keys.
    Multisig(crate::multisig::Policy),
    /// An old Electrum seed's wallet (1.x, legacy): not BIP32. Receive
    /// and change chains of uncompressed P2PKH keys in Electrum's old
    /// sequence from its master public key. In a PSBT a key's origin is
    /// written as Electrum writes it: the master public key's
    /// fingerprint, then `change/index`.
    ElectrumOld { mpk: OldMpk },
}

/// How an old Electrum seed's keychain is named and shown: legacy.
pub const ELECTRUM_OLD_NAME: &str = "Electrum old seed (legacy)";

#[derive(Clone, Debug)]
pub struct Keychain {
    pub id: KeychainId,
    pub name: String,
    pub kind: KeychainKind,
    /// Number of derived addresses on [receive, change] (lookahead included).
    pub derived: [u32; 2],
}

/// Where in its keychain an address comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddrPath {
    Derived { change: bool, index: u32 },
    Imported,
    Watched,
}

fn rel(change: bool, index: u32) -> Option<[ChildNumber; 2]> {
    Some([
        ChildNumber::from_normal_idx(change as u32).ok()?,
        ChildNumber::from_normal_idx(index).ok()?,
    ])
}

impl Keychain {
    /// An HD keychain (single-key account or multisig): receive and
    /// change chains.
    pub fn is_account(&self) -> bool {
        matches!(
            self.kind,
            KeychainKind::Account { .. }
                | KeychainKind::Multisig(_)
                | KeychainKind::ElectrumOld { .. }
        )
    }

    pub fn is_multisig(&self) -> bool {
        matches!(self.kind, KeychainKind::Multisig(_))
    }

    pub fn policy(&self) -> Option<&crate::multisig::Policy> {
        match &self.kind {
            KeychainKind::Multisig(p) => Some(p),
            _ => None,
        }
    }

    pub fn script_type(&self) -> Option<ScriptType> {
        match &self.kind {
            KeychainKind::Account { script_type, .. } => Some(*script_type),
            KeychainKind::Multisig(p) => Some(p.script_type),
            KeychainKind::ElectrumOld { .. } => Some(ScriptType::P2pkh),
            KeychainKind::Imported { .. } | KeychainKind::Watched { .. } => None,
        }
    }

    /// The address at `change`/`index` of an HD keychain, and its public
    /// key (none for multisig: it has several).
    pub fn derive_address(
        &self,
        secp: &Secp256k1<All>,
        change: bool,
        index: u32,
        network: bitcoin::Network,
    ) -> Option<(Address, Option<PublicKey>)> {
        match &self.kind {
            KeychainKind::Account { .. } | KeychainKind::ElectrumOld { .. } => {
                let pk = self.public_key(secp, AddrPath::Derived { change, index })?;
                Some((self.script_type()?.address(secp, &pk, network)?, Some(pk)))
            }
            KeychainKind::Multisig(p) => Some((p.address(secp, change, index, network)?, None)),
            _ => None,
        }
    }

    /// Human-readable origin: the derivation path or "imported key".
    pub fn origin(&self) -> String {
        match &self.kind {
            KeychainKind::Account {
                path,
                master_fingerprint,
                ..
            } => format!("[{master_fingerprint}] m/{path}"),
            KeychainKind::Imported { pubkey, .. } => {
                if pubkey.compressed {
                    "imported key".into()
                } else {
                    "imported key (uncompressed)".into()
                }
            }
            KeychainKind::Watched { .. } => "watched address (no key)".into(),
            KeychainKind::Multisig(p) => {
                let fps: Vec<String> = p.keys.iter().map(|k| k.fingerprint.to_string()).collect();
                format!("multisig {} [{}]", p.size(), fps.join(", "))
            }
            KeychainKind::ElectrumOld { mpk } => {
                format!("legacy: Electrum old seed [{}]", mpk.fingerprint())
            }
        }
    }

    /// An old Electrum seed's keychain (legacy).
    pub fn is_electrum_old(&self) -> bool {
        matches!(self.kind, KeychainKind::ElectrumOld { .. })
    }

    /// Full derivation path of an address from the master key, if HD.
    pub fn full_path(&self, path: AddrPath) -> Option<(Fingerprint, DerivationPath)> {
        match (&self.kind, path) {
            (
                KeychainKind::Account {
                    path: acct,
                    master_fingerprint,
                    ..
                },
                AddrPath::Derived { change, index },
            ) => Some((*master_fingerprint, acct.extend(rel(change, index)?))),
            (KeychainKind::ElectrumOld { mpk }, AddrPath::Derived { change, index }) => Some((
                mpk.fingerprint(),
                DerivationPath::from(rel(change, index)?.to_vec()),
            )),
            _ => None,
        }
    }

    /// Where an address comes from, as shown: `[fingerprint] m/…`, an old
    /// Electrum seed's origin and `change/index` (not BIP32: no `m/`),
    /// or the keychain's origin.
    pub fn path_text(&self, path: AddrPath) -> String {
        match (&self.kind, path) {
            (KeychainKind::ElectrumOld { .. }, AddrPath::Derived { change, index }) => {
                format!("{} {}/{index}", self.origin(), change as u8)
            }
            _ => self
                .full_path(path)
                .map(|(fp, p)| format!("[{fp}] m/{p}"))
                .unwrap_or_else(|| self.origin()),
        }
    }

    /// The public key of an address: no secrets needed.
    pub fn public_key(&self, secp: &Secp256k1<All>, path: AddrPath) -> Option<PublicKey> {
        match (&self.kind, path) {
            (KeychainKind::Account { xpub, .. }, AddrPath::Derived { change, index }) => {
                let x = xpub.derive_pub(secp, &rel(change, index)?).ok()?;
                Some(PublicKey::new(x.public_key))
            }
            (KeychainKind::Imported { pubkey, .. }, AddrPath::Imported) => Some(*pubkey),
            (KeychainKind::ElectrumOld { mpk }, AddrPath::Derived { change, index }) => {
                // Electrum's old sequence takes indexes up to 2^32; ours
                // stay below 2^31 like BIP32's.
                rel(change, index)?;
                mpk.public_key(secp, change, index)
            }
            _ => None,
        }
    }

    /// The private key for an address, from `secrets`. Only called while
    /// signing; the caller wipes the result after use.
    pub fn private_key(
        &self,
        secp: &Secp256k1<All>,
        path: AddrPath,
        secrets: &Secrets,
    ) -> Option<PrivateKey> {
        match (&self.kind, path) {
            (KeychainKind::Account { .. }, AddrPath::Derived { .. }) => {
                let (_, full) = self.full_path(path)?;
                let mut x = secrets.master.as_ref()?.derive_priv(secp, &full).ok()?;
                let k = x.to_priv();
                x.private_key.non_secure_erase();
                Some(k)
            }
            (KeychainKind::Imported { pubkey, .. }, AddrPath::Imported) => secrets
                .imported
                .iter()
                .find(|k| k.public_key(secp) == *pubkey)
                .copied(),
            (KeychainKind::ElectrumOld { mpk }, AddrPath::Derived { change, index }) => {
                let old = secrets.old.as_ref().filter(|o| o.mpk == *mpk)?;
                rel(change, index)?;
                old.private_key(change, index)
            }
            _ => None,
        }
    }
}
