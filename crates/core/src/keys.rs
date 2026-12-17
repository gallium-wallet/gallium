//! Keychains: where addresses and their private keys come from.

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpriv};
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{PrivateKey, PublicKey};

use crate::types::ScriptType;

pub type KeychainId = u32;

#[derive(Clone, Debug)]
pub enum KeychainKind {
    /// An HD account (e.g. m/84'/0'/0') with a receive (0) and change (1) chain.
    Account {
        account_xprv: Xpriv,
        /// Full path of the account from the master key.
        path: DerivationPath,
        master_fingerprint: Fingerprint,
        script_type: ScriptType,
    },
    /// A single imported private key, watched in one or more script types.
    Imported {
        key: PrivateKey,
        script_types: Vec<ScriptType>,
    },
}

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
}

impl Keychain {
    pub fn is_account(&self) -> bool {
        matches!(self.kind, KeychainKind::Account { .. })
    }

    pub fn script_type(&self) -> Option<ScriptType> {
        match &self.kind {
            KeychainKind::Account { script_type, .. } => Some(*script_type),
            KeychainKind::Imported { .. } => None,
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
            KeychainKind::Imported { key, .. } => {
                if key.compressed {
                    "imported key".into()
                } else {
                    "imported key (uncompressed)".into()
                }
            }
        }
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
            ) => {
                let p = acct.extend([
                    ChildNumber::from_normal_idx(change as u32).ok()?,
                    ChildNumber::from_normal_idx(index).ok()?,
                ]);
                Some((*master_fingerprint, p))
            }
            _ => None,
        }
    }

    /// The private key for an address of this keychain. Only called while
    /// signing; the result must not be kept.
    pub fn private_key(&self, secp: &Secp256k1<All>, path: AddrPath) -> Option<PrivateKey> {
        match (&self.kind, path) {
            (KeychainKind::Account { account_xprv, .. }, AddrPath::Derived { change, index }) => {
                let rel = [
                    ChildNumber::from_normal_idx(change as u32).ok()?,
                    ChildNumber::from_normal_idx(index).ok()?,
                ];
                let x = account_xprv.derive_priv(secp, &rel).ok()?;
                Some(x.to_priv())
            }
            (KeychainKind::Imported { key, .. }, AddrPath::Imported) => Some(*key),
            _ => None,
        }
    }

    pub fn public_key(&self, secp: &Secp256k1<All>, path: AddrPath) -> Option<PublicKey> {
        self.private_key(secp, path).map(|k| k.public_key(secp))
    }
}
