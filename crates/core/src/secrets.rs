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

pub struct Secrets {
    pub mnemonic: Option<Zeroizing<String>>,
    pub master: Option<Xpriv>,
    /// Imported keys; matched to keychains by public key.
    pub imported: Vec<PrivateKey>,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        if let Some(m) = &mut self.master {
            m.private_key.non_secure_erase();
            m.chain_code = bitcoin::bip32::ChainCode::from([0u8; 32]);
        }
        for k in &mut self.imported {
            k.inner.non_secure_erase();
        }
    }
}

/// Serializable form (WIF / xprv strings), zeroized on drop.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SecretsData {
    pub mnemonic: Option<String>,
    pub master: Option<String>,
    pub imported: Vec<String>,
}

impl Drop for SecretsData {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
        self.master.zeroize();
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
            master: None,
            imported: Vec::new(),
        }
    }

    pub fn to_data(&self, network: Network) -> SecretsData {
        SecretsData {
            mnemonic: self.mnemonic.as_ref().map(|m| m.to_string()),
            master: self.master.map(|m| m.to_string()),
            imported: self
                .imported
                .iter()
                .map(|k| {
                    let mut k = *k;
                    k.network = network.into();
                    k.to_wif()
                })
                .collect(),
        }
    }

    pub fn from_data(d: &SecretsData) -> Result<Self, String> {
        use std::str::FromStr;
        Ok(Secrets {
            mnemonic: d.mnemonic.clone().map(Zeroizing::new),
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
        })
    }
}
