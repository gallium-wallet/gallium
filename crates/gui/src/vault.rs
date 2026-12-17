//! Where a wallet's secrets are while it is open.
//!
//! - `Open`: available without a password, encrypted in memory with a random
//!   session key (`SessionVault`). Unencrypted wallets, and encrypted ones
//!   in "unlock once" mode. Encrypted ones also keep the sealed form and the
//!   vault key, so changes (imported keys) can be re-sealed.
//! - `Locked`: only the sealed form; the password is needed for every use.

use illidium_core::persist::{SealedVault, VaultData, WalletData, legacy_secrets};
use illidium_core::secrets::{Secrets, SecretsData};
use illidium_core::types::Chain;
use illidium_store::{KdfParams, Key32, SessionVault};

pub enum Vault {
    Open {
        session: SessionVault,
        sealed: Option<(SealedVault, Key32)>,
    },
    Locked {
        sealed: SealedVault,
    },
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn network(d: &WalletData) -> bitcoin::Network {
    Chain::parse(&d.chain).unwrap_or(Chain::Mainnet).network()
}

impl Vault {
    fn plain(sd: &SecretsData) -> Result<Vault, String> {
        Ok(Vault::Open {
            session: SessionVault::new(sd).map_err(err)?,
            sealed: None,
        })
    }

    /// Seals `sd` under the password (new salt); keeps it unlocked or not.
    fn sealed(sd: &SecretsData, password: &str, keep_unlocked: bool) -> Result<Vault, String> {
        let key = Key32::new(password, KdfParams::STRONG).map_err(err)?;
        let sealed = illidium_store::seal_vault_with(sd, &key).map_err(err)?;
        Ok(if keep_unlocked {
            Vault::Open {
                session: SessionVault::new(sd).map_err(err)?,
                sealed: Some((sealed, key)),
            }
        } else {
            Vault::Locked { sealed }
        })
    }

    /// The vault of a new wallet. Slow with a password (Argon2): run off the UI thread.
    pub fn for_new(
        secrets: &Secrets,
        net: bitcoin::Network,
        password: Option<&str>,
        keep_unlocked: bool,
    ) -> Result<Vault, String> {
        let sd = secrets.to_data(net);
        match password {
            None => Vault::plain(&sd),
            Some(pw) => Vault::sealed(&sd, pw, keep_unlocked),
        }
    }

    /// The vault of an opened file. Version-1 files (secrets in the wallet
    /// data) are migrated. Slow with a password: run off the UI thread.
    pub fn from_file(
        d: &mut WalletData,
        password: Option<&str>,
        keep_unlocked: bool,
    ) -> Result<Vault, String> {
        // The legacy fields stay for `Wallet::restore` (it derives the
        // account xpubs from them once); they are never written again.
        if let Some(sd) = legacy_secrets(d) {
            return match password {
                Some(pw) => Vault::sealed(&sd, pw, keep_unlocked),
                None => Vault::plain(&sd),
            };
        }
        match d.vault.take() {
            Some(VaultData {
                plain: Some(sd), ..
            }) => Vault::plain(&sd),
            Some(VaultData {
                sealed: Some(sv), ..
            }) => {
                if keep_unlocked && let Some(pw) = password {
                    let (secrets, key) = illidium_store::open_vault(&sv, pw).map_err(err)?;
                    Ok(Vault::Open {
                        session: SessionVault::new(&secrets.to_data(network(d))).map_err(err)?,
                        sealed: Some((sv, key)),
                    })
                } else {
                    Ok(Vault::Locked { sealed: sv })
                }
            }
            _ => Vault::plain(&SecretsData::default()),
        }
    }

    pub fn encrypted(&self) -> bool {
        matches!(
            self,
            Vault::Locked { .. }
                | Vault::Open {
                    sealed: Some(_),
                    ..
                }
        )
    }

    pub fn locked(&self) -> bool {
        matches!(self, Vault::Locked { .. })
    }

    /// Secrets without asking for a password, when the vault is open.
    pub fn unlocked(&self) -> Option<Result<Secrets, String>> {
        match self {
            Vault::Open { session, .. } => Some(session.unlock().map_err(err)),
            Vault::Locked { .. } => None,
        }
    }

    /// The sealed form, for unlocking with a password.
    pub fn sealed_form(&self) -> Option<&SealedVault> {
        match self {
            Vault::Open { sealed, .. } => sealed.as_ref().map(|(s, _)| s),
            Vault::Locked { sealed } => Some(sealed),
        }
    }

    /// What goes into the wallet file.
    pub fn file_data(&self) -> Result<VaultData, String> {
        Ok(match self {
            Vault::Open {
                session,
                sealed: None,
            } => VaultData {
                plain: Some(session.data().map_err(err)?),
                sealed: None,
            },
            Vault::Open {
                sealed: Some((s, _)),
                ..
            }
            | Vault::Locked { sealed: s } => VaultData {
                plain: None,
                sealed: Some(s.clone()),
            },
        })
    }

    /// Stores changed secrets. `key`: the vault key, needed for a locked
    /// vault (the one just derived from the password).
    pub fn update(&mut self, sd: &SecretsData, key: Option<&Key32>) -> Result<(), String> {
        match self {
            Vault::Open { session, sealed } => {
                if let Some((s, k)) = sealed {
                    *s = illidium_store::seal_vault_with(sd, k).map_err(err)?;
                }
                *session = SessionVault::new(sd).map_err(err)?;
            }
            Vault::Locked { sealed } => {
                let k = key.ok_or("the vault key is needed to store the change")?;
                *sealed = illidium_store::seal_vault_with(sd, k).map_err(err)?;
            }
        }
        Ok(())
    }

    /// "Unlock once" mode: keep it unlocked after a password was entered.
    pub fn keep_unlocked(
        &mut self,
        secrets: &Secrets,
        key: Key32,
        net: bitcoin::Network,
    ) -> Result<(), String> {
        if let Vault::Locked { sealed } = self {
            *self = Vault::Open {
                session: SessionVault::new(&secrets.to_data(net)).map_err(err)?,
                sealed: Some((sealed.clone(), key)),
            };
        }
        Ok(())
    }

    /// Forgets the unlocked form of an encrypted vault.
    pub fn lock(&mut self) {
        if let Vault::Open {
            sealed: Some((s, _)),
            ..
        } = self
        {
            *self = Vault::Locked { sealed: s.clone() };
        }
    }
}

#[cfg(test)]
mod tests {
    use illidium_core::wallet::Wallet;

    use super::*;

    /// A file written before the vault existed (version 1) opens, keeps
    /// its addresses and moves its secrets into the vault.
    #[test]
    fn migrates_version_1() {
        let (w, secrets) = Wallet::demo(Chain::Mainnet);
        let sd = secrets.to_data(bitcoin::Network::Bitcoin);
        // Build the old JSON by hand: today's types never write these fields.
        let mut v = serde_json::to_value(w.snapshot("demo")).unwrap();
        v["version"] = 1.into();
        v["mnemonic"] = sd.mnemonic.clone().into();
        v["master"] = sd.master.clone().into();
        let mut wifs = sd.imported.clone().into_iter();
        for k in v["keychains"].as_array_mut().unwrap() {
            k["xpub"] = serde_json::Value::Null;
            k["fingerprint"] = serde_json::Value::Null;
            if k["kind"] == "imported" {
                k["pubkey"] = serde_json::Value::Null;
                k["wif"] = wifs.next().into();
            }
        }
        let mut d: WalletData = serde_json::from_value(v).unwrap();
        let vault = Vault::from_file(&mut d, None, false).unwrap();
        let (r, _) = Wallet::restore(&d, "demo").unwrap();
        let addrs = |w: &Wallet| {
            let mut v: Vec<String> = w
                .addresses()
                .iter()
                .map(|a| a.address.to_string())
                .collect();
            v.sort();
            v
        };
        assert_eq!(addrs(&r), addrs(&w));
        let back = vault.unlocked().unwrap().unwrap();
        assert_eq!(
            back.mnemonic.as_deref().map(|s| s.as_str()),
            sd.mnemonic.as_deref()
        );
        assert_eq!(back.imported.len(), 2);
        // Written again as version 2: no secrets outside the vault.
        let mut v2 = r.snapshot("demo");
        v2.vault = Some(vault.file_data().unwrap());
        let json = serde_json::to_string(&v2).unwrap();
        assert!(json.contains("\"version\":2"));
        let outside = json.replace(&serde_json::to_string(&v2.vault).unwrap(), "");
        assert!(!outside.contains("xprv") && !outside.contains(sd.mnemonic.as_deref().unwrap()));
    }
}
