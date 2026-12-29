//! Where a wallet's secrets are while it is open in the signer.
//!
//! - `Open`: available without a password, encrypted in memory with a random
//!   session key (`SessionVault`). Unencrypted wallets, and encrypted ones
//!   after their password was entered. Encrypted ones also keep the sealed
//!   form and the vault key, so changes (imported keys) can be re-sealed.
//! - `Locked`: only the sealed form; the next use asks for the password.

use gallium_core::persist::{SealedVault, VaultData, WalletData, legacy_secrets};
use gallium_core::secrets::{Secrets, SecretsData};
use gallium_core::types::Chain;
use gallium_store::{KdfParams, SessionVault, VaultKey};

pub enum Vault {
    Open {
        session: SessionVault,
        sealed: Option<(SealedVault, VaultKey)>,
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
    fn sealed(
        sd: &SecretsData,
        password: &str,
        keep_unlocked: bool,
        kdf: KdfParams,
    ) -> Result<Vault, String> {
        let (sealed, key) = gallium_store::new_vault(sd, password, kdf, b"").map_err(err)?;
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
        kdf: KdfParams,
    ) -> Result<Vault, String> {
        let sd = secrets.to_data(net);
        match password {
            None => Vault::plain(&sd),
            Some(pw) => Vault::sealed(&sd, pw, keep_unlocked, kdf),
        }
    }

    /// The vault of an opened file. Version-1 files (secrets in the wallet
    /// data) are migrated. Slow with a password: run off the UI thread.
    pub fn from_file(
        d: &mut WalletData,
        password: Option<&str>,
        keep_unlocked: bool,
        kdf: KdfParams,
    ) -> Result<Vault, String> {
        // The legacy fields stay for `Wallet::restore` (it derives the
        // account xpubs from them once); they are never written again.
        if let Some(sd) = legacy_secrets(d) {
            return match password {
                Some(pw) => Vault::sealed(&sd, pw, keep_unlocked, kdf),
                None => Vault::plain(&sd),
            };
        }
        match d.vault.take() {
            Some(VaultData {
                plain: Some(sd), ..
            }) => Vault::plain(&sd),
            // Written before slots: re-sealed with them now (the file is
            // rewritten with the next save).
            Some(VaultData {
                sealed: Some(sv), ..
            }) if sv.v1.is_some() => {
                let pw = password.ok_or("the password is needed to open these keys")?;
                let sd = gallium_store::open_vault_v1(&sv, pw).map_err(err)?;
                Vault::sealed(&sd, pw, keep_unlocked, kdf)
            }
            Some(VaultData {
                sealed: Some(sv), ..
            }) => {
                if keep_unlocked && let Some(pw) = password {
                    let (secrets, key) = gallium_store::open_vault(&sv, pw, b"").map_err(err)?;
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
    pub fn update(&mut self, sd: &SecretsData, key: Option<&VaultKey>) -> Result<(), String> {
        match self {
            Vault::Open { session, sealed } => {
                if let Some((s, k)) = sealed {
                    *s = gallium_store::reseal_vault(s, sd, k, b"").map_err(err)?;
                }
                *session = SessionVault::new(sd).map_err(err)?;
            }
            Vault::Locked { sealed } => {
                let k = key.ok_or("the vault key is needed to store the change")?;
                *sealed = gallium_store::reseal_vault(sealed, sd, k, b"").map_err(err)?;
            }
        }
        Ok(())
    }

    /// "Unlock once" mode: keep it unlocked after a password was entered.
    pub fn keep_unlocked(
        &mut self,
        secrets: &Secrets,
        key: VaultKey,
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
    use gallium_core::wallet::Wallet;

    use super::*;

    /// A vault sealed before slots is re-sealed with them on opening.
    #[test]
    fn reseals_vault_v1() {
        let (w, secrets) = Wallet::demo(Chain::Mainnet);
        let sd = secrets.to_data(bitcoin::Network::Bitcoin);
        // A version-1 vault: the new one's fields, sealed the old way.
        let (mut sv, _) = gallium_store::new_vault(&sd, "pw", KdfParams::TEST, b"").unwrap();
        let old = old_seal(&sd, "pw");
        sv.ct = old.0;
        sv.nonce = old.1;
        sv.slots.clear();
        sv.v1 = Some(old.2);
        let mut d = w.snapshot("demo");
        d.vault = Some(VaultData {
            plain: None,
            sealed: Some(sv),
        });
        assert!(Vault::from_file(&mut d.clone(), Some("nope"), true, KdfParams::TEST).is_err());
        let v = Vault::from_file(&mut d, Some("pw"), false, KdfParams::TEST).unwrap();
        let sealed = v.sealed_form().unwrap();
        assert!(sealed.v1.is_none() && sealed.opens_with_password());
        let (back, _) = gallium_store::open_vault(sealed, "pw", b"").unwrap();
        assert_eq!(
            back.mnemonic.as_deref().map(|s| s.as_str()),
            sd.mnemonic.as_deref()
        );
    }

    /// Seals as version 1 did: (ct, nonce, kdf) in base64.
    fn old_seal(sd: &SecretsData, pw: &str) -> (String, String, gallium_core::persist::VaultV1) {
        use base64::Engine;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let b64 = base64::engine::general_purpose::STANDARD;
        let salt = [7u8; 16];
        let mut key = [0u8; 32];
        argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(64, 1, 1, Some(32)).unwrap(),
        )
        .hash_password_into(pw.as_bytes(), &salt, &mut key)
        .unwrap();
        let nonce = [9u8; 24];
        let ct = chacha20poly1305::XChaCha20Poly1305::new(&key.into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &serde_json::to_vec(sd).unwrap(),
                    aad: b"gallium-vault-v1",
                },
            )
            .unwrap();
        (
            b64.encode(ct),
            b64.encode(nonce),
            gallium_core::persist::VaultV1 {
                kdf: "argon2id".into(),
                m_kib: 64,
                t: 1,
                p: 1,
                salt: b64.encode(salt),
            },
        )
    }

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
        let vault = Vault::from_file(&mut d, None, false, KdfParams::TEST).unwrap();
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
