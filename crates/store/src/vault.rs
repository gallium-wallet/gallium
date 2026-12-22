//! Vaults: secrets sealed under a random vault key, the key sealed in
//! slots (see `gallium_core::persist::SealedVault`).
//!
//! Opening a slot gives the vault key; with it the secrets can be read
//! and re-sealed after a change without asking again. Slots can be added
//! and removed with the vault key alone, so changing a password or adding
//! a second unlocker never re-encrypts the secrets under a new key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use gallium_core::persist::{Factor, SealedVault, Slot};
use gallium_core::secrets::{Secrets, SecretsData};
use zeroize::Zeroizing;

use crate::{KdfParams, Key32, StoreError, random, xopen, xseal};

const VAULT_AAD: &[u8] = b"gallium-vault-v2";
const SLOT_AAD: &[u8] = b"gallium-slot-v1";
const CIPHER: &str = "xchacha20poly1305";

/// The random key a vault's secrets are sealed with. Wiped on drop.
#[derive(Clone)]
pub struct VaultKey(Zeroizing<[u8; 32]>);

impl VaultKey {
    fn random() -> Result<VaultKey, StoreError> {
        Ok(VaultKey(Zeroizing::new(random::<32>()?)))
    }
}

fn b64<const N: usize>(s: &str) -> Result<[u8; N], StoreError> {
    B64.decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(StoreError::Format)
}

fn aad(context: &[u8]) -> Vec<u8> {
    [VAULT_AAD, context].concat()
}

/// A slot opened by `password` alone.
pub fn password_slot(
    key: &VaultKey,
    password: &str,
    params: KdfParams,
) -> Result<Slot, StoreError> {
    let k = Key32::new(password, params)?;
    let nonce = random::<24>()?;
    let wrapped = xseal(&k.key, nonce, &key.0[..], SLOT_AAD)?;
    Ok(Slot {
        factors: vec![Factor::Password {
            kdf: "argon2id".into(),
            m_kib: params.m_kib,
            t: params.t,
            p: params.p,
            salt: B64.encode(k.salt),
        }],
        nonce: B64.encode(nonce),
        wrapped: B64.encode(wrapped),
    })
}

/// The vault key from a password-only slot, if `password` is its own.
fn open_password_slot(slot: &Slot, password: &str) -> Result<Option<VaultKey>, StoreError> {
    let [
        Factor::Password {
            kdf,
            m_kib,
            t,
            p,
            salt,
        },
    ] = slot.factors.as_slice()
    else {
        return Ok(None);
    };
    if kdf != "argon2id" {
        return Err(StoreError::Format);
    }
    let params = KdfParams {
        m_kib: *m_kib,
        t: *t,
        p: *p,
    };
    let k = Key32::derive(password, b64(salt)?, params)?;
    let wrapped = B64.decode(&slot.wrapped).map_err(|_| StoreError::Format)?;
    match xopen(&k.key, b64(&slot.nonce)?, &wrapped, SLOT_AAD) {
        Ok(plain) => {
            let key: [u8; 32] = plain[..].try_into().map_err(|_| StoreError::Format)?;
            Ok(Some(VaultKey(Zeroizing::new(key))))
        }
        Err(StoreError::Decrypt) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Seals `secrets` under `key`, with `slots`. `context` is bound to the
/// ciphertext (a key file's header; empty inside a wallet file, whose
/// envelope authenticates everything).
pub fn seal_secrets(
    secrets: &SecretsData,
    key: &VaultKey,
    slots: Vec<Slot>,
    context: &[u8],
) -> Result<SealedVault, StoreError> {
    let nonce = random::<24>()?;
    let plain =
        Zeroizing::new(serde_json::to_vec(secrets).map_err(|e| StoreError::Data(e.to_string()))?);
    let ct = xseal(&key.0, nonce, &plain, &aad(context))?;
    Ok(SealedVault {
        cipher: CIPHER.into(),
        nonce: B64.encode(nonce),
        ct: B64.encode(ct),
        slots,
        v1: None,
    })
}

/// The secrets of a vault written before slots (sealed straight under
/// the password's Argon2 key), to re-seal them with slots. *Slow*.
pub fn open_vault_v1(v: &SealedVault, password: &str) -> Result<SecretsData, StoreError> {
    let old = v.v1.as_ref().ok_or(StoreError::Format)?;
    if old.kdf != "argon2id" || v.cipher != CIPHER {
        return Err(StoreError::Format);
    }
    let params = KdfParams {
        m_kib: old.m_kib,
        t: old.t,
        p: old.p,
    };
    let k = Key32::derive(password, b64(&old.salt)?, params)?;
    let ct = B64.decode(&v.ct).map_err(|_| StoreError::Format)?;
    let plain = xopen(&k.key, b64(&v.nonce)?, &ct, b"gallium-vault-v1")?;
    serde_json::from_slice(&plain).map_err(|e| StoreError::Data(e.to_string()))
}

/// A new vault (new random key) with one password slot. *Slow* (Argon2).
pub fn new_vault(
    secrets: &SecretsData,
    password: &str,
    params: KdfParams,
    context: &[u8],
) -> Result<(SealedVault, VaultKey), StoreError> {
    let key = VaultKey::random()?;
    let slot = password_slot(&key, password, params)?;
    Ok((seal_secrets(secrets, &key, vec![slot], context)?, key))
}

/// The same vault (key and slots) holding changed secrets.
pub fn reseal_vault(
    v: &SealedVault,
    secrets: &SecretsData,
    key: &VaultKey,
    context: &[u8],
) -> Result<SealedVault, StoreError> {
    seal_secrets(secrets, key, v.slots.clone(), context)
}

/// The most slots a vault may have: each password slot tried costs an
/// Argon2 run, and the count is read before anything is authenticated.
pub const MAX_SLOTS: usize = 16;

/// The vault key from the first password slot `password` opens.
/// *Slow*: Argon2 once per password slot tried.
pub fn vault_key(v: &SealedVault, password: &str) -> Result<VaultKey, StoreError> {
    if v.slots.len() > MAX_SLOTS {
        return Err(StoreError::TooCostly);
    }
    for slot in &v.slots {
        if let Some(k) = open_password_slot(slot, password)? {
            return Ok(k);
        }
    }
    Err(StoreError::Decrypt)
}

/// Opens a vault with a password; also returns the vault key (for
/// re-sealing after a change while the wallet stays unlocked).
pub fn open_vault(
    v: &SealedVault,
    password: &str,
    context: &[u8],
) -> Result<(Secrets, VaultKey), StoreError> {
    let key = vault_key(v, password)?;
    let secrets = open_vault_with(v, &key, context)?;
    Ok((secrets, key))
}

pub fn open_vault_with(
    v: &SealedVault,
    key: &VaultKey,
    context: &[u8],
) -> Result<Secrets, StoreError> {
    let d = vault_data(v, key, context)?;
    Secrets::from_data(&d).map_err(StoreError::Data)
}

/// The secrets as data (for re-sealing or moving them).
pub fn vault_data(
    v: &SealedVault,
    key: &VaultKey,
    context: &[u8],
) -> Result<SecretsData, StoreError> {
    if v.cipher != CIPHER {
        return Err(StoreError::Format);
    }
    let ct = B64.decode(&v.ct).map_err(|_| StoreError::Format)?;
    let plain = xopen(&key.0, b64(&v.nonce)?, &ct, &aad(context))?;
    serde_json::from_slice(&plain).map_err(|e| StoreError::Data(e.to_string()))
}

/// Secrets kept in memory between uses, encrypted with a random key made
/// for this session. Not protection against code that can read this
/// process's memory (the key is there too), but the seed words and keys
/// do not appear in plain form in memory, swap or crash dumps, so simple
/// scanners do not find them.
pub struct SessionVault {
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 24],
    ct: Vec<u8>,
}

impl SessionVault {
    pub fn new(secrets: &SecretsData) -> Result<SessionVault, StoreError> {
        let key = Zeroizing::new(random::<32>()?);
        let nonce = random::<24>()?;
        let plain = Zeroizing::new(
            serde_json::to_vec(secrets).map_err(|e| StoreError::Data(e.to_string()))?,
        );
        let ct = xseal(&key, nonce, &plain, b"session")?;
        Ok(SessionVault { key, nonce, ct })
    }

    /// The secrets, for one operation; dropped (wiped) right after.
    pub fn unlock(&self) -> Result<Secrets, StoreError> {
        let d = self.data()?;
        Secrets::from_data(&d).map_err(StoreError::Data)
    }

    pub fn data(&self) -> Result<SecretsData, StoreError> {
        let plain = xopen(&self.key, self.nonce, &self.ct, b"session")?;
        serde_json::from_slice(&plain).map_err(|e| StoreError::Data(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use gallium_core::types::Chain;
    use gallium_core::wallet::Wallet;

    use super::*;

    /// A vault from before slots opens with its password.
    #[test]
    fn reads_v1() {
        let (_, secrets) = Wallet::demo(Chain::Mainnet);
        let sd = secrets.to_data(bitcoin::Network::Bitcoin);
        let k = Key32::new("pw", KdfParams::TEST).unwrap();
        let nonce = random::<24>().unwrap();
        let plain = serde_json::to_vec(&sd).unwrap();
        let ct = xseal(&k.key, nonce, &plain, b"gallium-vault-v1").unwrap();
        // As version 1 wrote it.
        let json = serde_json::json!({
            "kdf": "argon2id", "m_kib": 64, "t": 1, "p": 1,
            "salt": B64.encode(k.salt), "cipher": "xchacha20poly1305",
            "nonce": B64.encode(nonce), "ct": B64.encode(ct),
        });
        let v: SealedVault = serde_json::from_value(json).unwrap();
        assert!(v.v1.is_some() && v.slots.is_empty());
        assert!(open_vault_v1(&v, "nope").is_err());
        assert!(vault_key(&v, "pw").is_err(), "no slots to open");
        let back = open_vault_v1(&v, "pw").unwrap();
        assert_eq!(back.mnemonic, sd.mnemonic);
        // New vaults write no v1 fields.
        let (new, _) = new_vault(&sd, "pw", KdfParams::TEST, b"").unwrap();
        assert!(serde_json::to_value(&new).unwrap().get("salt").is_none());
    }

    #[test]
    fn slots() {
        let (_, secrets) = Wallet::demo(Chain::Mainnet);
        let sd = secrets.to_data(bitcoin::Network::Bitcoin);
        let words = sd.mnemonic.clone().unwrap();
        let (sealed, key) = new_vault(&sd, "pw", KdfParams::TEST, b"").unwrap();
        let json = serde_json::to_string(&sealed).unwrap();
        assert!(!json.contains(&words) && !json.contains("xprv"));
        assert!(sealed.opens_with_password());
        assert!(matches!(
            open_vault(&sealed, "nope", b""),
            Err(StoreError::Decrypt)
        ));
        let (back, _) = open_vault(&sealed, "pw", b"").unwrap();
        assert_eq!(
            back.mnemonic.as_deref().map(|s| s.as_str()),
            Some(words.as_str())
        );
        // Re-seal with the key alone; the slots still open it.
        let again = reseal_vault(&sealed, &sd, &key, b"").unwrap();
        assert!(open_vault(&again, "pw", b"").is_ok());
        // A second slot: either password opens it (OR).
        let mut two = again.clone();
        two.slots
            .push(password_slot(&key, "other", KdfParams::TEST).unwrap());
        assert!(open_vault(&two, "pw", b"").is_ok());
        assert!(open_vault(&two, "other", b"").is_ok());
        // Removing a slot takes its password away.
        two.slots.remove(0);
        assert!(open_vault(&two, "pw", b"").is_err());
        // The context is bound: another one fails.
        assert!(matches!(
            open_vault(&sealed, "pw", b"elsewhere"),
            Err(StoreError::Decrypt)
        ));
        // Too many slots, or a slot asking too much of Argon2: refused
        // before any is tried.
        let mut many = sealed.clone();
        many.slots = vec![sealed.slots[0].clone(); MAX_SLOTS + 1];
        assert!(matches!(
            open_vault(&many, "pw", b""),
            Err(StoreError::TooCostly)
        ));
        let mut costly = sealed.clone();
        let Factor::Password { t, .. } = &mut costly.slots[0].factors[0];
        *t = KdfParams::MAX.t + 1;
        assert!(matches!(
            open_vault(&costly, "pw", b""),
            Err(StoreError::TooCostly)
        ));
        // Session vault: no plain secrets in its ciphertext.
        let sv = SessionVault::new(&sd).unwrap();
        assert!(!String::from_utf8_lossy(&sv.ct).contains(&words));
        assert_eq!(sv.unlock().unwrap().imported.len(), 2);
    }
}
