//! Wallet files: JSON envelope, optionally encrypted.
//!
//! Encryption: the key is derived from the password with Argon2id (memory-
//! hard: 256 MiB, 3 passes by default; parameters are stored in the file so
//! they can be raised later) and the whole wallet data is sealed with
//! XChaCha20-Poly1305. The clear header (name, network, demo flag, KDF
//! parameters, nonce) is bound to the ciphertext as associated data, so
//! changing any of it makes decryption fail. Only the header is readable
//! without the password, so wallets can be listed.
//!
//! Files are written to a temporary file, synced and renamed over the old
//! one; the previous version is kept as `<file>.bak`. On Unix the files are
//! readable by the owner only.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use illidium_core::persist::{SealedVault, WalletData};
use illidium_core::secrets::{Secrets, SecretsData};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const FORMAT: &str = "illidium-wallet";
pub const EXTENSION: &str = "illidium";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("wrong password, or the file was modified")]
    Decrypt,
    #[error("this wallet is encrypted: a password is needed")]
    NeedPassword,
    #[error("not an Illidium wallet file")]
    Format,
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid wallet data: {0}")]
    Data(String),
    #[error("crypto error: {0}")]
    Crypto(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// 256 MiB, 3 passes: about a second on a current laptop.
    pub const STRONG: KdfParams = KdfParams {
        m_kib: 256 * 1024,
        t: 3,
        p: 1,
    };
    /// For tests only.
    pub const TEST: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };
}

/// Readable without the password.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Header {
    pub format: String,
    pub version: u32,
    pub name: String,
    pub network: String,
    pub demo: bool,
    pub encryption: Option<Encryption>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Encryption {
    pub kdf: String,
    pub params: KdfParams,
    pub salt: String,
    pub cipher: String,
    pub nonce: String,
}

#[derive(Serialize, Deserialize)]
struct File {
    header: Header,
    /// Unencrypted wallets.
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<WalletData>,
    /// Encrypted wallets: base64 ciphertext of the JSON wallet data.
    #[serde(skip_serializing_if = "Option::is_none")]
    sealed: Option<String>,
}

/// A derived encryption key, kept in memory while the wallet is open so it
/// can be saved without asking for the password again. Wiped on drop.
pub struct Key32 {
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    params: KdfParams,
}

impl Clone for Key32 {
    fn clone(&self) -> Self {
        Key32 {
            key: self.key.clone(),
            salt: self.salt,
            params: self.params,
        }
    }
}

impl Key32 {
    /// Derives a key with a fresh random salt.
    pub fn new(password: &str, params: KdfParams) -> Result<Key32, StoreError> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| StoreError::Crypto(e.to_string()))?;
        Key32::derive(password, salt, params)
    }

    pub fn derive(password: &str, salt: [u8; 16], params: KdfParams) -> Result<Key32, StoreError> {
        let p = Params::new(params.m_kib, params.t, params.p, Some(32))
            .map_err(|e| StoreError::Crypto(e.to_string()))?;
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
            .hash_password_into(password.as_bytes(), &salt, key.as_mut())
            .map_err(|e| StoreError::Crypto(e.to_string()))?;
        Ok(Key32 { key, salt, params })
    }
}

// Never let the default key derivation get weaker by accident.
const _: () = assert!(KdfParams::STRONG.m_kib >= 256 * 1024 && KdfParams::STRONG.t >= 3);

fn aad(h: &Header) -> Vec<u8> {
    serde_json::to_vec(h).expect("header serializes")
}

fn header_of(d: &WalletData) -> Header {
    Header {
        format: FORMAT.into(),
        version: 1,
        name: d.name.clone(),
        network: d.chain.clone(),
        demo: d.demo,
        encryption: None,
    }
}

fn random<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| StoreError::Crypto(e.to_string()))?;
    Ok(b)
}

fn xseal(key: &[u8; 32], nonce: [u8; 24], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, StoreError> {
    XChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad })
        .map_err(|_| StoreError::Crypto("encryption failed".into()))
}

fn xopen(
    key: &[u8; 32],
    nonce: [u8; 24],
    ct: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    XChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| StoreError::Decrypt)
}

// ---------------------------------------------------------------- vault

const VAULT_AAD: &[u8] = b"illidium-vault-v1";

/// Seals secrets with a key derived from the password (its own salt).
pub fn seal_vault(
    secrets: &SecretsData,
    password: &str,
    params: KdfParams,
) -> Result<SealedVault, StoreError> {
    let key = Key32::new(password, params)?;
    seal_vault_with(secrets, &key)
}

/// Seals secrets with an already derived vault key.
pub fn seal_vault_with(secrets: &SecretsData, key: &Key32) -> Result<SealedVault, StoreError> {
    let nonce = random::<24>()?;
    let plain =
        Zeroizing::new(serde_json::to_vec(secrets).map_err(|e| StoreError::Data(e.to_string()))?);
    let ct = xseal(&key.key, nonce, &plain, VAULT_AAD)?;
    Ok(SealedVault {
        kdf: "argon2id".into(),
        m_kib: key.params.m_kib,
        t: key.params.t,
        p: key.params.p,
        salt: B64.encode(key.salt),
        cipher: "xchacha20poly1305".into(),
        nonce: B64.encode(nonce),
        ct: B64.encode(ct),
    })
}

/// Opens a sealed vault; also returns the vault key (for re-sealing after
/// a change while the wallet stays unlocked).
pub fn open_vault(v: &SealedVault, password: &str) -> Result<(Secrets, Key32), StoreError> {
    if v.kdf != "argon2id" || v.cipher != "xchacha20poly1305" {
        return Err(StoreError::Format);
    }
    let salt: [u8; 16] = B64
        .decode(&v.salt)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(StoreError::Format)?;
    let params = KdfParams {
        m_kib: v.m_kib,
        t: v.t,
        p: v.p,
    };
    let key = Key32::derive(password, salt, params)?;
    let secrets = open_vault_with(v, &key)?;
    Ok((secrets, key))
}

pub fn open_vault_with(v: &SealedVault, key: &Key32) -> Result<Secrets, StoreError> {
    let nonce: [u8; 24] = B64
        .decode(&v.nonce)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(StoreError::Format)?;
    let ct = B64.decode(&v.ct).map_err(|_| StoreError::Format)?;
    let plain = xopen(&key.key, nonce, &ct, VAULT_AAD)?;
    let d: SecretsData =
        serde_json::from_slice(&plain).map_err(|e| StoreError::Data(e.to_string()))?;
    Secrets::from_data(&d).map_err(StoreError::Data)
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

/// Serializes and (with a key) encrypts wallet data.
pub fn seal(d: &WalletData, key: Option<&Key32>) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let mut header = header_of(d);
    let file = match key {
        None => File {
            header,
            data: Some(d.clone()),
            sealed: None,
        },
        Some(k) => {
            let mut nonce = [0u8; 24];
            getrandom::fill(&mut nonce).map_err(|e| StoreError::Crypto(e.to_string()))?;
            header.encryption = Some(Encryption {
                kdf: "argon2id".into(),
                params: k.params,
                salt: B64.encode(k.salt),
                cipher: "xchacha20poly1305".into(),
                nonce: B64.encode(nonce),
            });
            let mut plain =
                Zeroizing::new(serde_json::to_vec(d).map_err(|e| StoreError::Data(e.to_string()))?);
            let cipher = XChaCha20Poly1305::new(&Key::from(*k.key));
            let ct = cipher
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &plain,
                        aad: &aad(&header),
                    },
                )
                .map_err(|_| StoreError::Crypto("encryption failed".into()))?;
            plain.zeroize();
            File {
                header,
                data: None,
                sealed: Some(B64.encode(ct)),
            }
        }
    };
    serde_json::to_vec(&file)
        .map(Zeroizing::new)
        .map_err(|e| StoreError::Data(e.to_string()))
}

fn parse(bytes: &[u8]) -> Result<File, StoreError> {
    let f: File = serde_json::from_slice(bytes).map_err(|_| StoreError::Format)?;
    if f.header.format != FORMAT {
        return Err(StoreError::Format);
    }
    Ok(f)
}

/// Decrypts (if needed) and parses. Returns the key for later saves.
pub fn open(
    bytes: &[u8],
    password: Option<&str>,
) -> Result<(WalletData, Option<Key32>), StoreError> {
    let f = parse(bytes)?;
    match (&f.header.encryption, f.data, f.sealed) {
        (None, Some(d), _) => Ok((d, None)),
        (Some(enc), _, Some(sealed)) => {
            let password = password.ok_or(StoreError::NeedPassword)?;
            let salt: [u8; 16] = B64
                .decode(&enc.salt)
                .ok()
                .and_then(|s| s.try_into().ok())
                .ok_or(StoreError::Format)?;
            let nonce: [u8; 24] = B64
                .decode(&enc.nonce)
                .ok()
                .and_then(|s| s.try_into().ok())
                .ok_or(StoreError::Format)?;
            if enc.kdf != "argon2id" || enc.cipher != "xchacha20poly1305" {
                return Err(StoreError::Format);
            }
            let key = Key32::derive(password, salt, enc.params)?;
            let ct = B64.decode(sealed).map_err(|_| StoreError::Format)?;
            let cipher = XChaCha20Poly1305::new(&Key::from(*key.key));
            let plain = Zeroizing::new(
                cipher
                    .decrypt(
                        &XNonce::from(nonce),
                        Payload {
                            msg: &ct,
                            aad: &aad(&f.header),
                        },
                    )
                    .map_err(|_| StoreError::Decrypt)?,
            );
            let d: WalletData =
                serde_json::from_slice(&plain).map_err(|e| StoreError::Data(e.to_string()))?;
            Ok((d, Some(key)))
        }
        _ => Err(StoreError::Format),
    }
}

/// The clear header of a wallet file, for listing wallets.
pub fn peek(path: &Path) -> Result<Header, StoreError> {
    Ok(parse(&fs::read(path)?)?.header)
}

pub fn load(
    path: &Path,
    password: Option<&str>,
) -> Result<(WalletData, Option<Key32>), StoreError> {
    open(&fs::read(path)?, password)
}

/// Writes atomically: temp file, fsync, keep the old file as `.bak`, rename.
pub fn write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("{EXTENSION}.tmp"));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if path.exists() {
        let _ = fs::copy(path, path.with_extension(format!("{EXTENSION}.bak")));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn save(path: &Path, d: &WalletData, key: Option<&Key32>) -> Result<(), StoreError> {
    write(path, &seal(d, key)?)
}

static CONFIG_BASE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Fixes the folder `config_dir` is in, instead of taking it from the
/// environment. The signer sets it from the OS account at start, so the
/// app that starts it (and sets its environment) cannot point it elsewhere.
/// Only the first call counts.
pub fn set_config_base(base: PathBuf) {
    let _ = CONFIG_BASE.set(base);
}

/// `<config dir>/Illidium`: `~/Library/Application Support` on macOS,
/// `%APPDATA%` on Windows, `$XDG_CONFIG_HOME` or `~/.config` elsewhere
/// (or `<base>/Illidium` after `set_config_base`).
pub fn config_dir() -> Option<PathBuf> {
    if let Some(base) = CONFIG_BASE.get() {
        return Some(base.join("Illidium"));
    }
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let base = if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library/Application Support"))
    } else if cfg!(windows) {
        env("APPDATA")
    } else {
        env("XDG_CONFIG_HOME").or_else(|| env("HOME").map(|h| h.join(".config")))
    }?;
    Some(base.join("Illidium"))
}

/// `<config dir>/Illidium/wallets`.
pub fn wallets_dir() -> PathBuf {
    config_dir()
        .map(|d| d.join("wallets"))
        .unwrap_or_else(|| PathBuf::from("wallets"))
}

/// A new file name for a wallet: `<name>-<random>.illidium`, lowercase
/// letters, digits and dashes only.
pub fn new_file_name(name: &str) -> Result<String, StoreError> {
    let slug = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .take(8)
        .collect::<Vec<_>>()
        .join("-");
    let tag: String = random::<3>()?.iter().map(|b| format!("{b:02x}")).collect();
    let slug = if slug.is_empty() {
        "wallet".into()
    } else {
        slug
    };
    Ok(format!("{slug}-{tag}.{EXTENSION}"))
}

/// Whether `file` is a plain wallet file name (no directories, no `..`),
/// so a name from elsewhere can only point inside the wallets folder.
pub fn is_file_name(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= 200
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !file.starts_with('.')
        && file.ends_with(&format!(".{EXTENSION}"))
}

/// All wallet files in a directory, newest first.
pub fn list(dir: &Path) -> Vec<(PathBuf, Header, std::time::SystemTime)> {
    let mut out: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == EXTENSION))
        .filter_map(|p| {
            let h = peek(&p).ok()?;
            let t = fs::metadata(&p).and_then(|m| m.modified()).ok()?;
            Some((p, h, t))
        })
        .collect();
    out.sort_by_key(|(_, _, t)| std::cmp::Reverse(*t));
    out
}

#[cfg(test)]
mod tests {
    use illidium_core::types::Chain;
    use illidium_core::wallet::Wallet;

    use super::*;

    /// Wallet data with its vault sealed under `pw`, and the seed words.
    fn data_with_vault(pw: &str) -> (WalletData, String) {
        let (w, secrets) = Wallet::demo(Chain::Mainnet);
        let sd = secrets.to_data(bitcoin::Network::Bitcoin);
        let mut d = w.snapshot("demo");
        d.vault = Some(illidium_core::persist::VaultData {
            plain: None,
            sealed: Some(seal_vault(&sd, pw, KdfParams::TEST).unwrap()),
        });
        (d, sd.mnemonic.clone().unwrap())
    }

    fn data() -> WalletData {
        Wallet::demo(Chain::Mainnet).0.snapshot("demo")
    }

    #[test]
    fn vaults() {
        let (_, secrets) = Wallet::demo(Chain::Mainnet);
        let sd = secrets.to_data(bitcoin::Network::Bitcoin);
        let words = sd.mnemonic.clone().unwrap();
        let sealed = seal_vault(&sd, "pw", KdfParams::TEST).unwrap();
        let json = serde_json::to_string(&sealed).unwrap();
        assert!(!json.contains(&words) && !json.contains("xprv"));
        assert!(matches!(
            open_vault(&sealed, "nope"),
            Err(StoreError::Decrypt)
        ));
        let (back, key) = open_vault(&sealed, "pw").unwrap();
        assert_eq!(
            back.mnemonic.as_deref().map(|s| s.as_str()),
            Some(words.as_str())
        );
        // Re-seal with the same key (no password needed while unlocked).
        let again = seal_vault_with(&sd, &key).unwrap();
        assert!(open_vault(&again, "pw").is_ok());
        // Session vault: no plain secrets in its ciphertext.
        let sv = SessionVault::new(&sd).unwrap();
        assert!(!String::from_utf8_lossy(&sv.ct).contains(&words));
        assert_eq!(sv.unlock().unwrap().imported.len(), 2);
    }

    #[test]
    fn file_names() {
        let f = new_file_name("Demo wallet 1 / ../../etc").unwrap();
        assert!(
            f.starts_with("demo-wallet-1-etc-") && is_file_name(&f),
            "{f}"
        );
        assert!(is_file_name(&new_file_name("☃").unwrap()));
        for bad in [
            "",
            "../x.illidium",
            "a/b.illidium",
            "a\\b.illidium",
            ".hidden.illidium",
            "x.json",
            "/etc/passwd",
            "c:x.illidium",
        ] {
            assert!(!is_file_name(bad), "{bad}");
        }
    }

    #[test]
    fn plain_roundtrip() {
        let d = data();
        let (back, key) = open(&seal(&d, None).unwrap(), None).unwrap();
        assert!(key.is_none());
        assert_eq!(back.name, d.name);
        assert!(back.has_seed);
    }

    #[test]
    fn encrypted_roundtrip_and_failures() {
        let (d, words) = data_with_vault("correct horse battery staple");
        let key = Key32::new("correct horse battery staple", KdfParams::TEST).unwrap();
        let bytes = seal(&d, Some(&key)).unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        // Secrets are not in the clear.
        assert!(!text.contains(&words));
        assert!(!text.contains("xprv"));
        assert!(matches!(open(&bytes, None), Err(StoreError::NeedPassword)));
        assert!(matches!(
            open(&bytes, Some("wrong")),
            Err(StoreError::Decrypt)
        ));
        let (back, key2) = open(&bytes, Some("correct horse battery staple")).unwrap();
        // The vault inside opens with the password too.
        let (secrets, _) = open_vault(
            back.vault.as_ref().unwrap().sealed.as_ref().unwrap(),
            "correct horse battery staple",
        )
        .unwrap();
        assert_eq!(
            secrets.mnemonic.as_deref().map(|s| s.as_str()),
            Some(words.as_str())
        );
        // The returned key can re-seal (autosave without the password).
        let again = seal(&back, key2.as_ref()).unwrap();
        assert!(open(&again, Some("correct horse battery staple")).is_ok());
        // Tampering with the clear header breaks decryption.
        let forged = text.replacen(&format!("\"name\":\"{}\"", d.name), "\"name\":\"Evil\"", 1);
        assert_ne!(forged, text);
        assert!(matches!(
            open(forged.as_bytes(), Some("correct horse battery staple")),
            Err(StoreError::Decrypt)
        ));
    }
}
