//! Key files on the signer's side: finding, listing, creating and
//! unlocking them (the format is `gallium_store::keyfile`). No UI here.
//! Functions marked *slow* derive keys with Argon2.

use std::path::{Path, PathBuf};

use gallium_core::secrets::Secrets;
use gallium_core::types::Chain;
use gallium_pipe::KeyFileInfo;
use gallium_store::{KdfParams, KeyFile, KeyHeader};
use zeroize::Zeroizing;

use crate::wallets::Sealed;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A key file to write once its wallet is written (so a wizard given up
/// at the wallet's password leaves no file behind).
pub struct PendingKeyFile {
    pub header: KeyHeader,
    pub secrets: Sealed,
    pub password: Zeroizing<String>,
}

impl PendingKeyFile {
    pub fn new(
        chain: Chain,
        fingerprint: &str,
        label: &str,
        secrets: Sealed,
        password: Zeroizing<String>,
    ) -> Result<PendingKeyFile, String> {
        Ok(PendingKeyFile {
            header: KeyHeader::new(chain.name(), fingerprint, label).map_err(err)?,
            secrets,
            password,
        })
    }

    /// The wallet's device entry for this key file.
    pub fn device(&self) -> String {
        format!("{}{}", gallium_core::types::KEY_FILE_PREFIX, self.header.id)
    }

    /// *Slow*: seals and writes it into `dir`; returns its path.
    pub fn write(&self, dir: &Path, kdf: KdfParams) -> Result<PathBuf, String> {
        let (vault, _) = gallium_store::new_vault(
            &self.secrets.data()?,
            &self.password,
            kdf,
            &self.header.context(),
        )
        .map_err(err)?;
        let path = dir.join(self.header.file_name());
        if path.exists() {
            return Err("a key file of that name exists".into());
        }
        let f = KeyFile {
            header: self.header.clone(),
            vault,
        };
        gallium_store::write_key_file(&path, &f).map_err(err)?;
        Ok(path)
    }
}

/// Where a key file is, for people: "this computer" or the drive's name
/// (`own`: the signer's own keys folder).
pub fn place(path: &Path, own: &Path) -> String {
    if path.starts_with(own) {
        return "this computer".into();
    }
    // <drive>/Gallium Keys/<file>
    path.parent()
        .and_then(Path::parent)
        .and_then(|d| d.file_name().or(Some(d.as_os_str())))
        .map(|n| format!("drive {}", n.to_string_lossy()))
        .unwrap_or_else(|| path.display().to_string())
}

/// The key files found now, for `network` (all networks with `None`).
/// `dirs[0]` is the signer's own folder.
pub fn list(dirs: &[PathBuf], network: Option<Chain>) -> Vec<KeyFileInfo> {
    let own = dirs.first().cloned().unwrap_or_default();
    gallium_store::list_key_files(dirs)
        .into_iter()
        .filter(|(_, h)| network.is_none_or(|c| h.network == c.name()))
        .map(|(p, h)| KeyFileInfo {
            place: place(&p, &own),
            id: h.id,
            label: h.label,
            network: h.network,
            fingerprint: h.fingerprint,
        })
        .collect()
}

/// The key file `id`, wherever it is now.
pub fn find(dirs: &[PathBuf], id: &str) -> Option<(PathBuf, KeyFile)> {
    gallium_store::find_key_file(dirs, id)
}

/// *Slow*: key file `f` with its password slots replaced by one for
/// `new` (other slots kept), written back to `path`. `old` must open it.
pub fn change_password(
    path: &Path,
    f: &KeyFile,
    old: &str,
    new: &str,
    kdf: KdfParams,
) -> Result<(), String> {
    if !gallium_harden::may_write(path) {
        // Linux: the first drive since the system started (`lock_down`).
        return Err("start Gallium again with the drive plugged in: the signer may only write to drives it knew of when it started".into());
    }
    unlock(f, old)?;
    let key = gallium_store::vault_key(&f.vault, old).map_err(err)?;
    let mut g = f.clone();
    g.vault.slots.retain(|s| {
        !s.factors
            .iter()
            .all(|x| matches!(x, gallium_core::persist::Factor::Password { .. }))
    });
    g.vault
        .slots
        .push(gallium_store::password_slot(&key, new, kdf).map_err(err)?);
    gallium_store::write_key_file(path, &g).map_err(err)
}

/// *Slow*: the secrets of key file `f` with `password`, checked to be
/// the seed its header names.
pub fn unlock(f: &KeyFile, password: &str) -> Result<Secrets, String> {
    let (secrets, _) =
        gallium_store::open_vault(&f.vault, password, &f.header.context()).map_err(err)?;
    let fp = secrets.fingerprint().map(|f| f.to_string());
    if fp.as_deref() != Some(f.header.fingerprint.as_str()) {
        return Err("the key file holds another seed than it says".into());
    }
    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_written_and_unlocked() {
        let dir = std::env::temp_dir().join(format!("gallium-kf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_, secrets) = gallium_core::wallet::Wallet::demo(Chain::Mainnet);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let fp = secrets
            .master
            .as_ref()
            .unwrap()
            .fingerprint(&secp)
            .to_string();
        let p = PendingKeyFile::new(
            Chain::Mainnet,
            &fp,
            "Cold",
            Sealed::new(&secrets, bitcoin::Network::Bitcoin).unwrap(),
            Zeroizing::new("pw".into()),
        )
        .unwrap();
        assert!(p.device().starts_with("keyfile:"));
        let path = p.write(&dir, KdfParams::TEST).unwrap();
        let f = gallium_store::read_key_file(&path).unwrap();
        assert!(unlock(&f, "nope").is_err());
        let back = unlock(&f, "pw").unwrap();
        assert_eq!(back.mnemonic, secrets.mnemonic);
        assert!(change_password(&path, &f, "nope", "new", KdfParams::TEST).is_err());
        change_password(&path, &f, "pw", "new", KdfParams::TEST).unwrap();
        let f = gallium_store::read_key_file(&path).unwrap();
        assert!(unlock(&f, "pw").is_err());
        assert_eq!(unlock(&f, "new").unwrap().mnemonic, secrets.mnemonic);
        assert_eq!(f.vault.slots.len(), 1);
        assert!(!path.with_extension("gallium-key.bak").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
