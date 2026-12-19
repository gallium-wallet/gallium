//! Key files: one seed in its own file, with its own unlock slots, apart
//! from any wallet file. A wallet (or one key of a multisig) names its key
//! file by id; the signer looks for it in its `keys` folder and in a
//! `Gallium Keys` folder at the top of any mounted drive (a USB stick).
//!
//! The clear header (id, network, fingerprint, label) lets the signer find
//! and list key files without unlocking them; id, network and fingerprint
//! are bound to the sealed seed, so they cannot be swapped. The label is
//! only a name for people.

use std::fs;
use std::path::{Path, PathBuf};

use gallium_core::persist::SealedVault;
use serde::{Deserialize, Serialize};

use crate::{StoreError, random, slug, write};

pub const KEY_FORMAT: &str = "gallium-key";
pub const KEY_EXTENSION: &str = "gallium-key";
/// The folder at the top of a drive where key files are looked for.
pub const KEY_FOLDER: &str = "Gallium Keys";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyHeader {
    pub format: String,
    pub version: u32,
    /// 32 hex digits, random.
    pub id: String,
    /// `gallium_core::types::Chain` name.
    pub network: String,
    /// The seed's master fingerprint.
    pub fingerprint: String,
    pub label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyFile {
    pub header: KeyHeader,
    pub vault: SealedVault,
}

impl KeyHeader {
    pub fn new(network: &str, fingerprint: &str, label: &str) -> Result<KeyHeader, StoreError> {
        Ok(KeyHeader {
            format: KEY_FORMAT.into(),
            version: 1,
            id: random::<16>()?.iter().map(|b| format!("{b:02x}")).collect(),
            network: network.into(),
            fingerprint: fingerprint.into(),
            label: label.into(),
        })
    }

    /// What the vault is bound to.
    pub fn context(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}",
            KEY_FORMAT, self.id, self.network, self.fingerprint
        )
        .into_bytes()
    }

    /// `<label>-<first 8 of id>.gallium-key`.
    pub fn file_name(&self) -> String {
        format!(
            "{}-{}.{KEY_EXTENSION}",
            slug(&self.label, "key"),
            &self.id[..8]
        )
    }
}

/// Whether `id` is a key-file id (so it is safe in a file search).
pub fn is_key_id(id: &str) -> bool {
    id.len() == 32 && id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

pub fn read_key_file(path: &Path) -> Result<KeyFile, StoreError> {
    let f: KeyFile = serde_json::from_slice(&fs::read(path)?).map_err(|_| StoreError::Format)?;
    if f.header.format != KEY_FORMAT || f.header.version != 1 || !is_key_id(&f.header.id) {
        return Err(StoreError::Format);
    }
    Ok(f)
}

/// Writes atomically, owner-only (see `write`), and keeps no `.bak`: a
/// copy that still opens with an old password would undo changing it.
pub fn write_key_file(path: &Path, f: &KeyFile) -> Result<(), StoreError> {
    let bytes = serde_json::to_vec_pretty(f).map_err(|e| StoreError::Data(e.to_string()))?;
    write(path, &bytes)?;
    let _ = fs::remove_file(path.with_extension(format!("{KEY_EXTENSION}.bak")));
    Ok(())
}

/// `Gallium Keys` folders at the top of mounted drives (that exist).
pub fn drive_key_dirs() -> Vec<PathBuf> {
    fn children(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect()
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    if cfg!(target_os = "macos") {
        roots = children(Path::new("/Volumes"));
    } else if cfg!(windows) {
        for l in b'A'..=b'Z' {
            roots.push(PathBuf::from(format!("{}:\\", l as char)));
        }
    } else {
        // /media/<user>/<drive>, /run/media/<user>/<drive>, /media/<drive>, /mnt/<drive>
        for base in ["/media", "/run/media"] {
            for p in children(Path::new(base)) {
                roots.extend(children(&p));
                roots.push(p);
            }
        }
        roots.extend(children(Path::new("/mnt")));
    }
    roots
        .into_iter()
        .map(|r| r.join(KEY_FOLDER))
        .filter(|d| d.is_dir())
        .collect()
}

/// The key files in `dirs` (unreadable ones left out), in folder order.
pub fn list_key_files(dirs: &[PathBuf]) -> Vec<(PathBuf, KeyHeader)> {
    let mut out = Vec::new();
    for d in dirs {
        let mut here: Vec<_> = fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == KEY_EXTENSION))
            .filter_map(|p| Some((p.clone(), read_key_file(&p).ok()?.header)))
            .collect();
        here.sort_by(|a, b| a.0.cmp(&b.0));
        out.extend(here);
    }
    out
}

/// The first key file with this id in `dirs`.
pub fn find_key_file(dirs: &[PathBuf], id: &str) -> Option<(PathBuf, KeyFile)> {
    if !is_key_id(id) {
        return None;
    }
    list_key_files(dirs)
        .into_iter()
        .find(|(_, h)| h.id == id)
        .and_then(|(p, _)| Some((p.clone(), read_key_file(&p).ok()?)))
}

#[cfg(test)]
mod tests {
    use gallium_core::types::Chain;
    use gallium_core::wallet::Wallet;

    use super::*;
    use crate::{KdfParams, new_vault, open_vault};

    #[test]
    fn key_files() {
        let dir = std::env::temp_dir().join(format!("gallium-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (_, secrets) = Wallet::demo(Chain::Mainnet);
        let sd = secrets.to_data(bitcoin::Network::Bitcoin);
        let h = KeyHeader::new("mainnet", "d34db33f", "Cold key / ../x").unwrap();
        assert!(is_key_id(&h.id));
        let name = h.file_name();
        assert!(name.starts_with("cold-key-x-") && name.ends_with(".gallium-key"));
        let (vault, _) = new_vault(&sd, "pw", KdfParams::TEST, &h.context()).unwrap();
        let path = dir.join(&name);
        write_key_file(
            &path,
            &KeyFile {
                header: h.clone(),
                vault,
            },
        )
        .unwrap();
        let dirs = vec![dir.clone()];
        let (p, f) = find_key_file(&dirs, &h.id).unwrap();
        assert_eq!(p, path);
        assert_eq!(f.header, h);
        let (back, _) = open_vault(&f.vault, "pw", &f.header.context()).unwrap();
        assert_eq!(
            back.mnemonic.as_deref().map(|s| s.as_str()),
            sd.mnemonic.as_deref()
        );
        // A changed fingerprint in the header no longer opens it.
        let mut forged = f.clone();
        forged.header.fingerprint = "00000000".into();
        assert!(open_vault(&forged.vault, "pw", &forged.header.context()).is_err());
        assert!(find_key_file(&dirs, "../etc").is_none());
        assert!(find_key_file(&dirs, &"0".repeat(32)).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
