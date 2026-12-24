//! The pairing file: for each Trezor Safe 7 paired with this computer, its
//! static key, this computer's key for it, the credential it issued and the
//! name it had over Bluetooth, if used that way.
//! Written owner-only; it holds no wallet keys. Losing it only means
//! pairing again with a code; a copy of it still cannot use the Trezor
//! without the user confirming the connection on it (credentials are
//! asked for without autoconnect).

use std::path::{Path, PathBuf};

use bitcoin::hex::{DisplayHex, FromHex};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    /// The Trezor's static public key (hex).
    trezor: String,
    /// This computer's static private key for it (hex).
    host: String,
    /// The credential it issued (hex).
    credential: String,
    /// The name it had when last used over Bluetooth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    thp: Vec<Entry>,
}

/// One pairing.
#[derive(Clone)]
pub struct Credential {
    pub trezor: [u8; 32],
    pub host: Zeroizing<[u8; 32]>,
    pub credential: Vec<u8>,
    /// The name it had when last used over Bluetooth, to find it by.
    pub name: Option<String>,
}

/// The pairing file at its path.
pub struct Store(pub PathBuf);

impl Store {
    pub fn load(&self) -> Vec<Credential> {
        let Ok(b) = std::fs::read(&self.0) else {
            return Vec::new();
        };
        let Ok(f) = serde_json::from_slice::<File>(&b) else {
            return Vec::new();
        };
        f.thp
            .iter()
            .filter_map(|e| {
                Some(Credential {
                    trezor: <[u8; 32]>::from_hex(&e.trezor).ok()?,
                    host: Zeroizing::new(<[u8; 32]>::from_hex(&e.host).ok()?),
                    credential: Vec::from_hex(&e.credential).ok()?,
                    name: e.name.clone(),
                })
            })
            .collect()
    }

    /// Keeps `c`, in place of any earlier pairing with the same Trezor.
    pub fn save(&self, c: &Credential) -> std::io::Result<()> {
        let mut all = self.load();
        all.retain(|o| o.trezor != c.trezor);
        all.push(c.clone());
        let f = File {
            thp: all
                .iter()
                .map(|c| Entry {
                    trezor: c.trezor.to_lower_hex_string(),
                    host: c.host.to_lower_hex_string(),
                    credential: c.credential.to_lower_hex_string(),
                    name: c.name.clone(),
                })
                .collect(),
        };
        let data = Zeroizing::new(serde_json::to_vec(&f).map_err(std::io::Error::other)?);
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.0.with_extension("tmp");
        write_private(&tmp, &data)?;
        std::fs::rename(&tmp, &self.0)
    }
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_replace() {
        let dir = std::env::temp_dir().join(format!("gallium-trezor-{}", std::process::id()));
        let s = Store(dir.join("trezor.json"));
        assert!(s.load().is_empty());
        let c = Credential {
            trezor: [1; 32],
            host: Zeroizing::new([2; 32]),
            credential: vec![3, 4],
            name: None,
        };
        s.save(&c).unwrap();
        s.save(&Credential {
            trezor: [5; 32],
            ..c.clone()
        })
        .unwrap();
        s.save(&Credential {
            credential: vec![9],
            name: Some("Trezor Safe 7".into()),
            ..c.clone()
        })
        .unwrap();
        let back = s.load();
        assert_eq!(back.len(), 2);
        let one = back.iter().find(|c| c.trezor == [1; 32]).unwrap();
        assert_eq!(one.credential, [9]);
        assert_eq!(*one.host, [2; 32]);
        assert_eq!(one.name.as_deref(), Some("Trezor Safe 7"));
        // As written before there were names.
        let old = format!(
            r#"{{"thp":[{{"trezor":"{0}","host":"{0}","credential":"00"}}]}}"#,
            "01".repeat(32)
        );
        std::fs::write(&s.0, old).unwrap();
        assert_eq!(s.load()[0].name, None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
