//! Multisig setup files at the top of drives (a USB stick, a memory card),
//! for the wizard's import. They hold public keys only.

use std::io::Read;
use std::path::{Path, PathBuf};

use bitcoin::Network;
use gallium_core::multisig::{self, Imported};

/// Longest file read: 15 keys take about 3 KB.
const MAX_SIZE: u64 = 64 * 1024;
/// Most text files looked into on one drive, and most setup files listed.
const MAX_FILES: usize = 500;
const MAX_OFFERED: usize = 50;
/// Most files named that cannot be used.
const MAX_NAMED: usize = 3;
/// Longest part of a file's or drive's name shown.
const MAX_SHOWN: usize = 32;

/// A drive looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupDrive {
    pub name: String,
    /// Whether its files could be listed.
    pub readable: bool,
    pub files: Vec<SetupFile>,
    /// Files meant as a multisig that cannot be used, or that could not
    /// be read: which, and why.
    pub refused: Vec<(String, String)>,
}

/// A multisig setup file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupFile {
    pub file: String,
    pub vault: Imported,
}

/// The mounted drives but the system's own disk, each once.
pub fn drives() -> Vec<PathBuf> {
    let mut seen = Vec::new();
    gallium_harden::drives()
        .into_iter()
        .filter(|d| !gallium_harden::is_system_drive(d))
        .filter(|d| {
            let c = d.canonicalize().unwrap_or_else(|_| d.clone());
            let new = !seen.contains(&c);
            seen.push(c);
            new
        })
        .collect()
}

/// A name for the screen: no control characters, not too long.
fn shown(name: &str) -> String {
    let clean: String = name.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() <= MAX_SHOWN {
        return clean;
    }
    let cut: String = clean.chars().take(MAX_SHOWN - 1).collect();
    format!("{cut}…")
}

/// The text of a plain file of a sane length; `None` for anything else
/// (a link, a pipe, a device, not text, too long).
fn read_text(path: &Path) -> std::io::Result<Option<String>> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SIZE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SIZE {
        return Ok(None);
    }
    // Windows' editor may put a byte order mark first.
    Ok(String::from_utf8(bytes)
        .ok()
        .map(|t| t.trim_start_matches('\u{feff}').to_string()))
}

/// Each drive with the multisig setup files at its top (`.txt`, not
/// hidden; folders are not gone into). Other text files are passed over.
pub fn look(drives: &[PathBuf], network: Network) -> Vec<SetupDrive> {
    drives.iter().map(|d| look_at(d, network)).collect()
}

fn look_at(dir: &Path, network: Network) -> SetupDrive {
    let name = dir.file_name().unwrap_or(dir.as_os_str());
    let mut drive = SetupDrive {
        name: shown(&name.to_string_lossy()),
        readable: true,
        files: Vec::new(),
        refused: Vec::new(),
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        drive.readable = false;
        return drive;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("txt"))
                && !p
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with('.'))
        })
        .take(MAX_FILES)
        .collect();
    paths.sort();
    for path in paths {
        let file = shown(&path.file_name().unwrap_or_default().to_string_lossy());
        let text = match read_text(&path) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(e) => {
                let why = match e.kind() {
                    std::io::ErrorKind::PermissionDenied => "not allowed to read it",
                    _ => "it could not be read",
                };
                drive.refused.push((file, why.into()));
                continue;
            }
        };
        match multisig::parse_import(&text, network) {
            Ok(vault) => drive.files.push(SetupFile { file, vault }),
            Err(e) if multisig::looks_like_import(&text) => {
                drive.refused.push((file, e.to_string()));
            }
            Err(_) => {}
        }
    }
    drive.files.truncate(MAX_OFFERED);
    drive.refused.truncate(MAX_OFFERED);
    drive
}

impl SetupFile {
    /// In the wizard's list: `Family · 2 of 3 · x.txt`.
    pub fn label(&self) -> String {
        let size = self.vault.policy.size();
        match &self.vault.name {
            Some(n) => format!("{n} · {size} · {}", self.file),
            None => format!("{} · {size}", self.file),
        }
    }
}

/// What to say below the drive picked (none: no drive was found).
pub fn note(drive: Option<&SetupDrive>) -> String {
    let Some(d) = drive else {
        return "No USB stick or memory card found. Plug it in, open it once in your file manager so that the computer uses it, then Look again.".into();
    };
    if !d.readable {
        return format!(
            "This computer does not let Gallium look at {}: allow it in the system's privacy settings, or copy the file's text and paste it.",
            d.name
        );
    }
    let mut out: Vec<String> = Vec::new();
    if d.files.is_empty() {
        out.push(format!(
            "No multisig setup file on {}. It is a .txt file and must be at the top of the drive, not in a folder. Another drive? Pick it, or plug it in and Look again.",
            d.name
        ));
    }
    for (file, why) in d.refused.iter().take(MAX_NAMED) {
        out.push(format!("{file} cannot be used: {why}."));
    }
    if d.refused.len() > MAX_NAMED {
        out.push(format!("Nor can {} more.", d.refused.len() - MAX_NAMED));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use gallium_core::multisig::Policy;

    const FILE: &str = "# Gallium multisig setup file\nName: Family\nPolicy: 2 of 2\nFormat: P2WSH\n\nDerivation: m/48'/0'/0'/2'\n";

    /// A 2-of-2 of two seeds' keys, as a setup file.
    fn setup() -> (String, Policy) {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let path = multisig::bip48_path(0, 0, gallium_core::types::ScriptType::P2wshMulti).unwrap();
        let mut text = FILE.to_string();
        for seed in [[1u8; 32], [2u8; 32]] {
            let m = bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, &seed).unwrap();
            let x = m.derive_priv(&secp, &path).unwrap();
            let x = bitcoin::bip32::Xpub::from_priv(&secp, &x);
            text += &format!("{}: {x}\n", m.fingerprint(&secp));
        }
        let p = multisig::parse_import(&text, Network::Bitcoin)
            .unwrap()
            .policy;
        (text, p)
    }

    #[test]
    fn only_setup_files_at_the_top() {
        let base = std::env::temp_dir().join(format!("gallium-setup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("CARD");
        std::fs::create_dir_all(dir.join("folder")).unwrap();
        let (text, policy) = setup();
        let put = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
        put("a.txt", &text);
        put("B.TXT", &format!("\u{feff}{}", text.replace('\n', "\r\n")));
        put("descriptor.txt", &policy.descriptor());
        // Not offered, and said why.
        put("cut.txt", &text.replace("2 of 2", "2 of 3"));
        // Passed over without a word: a seed's words are nobody's business.
        put("notes.txt", "abandon abandon about");
        put("._a.txt", &text);
        put("a.md", &text);
        put("folder/c.txt", &text);
        put("long.txt", &(text.clone() + &"#\n".repeat(40_000)));
        std::fs::write(dir.join("bytes.txt"), [0xff, 0xfe, 0]).unwrap();
        std::fs::create_dir(dir.join("dir.txt")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("a.txt"), dir.join("link.txt")).unwrap();

        let found = look(&[dir.clone(), base.join("GONE")], Network::Bitcoin);
        assert_eq!(found.len(), 2);
        assert!(!found[1].readable && found[1].name == "GONE");
        let card = &found[0];
        assert!(card.readable && card.name == "CARD");
        let files: Vec<_> = card.files.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(files, ["B.TXT", "a.txt", "descriptor.txt"]);
        assert!(card.files.iter().all(|f| f.vault.policy == policy));
        assert_eq!(card.files[0].vault.name.as_deref(), Some("Family"));
        assert_eq!(card.files[2].vault.name, None);
        assert_eq!(card.files[1].label(), "Family · 2 of 2 · a.txt");
        assert_eq!(card.files[2].label(), "descriptor.txt · 2 of 2");
        assert_eq!(card.refused.len(), 1);
        assert_eq!(card.refused[0].0, "cut.txt");
        // Another network's are refused, not offered.
        let test = look(std::slice::from_ref(&dir), Network::Testnet);
        assert!(test[0].files.is_empty());
        assert_eq!(test[0].refused.len(), 4);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn what_is_said_of_a_drive() {
        let mut d = SetupDrive {
            name: "CARD".into(),
            readable: true,
            files: Vec::new(),
            refused: Vec::new(),
        };
        assert!(note(None).contains("Plug it in"));
        assert!(note(Some(&d)).starts_with("No multisig setup file on CARD."));
        d.refused = (0..5)
            .map(|i| (format!("{i}.txt"), "bad threshold".into()))
            .collect();
        let n = note(Some(&d));
        assert!(n.contains("0.txt cannot be used: bad threshold."));
        assert!(n.ends_with("Nor can 2 more."));
        d.readable = false;
        assert!(note(Some(&d)).contains("look at CARD"));
    }

    #[test]
    fn names_are_cut_for_the_screen() {
        assert_eq!(shown("a\u{7}b\n.txt"), "ab.txt");
        let long = shown(&"x".repeat(200));
        assert_eq!(long.chars().count(), MAX_SHOWN);
        assert!(long.ends_with('…'));
    }
}
