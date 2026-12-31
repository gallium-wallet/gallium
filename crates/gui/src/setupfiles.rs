//! Multisig setup files at the top of drives (a USB stick, a memory card),
//! for the wizard's import. They hold public keys only.

use std::io::Read;
use std::path::{Path, PathBuf};

use bitcoin::Network;
use gallium_core::multisig::{self, Imported, Policy};

/// Longest file read: 15 keys take about 3 KB.
const MAX_SIZE: u64 = 64 * 1024;
/// Most text files looked into on one drive, and most setup files listed.
const MAX_FILES: usize = 500;
const MAX_OFFERED: usize = 50;
/// Most files named that cannot be used.
const MAX_NAMED: usize = 3;
/// Most of a device's export files taken (the signer takes no more).
const MAX_EXPORTS: usize = 20;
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
    gallium_harden::other_drives()
}

/// A drive's name for the screen.
pub fn name(drive: &Path) -> String {
    shown(
        &drive
            .file_name()
            .unwrap_or(drive.as_os_str())
            .to_string_lossy(),
    )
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
    let mut drive = SetupDrive {
        name: name(dir),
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

/// A Coldcard's export files (Advanced/Tools > Export Wallet > Generic
/// JSON) at the top of `drives`, their text, those of one wallet only:
/// `Err` says why there is none to take. The signer reads what is in them.
pub fn coldcard_exports(drives: &[PathBuf]) -> Result<Vec<String>, String> {
    let mut found: Vec<(String, String)> = Vec::new();
    for dir in drives {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    && !p
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with('.'))
            })
            .take(MAX_FILES)
            .collect();
        paths.sort();
        for p in paths {
            let Ok(Some(text)) = read_text(&p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let fp = v
                .get("xfp")
                .and_then(|x| x.as_str())
                .filter(|f| f.len() == 8 && f.bytes().all(|b| b.is_ascii_hexdigit()));
            let Some(fp) = fp.filter(|_| v.get("bip84").is_some()) else {
                continue;
            };
            if !found.iter().any(|(_, t)| *t == text) {
                found.push((fp.to_ascii_lowercase(), text));
            }
        }
    }
    let mut wallets: Vec<&str> = found.iter().map(|(f, _)| f.as_str()).collect();
    wallets.sort_unstable();
    wallets.dedup();
    match wallets[..] {
        [] => Err("No export file found at the top of a memory card or USB stick. On the Coldcard: Advanced/Tools → Export Wallet → Generic JSON; then plug its card in here.".into()),
        [_] => {
            found.truncate(MAX_EXPORTS);
            Ok(found.into_iter().map(|(_, t)| t).collect())
        }
        _ => Err(format!(
            "Export files of several wallets are there ({}): leave only the right one's on the card.",
            wallets.join(", ")
        )),
    }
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

/// Writes a multisig's setup file ([`Policy::setup_file`]) to the top of
/// `dir` as `<name>.txt`, or `<name> 2.txt` and so on if that is taken:
/// never over a file.
pub fn save(dir: &Path, name: &str, policy: &Policy) -> std::io::Result<PathBuf> {
    let base: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .take(40)
        .collect::<String>()
        .trim()
        .trim_start_matches('.')
        .to_string();
    let base = if base.is_empty() {
        "Gallium multisig".to_string()
    } else {
        base
    };
    for n in 1..100 {
        let path = dir.join(if n == 1 {
            format!("{base}.txt")
        } else {
            format!("{base} {n}.txt")
        });
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path);
        match made {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(policy.setup_file(name).as_bytes())?;
                f.sync_all()?;
                return Ok(path);
            }
        }
    }
    Err(std::io::Error::other("no free file name"))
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

    /// A saved setup file reads back as the same vault, and never replaces
    /// a file.
    #[test]
    fn a_saved_setup_file_reads_back() {
        let dir = std::env::temp_dir().join(format!("gallium-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let policy = setup().1;
        let first = save(&dir, "Family/vault", &policy).unwrap();
        assert_eq!(first, dir.join("Familyvault.txt"));
        std::fs::write(&first, "kept").unwrap();
        let second = save(&dir, "Family/vault", &policy).unwrap();
        assert_eq!(second, dir.join("Familyvault 2.txt"));
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "kept");
        let text = std::fs::read_to_string(&second).unwrap();
        let back = multisig::parse_import(&text, Network::Bitcoin).unwrap();
        assert_eq!(back.policy, policy);
        assert_eq!(
            save(&dir, "../..", &policy).unwrap(),
            dir.join("Gallium multisig.txt")
        );
        assert!(save(&dir.join("GONE"), "x", &policy).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only one wallet's export files are taken, each once.
    #[test]
    fn exports_of_one_wallet() {
        let base = std::env::temp_dir().join(format!("gallium-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let drives = [base.clone(), base.join("GONE")];
        let put = |n: &str, t: &str| std::fs::write(base.join(n), t).unwrap();
        put("notes.json", "{\"xfp\": \"0F056943\"}");
        put("bad.json", "{");
        put(".hidden.json", "{\"xfp\":\"0F056943\",\"bip84\":{}}");
        assert!(
            coldcard_exports(&drives)
                .unwrap_err()
                .starts_with("No export")
        );
        let one = "{\"xfp\":\"0F056943\",\"account\":0,\"bip84\":{}}";
        put("coldcard-export.json", one);
        put("copy.JSON", one);
        put("coldcard-export-2.json", &one.replace(":0,", ":1,"));
        assert_eq!(coldcard_exports(&drives).unwrap().len(), 2);
        put("other.json", &one.replace("0F05", "0F06"));
        let why = coldcard_exports(&drives).unwrap_err();
        assert!(why.contains("0f056943, 0f066943"), "{why}");
        let _ = std::fs::remove_dir_all(&base);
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
