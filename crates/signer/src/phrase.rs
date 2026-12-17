//! The security phrase: two random words, made on the signer's first run
//! and shown on every password screen. A window that asks for a password
//! without them is not this signer ("missing? don't type"). Stored in
//! `<config dir>/Illidium/signer/security-phrase` (owner-only on Unix),
//! out of the main app's reach once it is sandboxed.

use std::path::{Path, PathBuf};

pub fn path() -> Option<PathBuf> {
    illidium_store::config_dir().map(|d| d.join("signer").join("security-phrase"))
}

fn valid(p: &str) -> bool {
    let words: Vec<&str> = p.split(' ').collect();
    words.len() == 2
        && words
            .iter()
            .all(|w| bip39::Language::English.find_word(w).is_some())
}

fn random_phrase() -> String {
    let list = bip39::Language::English.word_list();
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("random numbers");
    let i = u16::from_le_bytes([b[0], b[1]]) as usize % list.len();
    let j = u16::from_le_bytes([b[2], b[3]]) as usize % list.len();
    format!("{} {}", list[i], list[j])
}

/// The phrase stored at `path`, or a new one written there. `true`: new.
pub fn load_or_create(path: &Path) -> Result<(String, bool), String> {
    if let Ok(s) = std::fs::read_to_string(path) {
        let s = s.trim();
        if valid(s) {
            return Ok((s.to_string(), false));
        }
    }
    let p = random_phrase();
    illidium_store::write(path, p.as_bytes()).map_err(|e| e.to_string())?;
    Ok((p, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_once_then_kept() {
        let dir = std::env::temp_dir().join(format!("illidium-phrase-{}", random_phrase()));
        let path = dir.join("signer").join("security-phrase");
        let (a, new) = load_or_create(&path).unwrap();
        assert!(new && valid(&a));
        let (b, new) = load_or_create(&path).unwrap();
        assert!(!new);
        assert_eq!(a, b);
        // A damaged file is replaced.
        std::fs::write(&path, "not words at all").unwrap();
        let (c, new) = load_or_create(&path).unwrap();
        assert!(new && valid(&c));
        let _ = std::fs::remove_dir_all(dir);
    }
}
