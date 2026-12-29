//! The skin the user chose, kept as its name.

use crate::skins::SkinFile;

/// Where the chosen skin's name is kept.
fn choice_path() -> Option<std::path::PathBuf> {
    gallium_store::config_dir().map(|d| d.join("signer").join("skin"))
}

/// The skin chosen last time (its index in `skins`), else the first.
pub fn chosen(skins: &[SkinFile]) -> usize {
    choice_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|n| skins.iter().position(|s| s.name == n.trim()))
        .unwrap_or(0)
}

/// Remembers the chosen skin.
pub fn choose(skin: &SkinFile) {
    if let Some(p) = choice_path() {
        let _ = gallium_store::write(&p, skin.name.as_bytes());
    }
}
