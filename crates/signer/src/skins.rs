//! Device skins. A skin is only colours, a corner radius and a model name,
//! so new ones can come from files later (same fields, `#rrggbb` strings).

use serde::{Deserialize, Serialize};

use crate::Skin;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SkinFile {
    pub name: String,
    pub model: String,
    pub desk: String,
    pub body_top: String,
    pub body_bottom: String,
    pub edge: String,
    pub rim: String,
    pub radius: f32,
    pub label: String,
    pub bezel: String,
    pub screen: String,
    pub ink: String,
    pub dim: String,
    pub accent: String,
    pub warn: String,
    pub button_top: String,
    pub button_bottom: String,
    pub button_edge: String,
    pub button_ink: String,
}

/// `#rrggbb` or `#rrggbbaa`.
fn color(s: &str) -> slint::Color {
    let h = s.trim_start_matches('#');
    let p = |i: usize| u8::from_str_radix(h.get(i..i + 2).unwrap_or("00"), 16).unwrap_or(0);
    let a = if h.len() >= 8 { p(6) } else { 255 };
    slint::Color::from_argb_u8(a, p(0), p(2), p(4))
}

impl SkinFile {
    pub fn to_skin(&self) -> Skin {
        Skin {
            name: self.name.as_str().into(),
            model: self.model.as_str().into(),
            desk: color(&self.desk),
            body_top: color(&self.body_top),
            body_bottom: color(&self.body_bottom),
            edge: color(&self.edge),
            rim: color(&self.rim),
            radius: self.radius,
            label: color(&self.label),
            bezel: color(&self.bezel),
            screen: color(&self.screen),
            ink: color(&self.ink),
            dim: color(&self.dim),
            accent: color(&self.accent),
            warn: color(&self.warn),
            button_top: color(&self.button_top),
            button_bottom: color(&self.button_bottom),
            button_edge: color(&self.button_edge),
            button_ink: color(&self.button_ink),
        }
    }
}

fn skin(v: [&str; 16], name: &str, model: &str, radius: f32) -> SkinFile {
    let s = |i: usize| v[i].to_string();
    SkinFile {
        name: name.into(),
        model: model.into(),
        desk: s(0),
        body_top: s(1),
        body_bottom: s(2),
        edge: s(3),
        rim: s(4),
        radius,
        label: s(5),
        bezel: s(6),
        screen: s(7),
        ink: s(8),
        dim: s(9),
        accent: s(10),
        warn: s(11),
        button_top: s(12),
        button_bottom: s(13),
        button_edge: s(14),
        button_ink: s(15),
    }
}

/// Built-in skins.
pub fn builtin() -> Vec<SkinFile> {
    vec![
        // desk, body top, body bottom, edge, rim, label, bezel, screen, ink,
        // dim, accent, warn, button top, button bottom, button edge, button ink
        skin(
            [
                "#d4d6da",
                "#34373c",
                "#1a1b1e",
                "#0b0c0d",
                "#ffffff1c",
                "#8d939a",
                "#050506",
                "#07080a",
                "#eef1f4",
                "#7c848c",
                "#f7931a",
                "#ff6b5e",
                "#44484e",
                "#26282c",
                "#0d0e10",
                "#e8eaed",
            ],
            "Graphite",
            "S·1",
            34.0,
        ),
        skin(
            [
                "#25272b",
                "#e3e5e8",
                "#a7acb3",
                "#6f747b",
                "#ffffff70",
                "#5b6067",
                "#151718",
                "#06120c",
                "#8dffbe",
                "#3c8a5f",
                "#46d989",
                "#ffb05e",
                "#f1f2f4",
                "#c3c7cc",
                "#7d8288",
                "#2b2e33",
            ],
            "Titanium",
            "T·1",
            40.0,
        ),
        skin(
            [
                "#ecebe8",
                "#ff8a2a",
                "#dc5410",
                "#a63c06",
                "#ffffff40",
                "#5a2400",
                "#1a1a1a",
                "#0d0d0d",
                "#ffffff",
                "#9a9a9a",
                "#ff8a2a",
                "#ff5a4e",
                "#2e2e2e",
                "#151515",
                "#000000",
                "#ffffff",
            ],
            "Signal Orange",
            "O·1",
            26.0,
        ),
        skin(
            [
                "#3a3e44",
                "#f4f1e8",
                "#d9d3c2",
                "#a8a08b",
                "#ffffff90",
                "#6d6655",
                "#c9c3b2",
                "#e8e4d8",
                "#1b1b1a",
                "#6e6a5f",
                "#1b1b1a",
                "#b3261e",
                "#fbf9f3",
                "#ddd7c6",
                "#a39b86",
                "#2a2925",
            ],
            "Paper",
            "E·1",
            22.0,
        ),
    ]
}

/// Where the chosen skin's name is kept.
fn choice_path() -> Option<std::path::PathBuf> {
    illidium_store::config_dir().map(|d| d.join("signer").join("skin"))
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
        let _ = illidium_store::write(&p, skin.name.as_bytes());
    }
}
