//! Application settings, saved as JSON in the platform's config directory.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Show amounts in satoshis instead of BTC.
    pub unit_sat: bool,
    /// New transactions are replaceable (RBF) by default.
    pub rbf: bool,
    /// Default fee preset for new transactions: 0 slow, 1 normal, 2 fast.
    pub fee_preset: u8,
    /// Let automatic coin selection use unconfirmed payments from others.
    pub spend_unconfirmed: bool,
    pub warn_fee_rate: f64,
    pub warn_fee_percent: f64,
    /// Unsolicited incoming coins below this are frozen automatically.
    pub dust_threshold: u64,
    /// Electrum servers (used from milestone 2).
    pub servers: Vec<Server>,
    /// SOCKS5 proxy for Tor, e.g. "127.0.0.1:9050"; empty: direct.
    pub tor_proxy: String,
    /// Compare the chain tip across this many servers before trusting it.
    pub min_servers: u32,
    /// Wallet files open when the app was last closed.
    pub open_wallets: Vec<String>,
    /// Encrypted wallets: 0 ask for the password for each use of the keys,
    /// 1 unlock once when opening.
    pub unlock_mode: u8,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            unit_sat: false,
            rbf: true,
            fee_preset: 1,
            spend_unconfirmed: false,
            warn_fee_rate: 200.0,
            warn_fee_percent: 10.0,
            dust_threshold: 1000,
            servers: Vec::new(),
            tor_proxy: String::new(),
            min_servers: 1,
            open_wallets: Vec::new(),
            unlock_mode: 0,
        }
    }
}

/// `<config dir>/Illidium/settings.json`.
pub fn path() -> Option<PathBuf> {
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
    Some(base.join("Illidium").join("settings.json"))
}

/// `<config dir>/Illidium/wallets`.
pub fn wallets_dir() -> PathBuf {
    path()
        .and_then(|p| p.parent().map(|d| d.join("wallets")))
        .unwrap_or_else(|| PathBuf::from("wallets"))
}

impl Settings {
    pub fn load() -> Self {
        path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<PathBuf, String> {
        let p = path().ok_or("no config directory")?;
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        // Write then rename, so a crash never leaves a half-written file.
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
        Ok(p)
    }
}
