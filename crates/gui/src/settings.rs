//! Application settings, saved as JSON in the platform's config directory.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// The network it serves (a `Chain` name): wallets use the first
    /// server of their own network.
    #[serde(default = "mainnet")]
    pub network: String,
    /// SHA-256 of the server's self-signed TLS certificate, pinned on
    /// first use (cleared by removing the server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
}

fn mainnet() -> String {
    "Mainnet".into()
}

impl Server {
    /// Same server and transport (whatever was pinned).
    pub fn same_endpoint(&self, o: &Server) -> bool {
        self.host == o.host && self.port == o.port && self.tls == o.tls
    }
}

/// Public servers for the test networks (from Electrum's lists; those
/// answering over TLS on 2026-12-18), added once to the settings. Mainnet has none: use your
/// own node.
pub fn default_servers() -> Vec<Server> {
    [
        ("blackie.c3-soft.com", 57010, "Testnet4"),
        ("fulcrum.theuplink.net", 60002, "Testnet4"),
        ("mempool.space", 60602, "Signet"),
    ]
    .into_iter()
    .map(|(h, p, n)| Server {
        host: h.into(),
        port: p,
        tls: true,
        network: n.into(),
        cert: None,
    })
    .collect()
}

/// Version of the default server list in [`default_servers`].
const DEFAULTS: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Show amounts in satoshis instead of BTC.
    pub unit_sat: bool,
    /// New transactions are replaceable (RBF) by default.
    pub rbf: bool,
    /// Default number of change outputs (the change split across fresh
    /// addresses); each transaction can change it in the Send form.
    pub change_outputs: u32,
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
    /// SOCKS5 proxy, e.g. "127.0.0.1:9050" (Tor) or
    /// "user:password@host:port"; empty: direct.
    pub tor_proxy: String,
    /// Compare the chain tip across this many servers before trusting it.
    pub min_servers: u32,
    /// The default servers added so far (their list version), so ones
    /// the user removed do not come back. Missing in older files: 0.
    #[serde(default)]
    pub default_servers: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            unit_sat: false,
            rbf: true,
            change_outputs: 1,
            fee_preset: 1,
            spend_unconfirmed: false,
            warn_fee_rate: 200.0,
            warn_fee_percent: 10.0,
            dust_threshold: 1000,
            servers: default_servers(),
            tor_proxy: String::new(),
            min_servers: 1,
            default_servers: DEFAULTS,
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

impl Settings {
    pub fn load() -> Self {
        let mut s: Settings = path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        s.add_defaults();
        s
    }

    /// Adds the default servers the settings do not have yet (once).
    fn add_defaults(&mut self) {
        if self.default_servers >= DEFAULTS {
            return;
        }
        for d in default_servers() {
            if !self.servers.iter().any(|s| s.same_endpoint(&d)) {
                self.servers.push(d);
            }
        }
        self.default_servers = DEFAULTS;
    }

    /// The first server for `network` (a `Chain` name).
    pub fn server_for(&self, network: &str) -> Option<&Server> {
        self.servers.iter().find(|s| s.network == network)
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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    #[test]
    fn old_settings_get_the_test_servers_once() {
        let old = r#"{"servers":[{"host":"node","port":50001,"tls":false}]}"#;
        let mut s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(s.servers[0].network, "Mainnet");
        s.add_defaults();
        assert_eq!(s.server_for("Mainnet").unwrap().host, "node");
        assert_eq!(
            s.server_for("Testnet4").unwrap().host,
            "blackie.c3-soft.com"
        );
        assert!(s.server_for("Signet").is_some());
        // Removed by the user: not added again.
        s.servers.truncate(1);
        s.add_defaults();
        assert_eq!(s.servers.len(), 1);
    }

    /// Connects to every default server (network needed): `cargo test -p
    /// illidium-gui default_servers_answer -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn default_servers_answer() {
        for s in default_servers() {
            let t = illidium_chain::net::Target {
                host: s.host.clone(),
                port: s.port,
                tls: s.tls,
                pin: None,
                proxy: None,
                isolation: String::new(),
            };
            let spk =
                bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
            let r =
                illidium_chain::electrum::look_up(&t, &[spk], std::time::Duration::from_secs(30));
            eprintln!(
                "{} {}:{} → {:?}",
                s.network,
                s.host,
                s.port,
                r.map(|u| u.len())
            );
        }
    }
}
