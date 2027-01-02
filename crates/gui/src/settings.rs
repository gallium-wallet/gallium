//! Application settings, saved as JSON in the platform's config directory.

use std::path::PathBuf;

use bitcoin::hex::{DisplayHex, FromHex};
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
    /// Off: kept in the list, never connected to.
    #[serde(default = "on")]
    pub enabled: bool,
    /// Read from older settings only: the SHA-256 of a certificate pinned
    /// on first use, moved to `Settings::certs` as trusted on load.
    #[serde(default, skip_serializing)]
    pub cert: Option<String>,
}

/// A lasting decision on a server certificate no CA vouches for (see
/// `gallium_chain::certs`), with what was shown when it was made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownCert {
    /// "host:port".
    pub server: String,
    /// SHA-256 of the certificate, hex.
    pub fingerprint: String,
    /// Trusted; else rejected.
    pub trusted: bool,
    /// Trusted while already expired: accepted past its expiry date.
    #[serde(default)]
    pub expired_ok: bool,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub issuer: String,
    /// Unix seconds; 0: not known (a pin from before).
    #[serde(default)]
    pub not_after: u64,
    /// When it was decided (unix seconds; 0: a pin from before).
    #[serde(default)]
    pub decided: u64,
    /// The certificate (DER, hex), to show in full; empty for a pin from
    /// before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub der: String,
}

fn on() -> bool {
    true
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
        enabled: true,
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
    /// System notifications about transactions and alerts.
    #[serde(default)]
    pub notify: bool,
    /// With the amount in them.
    #[serde(default)]
    pub notify_amounts: bool,
    /// Electrum servers (used from milestone 2).
    pub servers: Vec<Server>,
    /// SOCKS5 proxy, e.g. "127.0.0.1:9050" (Tor) or
    /// "user:password@host:port"; empty: direct.
    pub tor_proxy: String,
    /// How many servers of its network a wallet uses at once (the first
    /// ones in the list).
    #[serde(alias = "min_servers")]
    pub servers_at_once: u32,
    /// With several servers: each address is asked of one server only
    /// (privacy) instead of every server (comparison).
    pub split_addresses: bool,
    /// Decoy addresses per address of the wallet (several servers only).
    pub decoys: u32,
    /// Random, per installation (hex): decides which server is asked
    /// about which address, and which decoys. Made on first start.
    pub privacy_key: String,
    /// The default servers added so far (their list version), so ones
    /// the user removed do not come back. Missing in older files: 0.
    #[serde(default)]
    pub default_servers: u32,
    /// Lasting decisions on server certificates no CA vouches for.
    pub certs: Vec<KnownCert>,
    /// Address intelligence: what is chosen for each list, by its file.
    pub lists: Vec<ListChoice>,
}

/// What the user chose for a list of known addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListChoice {
    /// The file's name in the `intelligence` folder.
    pub file: String,
    pub on: bool,
    pub color: String,
    /// Warn of transactions with an address on it.
    pub warn: bool,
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
            notify: false,
            notify_amounts: false,
            servers: default_servers(),
            tor_proxy: String::new(),
            servers_at_once: 1,
            split_addresses: false,
            decoys: 0,
            privacy_key: String::new(),
            default_servers: DEFAULTS,
            certs: Vec::new(),
            lists: Vec::new(),
        }
    }
}

/// `<config dir>/Gallium/settings.json`.
pub fn path() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let base = if cfg!(target_os = "macos") {
        // The account's, whatever HOME says: the only one its sandbox opens.
        gallium_harden::config_base()
    } else if cfg!(windows) {
        env("APPDATA")
    } else {
        env("XDG_CONFIG_HOME").or_else(|| env("HOME").map(|h| h.join(".config")))
    }?;
    Some(base.join("Gallium").join("settings.json"))
}

impl Settings {
    pub fn load() -> Self {
        let mut s: Settings = path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        s.add_defaults();
        if s.move_pins() {
            let _ = s.save();
        }
        s.make_key();
        s
    }

    /// Moves pins of older settings (`Server::cert`) to `certs`, trusted:
    /// the user accepted them before. Returns whether there were any.
    fn move_pins(&mut self) -> bool {
        let mut moved = false;
        for srv in &mut self.servers {
            let Some(fp) = srv.cert.take() else { continue };
            moved = true;
            let server = format!("{}:{}", srv.host, srv.port);
            if !self
                .certs
                .iter()
                .any(|c| c.server == server && c.fingerprint == fp)
            {
                self.certs.push(KnownCert {
                    server,
                    fingerprint: fp,
                    trusted: true,
                    expired_ok: false,
                    subject: String::new(),
                    issuer: String::new(),
                    not_after: 0,
                    decided: 0,
                    der: String::new(),
                });
            }
        }
        moved
    }

    /// The lasting decision on `fingerprint` of `server`, if any.
    pub fn known_cert(&self, server: &str, fingerprint: &str) -> Option<&KnownCert> {
        self.certs
            .iter()
            .find(|c| c.server == server && c.fingerprint == fingerprint)
    }

    /// Makes the privacy key if there is none (it then needs saving).
    fn make_key(&mut self) {
        if <[u8; 32]>::from_hex(&self.privacy_key).is_err() {
            let k: [u8; 32] = bitcoin::secp256k1::rand::random();
            self.privacy_key = k.to_lower_hex_string();
            let _ = self.save();
        }
    }

    pub fn key(&self) -> [u8; 32] {
        <[u8; 32]>::from_hex(&self.privacy_key).unwrap_or([0; 32])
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

    /// The servers a wallet on `network` uses: the first
    /// `servers_at_once` of its network that are on.
    pub fn servers_for(&self, network: &str) -> Vec<&Server> {
        self.servers
            .iter()
            .filter(|s| s.network == network && s.enabled)
            .take(self.servers_at_once.max(1) as usize)
            .collect()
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

    /// A certificate pinned by an older version stays trusted, now as a
    /// known certificate; the server no longer carries it.
    #[test]
    fn old_pins_become_trusted_certificates() {
        let fp = "ab".repeat(32);
        let old =
            format!(r#"{{"servers":[{{"host":"node","port":50002,"tls":true,"cert":"{fp}"}}]}}"#);
        let mut s: Settings = serde_json::from_str(&old).unwrap();
        assert!(s.move_pins());
        let c = s.known_cert("node:50002", &fp).unwrap();
        assert!(c.trusted && !c.expired_ok);
        assert_eq!(s.servers[0].cert, None);
        assert!(!serde_json::to_string(&s).unwrap().contains("\"cert\""));
        assert!(!s.move_pins(), "once");
        assert_eq!(s.certs.len(), 1);
    }

    #[test]
    fn old_settings_get_the_test_servers_once() {
        let old = r#"{"servers":[{"host":"node","port":50001,"tls":false}]}"#;
        let mut s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(s.servers[0].network, "Mainnet");
        s.add_defaults();
        assert_eq!(s.servers_for("Mainnet")[0].host, "node");
        assert_eq!(s.servers_for("Testnet4")[0].host, "blackie.c3-soft.com");
        assert!(!s.servers_for("Signet").is_empty());
        // Turned off: kept, but not used; older files have them on.
        s.servers[0].enabled = false;
        assert!(s.servers_for("Mainnet").is_empty());
        assert_eq!(s.servers.len(), 4);
        s.servers[0].enabled = true;
        // Removed by the user: not added again.
        s.servers.truncate(1);
        s.add_defaults();
        assert_eq!(s.servers.len(), 1);
    }

    /// Connects to every default server (network needed): `cargo test -p
    /// gallium-gui default_servers_answer -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn default_servers_answer() {
        for s in default_servers() {
            let t = gallium_chain::net::Target {
                host: s.host.clone(),
                port: s.port,
                tls: s.tls,
                certs: gallium_chain::net::CertStore::new(),
                proxy: None,
                isolation: String::new(),
            };
            let spk =
                bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
            let r =
                gallium_chain::electrum::look_up(&t, &[spk], std::time::Duration::from_secs(30));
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
