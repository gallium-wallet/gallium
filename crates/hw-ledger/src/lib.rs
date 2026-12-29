//! Ledger (Nano S Plus, Nano X, Stax, Flex) with its Bitcoin app 2.x,
//! through Ledger's own client (`ledger_bitcoin_client`), over USB HID or
//! the Speculos emulator's TCP port.
//!
//! The app works with wallet policies: each single-key account is the
//! default policy of its type (`wpkh(@0/**)` with the account's key), which
//! the app accepts without registering. A PSBT is signed account by
//! account (one confirmation on the device each), and every signature is
//! checked against the PSBT before it is kept.
//!
//! Every call is one session ([`gallium_hw::Driver`]): find the device,
//! wait until it is unlocked and the right Bitcoin app is open ("Bitcoin",
//! or "Bitcoin Test" for test networks), do the work.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use bitcoin::{Network, NetworkKind, Psbt};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::{MultiKey, Policy};
use gallium_core::types::ScriptType;
use gallium_hw::{Driver, Error, Multisig, Prompt, Ui, account_path};
use ledger_bitcoin_client::apdu::StatusWord;
use ledger_bitcoin_client::error::BitcoinClientError;
use ledger_bitcoin_client::wallet::Version;
use ledger_bitcoin_client::{BitcoinClient, SignPsbtYieldedObject, WalletPolicy};

pub mod link;

use link::Link;

/// How often to look again while the device is missing, locked or in
/// another app.
const LOOK: Duration = Duration::from_millis(700);
/// Longest message the driver sends to be signed.
pub const MAX_MESSAGE: usize = 1 << 16;

type Client<'a> = BitcoinClient<Link<'a>>;

/// The Ledger driver.
pub struct Ledger {
    /// The Speculos emulator's APDU port on this computer, instead of USB.
    #[cfg(feature = "emulator")]
    emulator: Option<u16>,
    /// Multisig wallets registered on Ledgers: the app's proof of each
    /// registration (an HMAC under the device's own key), by policy id.
    registrations: Registrations,
}

/// Where the registrations are kept: a file of the signer's (they are
/// no secret: without one, the multisig is only registered again), or
/// memory alone (the emulator).
struct Registrations {
    file: Option<PathBuf>,
    known: Mutex<Option<BTreeMap<String, String>>>,
}

impl Registrations {
    fn all(&self) -> BTreeMap<String, String> {
        let mut k = self.known.lock().unwrap_or_else(|p| p.into_inner());
        k.get_or_insert_with(|| {
            self.file
                .as_ref()
                .and_then(|f| std::fs::read(f).ok())
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        })
        .clone()
    }

    fn get(&self, id: &[u8; 32]) -> Option<[u8; 32]> {
        let h = self.all().get(&hex(id)).cloned()?;
        let b: Vec<u8> = (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
            .collect::<Option<_>>()?;
        b.try_into().ok()
    }

    fn put(&self, id: &[u8; 32], hmac: &[u8; 32]) -> Result<(), Error> {
        let mut all = self.all();
        all.insert(hex(id), hex(hmac));
        *self.known.lock().unwrap_or_else(|p| p.into_inner()) = Some(all.clone());
        let Some(f) = &self.file else { return Ok(()) };
        let io = |e: std::io::Error| Error::Device(format!("keeping the Ledger registration: {e}"));
        if let Some(dir) = f.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        let tmp = f.with_extension("tmp");
        let data = serde_json::to_vec_pretty(&all).map_err(|e| Error::Device(e.to_string()))?;
        std::fs::write(&tmp, data).map_err(io)?;
        std::fs::rename(&tmp, f).map_err(io)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Ledger {
    /// The driver, keeping multisig registrations in `registrations` (a
    /// file).
    pub fn new(registrations: PathBuf) -> Ledger {
        Ledger {
            #[cfg(feature = "emulator")]
            emulator: None,
            registrations: Registrations {
                file: Some(registrations),
                known: Mutex::new(None),
            },
        }
    }

    /// Talks to the Speculos emulator on `127.0.0.1:port` instead of USB.
    #[cfg(feature = "emulator")]
    pub fn emulator(port: u16) -> Ledger {
        Ledger {
            emulator: Some(port),
            registrations: Registrations {
                file: None,
                known: Mutex::new(None),
            },
        }
    }

    pub fn is_emulator(&self) -> bool {
        #[cfg(feature = "emulator")]
        return self.emulator.is_some();
        #[cfg(not(feature = "emulator"))]
        false
    }

    fn link<'a>(&self, ui: &'a dyn Ui) -> Result<Option<Link<'a>>, Error> {
        #[cfg(feature = "emulator")]
        if let Some(port) = self.emulator {
            return Link::emulator(port, ui).map(Some);
        }
        let Some(info) = find()? else {
            return Ok(None);
        };
        let hid = gallium_usb::Hid::open(&info).map_err(|_| {
            Error::Device("the Ledger is in use by another program (close Ledger Live)".into())
        })?;
        Ok(Some(Link::hid(hid, ui)))
    }

    /// One session on `network`'s Bitcoin app: `work` runs once it is
    /// open on the unlocked device.
    pub fn session<T>(
        &self,
        network: Network,
        ui: &dyn Ui,
        work: impl FnOnce(&Client) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let want = app_for(network);
        loop {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            let Some(link) = self.link(ui)? else {
                ui.prompt(Prompt::Connect);
                std::thread::sleep(LOOK);
                continue;
            };
            match running_app(&link) {
                Ok(name) if name == want => {
                    ui.prompt(Prompt::Working);
                    return work(&BitcoinClient::new(link));
                }
                Ok(name) if self.is_emulator() => {
                    return Err(Error::Device(format!(
                        "the Ledger emulator runs the {name:?} app; this needs {want:?}"
                    )));
                }
                // The dashboard ("BOLOS") or another app: opening one makes
                // the device start over on USB, so look again.
                Ok(_) => ui.prompt(Prompt::OpenApp(want.into())),
                Err(Locked) => ui.prompt(Prompt::Unlock),
            }
            drop(link);
            std::thread::sleep(LOOK);
        }
    }
}

/// The app for `network`: Ledger has one for Bitcoin and one for tests.
pub fn app_for(network: Network) -> &'static str {
    if network == Network::Bitcoin {
        "Bitcoin"
    } else {
        "Bitcoin Test"
    }
}

struct Locked;

/// The name of the app open on the device ("BOLOS" on the dashboard).
fn running_app(link: &Link) -> Result<String, Locked> {
    // GET_APP_AND_VERSION, answered by the dashboard and every app.
    let Ok((sw, d)) = link.exchange_raw(&[0xb0, 0x01, 0x00, 0x00, 0x00]) else {
        return Ok(String::new());
    };
    if sw == StatusWord::DeviceLocked || sw == StatusWord::SecurityStatusNotSatisfied {
        return Err(Locked);
    }
    if sw != StatusWord::OK || d.len() < 2 || d[0] != 1 {
        return Ok(String::new());
    }
    let n = d[1] as usize;
    Ok(d.get(2..2 + n)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default())
}

/// The first Ledger plugged in (its wallet interface).
fn find() -> Result<Option<gallium_usb::Info>, Error> {
    let all = gallium_usb::list(link::VENDOR, 0).map_err(|e| Error::Device(e.to_string()))?;
    Ok(all
        .into_iter()
        .find(|d| d.usage_page == 0xffa0 || d.interface == 0))
}

fn device(e: BitcoinClientError<Error>) -> Error {
    match e {
        BitcoinClientError::Transport(e) => e,
        BitcoinClientError::Device { status, .. } if status == StatusWord::Deny => Error::Declined,
        BitcoinClientError::Device { status, .. }
            if status == StatusWord::DeviceLocked
                || status == StatusWord::SecurityStatusNotSatisfied =>
        {
            Error::Device("the Ledger locked itself: unlock it and try again".into())
        }
        e => Error::Device(format!("Ledger: {e:?}")),
    }
}

/// The default wallet policy's descriptor template for a single-key type.
fn template(t: ScriptType) -> Option<&'static str> {
    match t {
        ScriptType::P2pkh => Some("pkh(@0/**)"),
        ScriptType::P2shP2wpkh => Some("sh(wpkh(@0/**))"),
        ScriptType::P2wpkh => Some("wpkh(@0/**)"),
        ScriptType::P2tr => Some("tr(@0/**)"),
        ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => None,
    }
}

/// The single-key type of a standard account path (by its purpose).
fn type_of(account: &DerivationPath) -> Option<ScriptType> {
    match account.as_ref().first()? {
        ChildNumber::Hardened { index: 44 } => Some(ScriptType::P2pkh),
        ChildNumber::Hardened { index: 49 } => Some(ScriptType::P2shP2wpkh),
        ChildNumber::Hardened { index: 84 } => Some(ScriptType::P2wpkh),
        ChildNumber::Hardened { index: 86 } => Some(ScriptType::P2tr),
        _ => None,
    }
}

/// The default policy of the account at `account` (purpose'/coin'/n').
fn policy(c: &Client, fp: Fingerprint, account: &DerivationPath) -> Result<WalletPolicy, Error> {
    let t = type_of(account)
        .and_then(template)
        .ok_or_else(|| Error::Device(format!("{account} is not a standard single-key account")))?;
    let xpub = c.get_extended_pubkey(account, false).map_err(device)?;
    Ok(WalletPolicy::new(
        String::new(),
        Version::V2,
        t.into(),
        vec![((fp, account.clone()), xpub)],
    ))
}

/// purpose'/coin'/account' and the rest.
fn split_path(path: &DerivationPath) -> Option<(DerivationPath, &[ChildNumber])> {
    let p = path.as_ref();
    (p.len() >= 3).then(|| (DerivationPath::from(p[..3].to_vec()), &p[3..]))
}

pub fn accounts(
    c: &Client,
    network: Network,
    wanted: &[(ScriptType, u32)],
) -> Result<Vec<Account>, Error> {
    let fingerprint = c.get_master_fingerprint().map_err(device)?;
    let mut out = Vec::new();
    for &(script_type, n) in wanted {
        if template(script_type).is_none() {
            continue;
        }
        let path = account_path(script_type, network, n);
        let xpub = c.get_extended_pubkey(&path, false).map_err(device)?;
        if xpub.network != NetworkKind::from(network) || xpub.depth != 3 {
            return Err(Error::Device(format!(
                "Ledger: key for {path} is not an account key of this network"
            )));
        }
        out.push(Account {
            script_type,
            key: AccountXpub {
                fingerprint,
                path,
                xpub,
            },
        });
    }
    Ok(out)
}

pub fn show_address(
    c: &Client,
    network: Network,
    script_type: ScriptType,
    path: &DerivationPath,
    ui: &dyn Ui,
) -> Result<String, Error> {
    let not_standard = || {
        Error::Device(format!(
            "{path} is not a receive or change address of a standard account"
        ))
    };
    let (account, rest) = split_path(path).ok_or_else(not_standard)?;
    let (change, index) = match rest {
        [
            ChildNumber::Normal { index: c },
            ChildNumber::Normal { index: i },
        ] if *c <= 1 => (*c == 1, *i),
        _ => return Err(not_standard()),
    };
    if type_of(&account) != Some(script_type) {
        return Err(not_standard());
    }
    let fp = c.get_master_fingerprint().map_err(device)?;
    let p = policy(c, fp, &account)?;
    ui.prompt(Prompt::Confirm);
    let a = c
        .get_wallet_address(&p, None, change, index, true)
        .map_err(device)?;
    let a = a
        .require_network(network)
        .map_err(|_| Error::Device("Ledger: address of another network".into()))?;
    Ok(a.to_string())
}

pub fn sign(c: &Client, psbt: &mut Psbt, ui: &dyn Ui) -> Result<(), Error> {
    let fp = c.get_master_fingerprint().map_err(device)?;
    // The accounts whose keys the inputs need (in order of appearance).
    let mut accounts: BTreeMap<String, DerivationPath> = BTreeMap::new();
    for pin in &psbt.inputs {
        let origins = pin
            .bip32_derivation
            .values()
            .chain(pin.tap_key_origins.values().map(|(_, k)| k));
        for (f, path) in origins {
            if *f == fp
                && let Some((account, _)) = split_path(path)
            {
                accounts.entry(account.to_string()).or_insert(account);
            }
        }
    }
    if accounts.is_empty() {
        return Err(Error::Device(
            "no input is this Ledger's (another device, or another passphrase?)".into(),
        ));
    }
    for account in accounts.values() {
        let p = policy(c, fp, account)?;
        ui.prompt(Prompt::Confirm);
        let sigs = c.sign_psbt(psbt, &p, None).map_err(device)?;
        ui.prompt(Prompt::Working);
        for (i, s) in sigs {
            if let SignPsbtYieldedObject::Partial(s) = s {
                ledger_bitcoin_client::psbt::apply_partial_signature(psbt, i, s)
                    .map_err(|e| Error::Device(format!("Ledger: bad signature: {e:?}")))?;
            }
        }
    }
    gallium_hw::check_signatures(psbt).map_err(|i| {
        Error::Device(format!(
            "the Ledger's signature for input {i} does not fit: refused"
        ))
    })
}

pub fn sign_message(
    c: &Client,
    script_type: ScriptType,
    path: &DerivationPath,
    message: &[u8],
    ui: &dyn Ui,
) -> Result<(u8, [u8; 64]), Error> {
    if !matches!(
        script_type,
        ScriptType::P2pkh | ScriptType::P2shP2wpkh | ScriptType::P2wpkh
    ) {
        return Err(Error::Device(format!(
            "Ledger signs messages with legacy, nested segwit and segwit addresses, not {}",
            script_type.short()
        )));
    }
    if message.len() > MAX_MESSAGE {
        return Err(Error::Device(format!(
            "messages of up to {MAX_MESSAGE} bytes"
        )));
    }
    ui.prompt(Prompt::Confirm);
    let (header, sig) = c.sign_message(message, path).map_err(device)?;
    if !(27..=42).contains(&header) {
        return Err(Error::Device("Ledger: bad message signature".into()));
    }
    Ok(((header - 27) & 3, sig.serialize_compact()))
}

/// Longest name a multisig is registered under (the oldest 2.x apps'
/// limit).
const MAX_NAME: usize = 16;

/// The multisig as the Bitcoin app's wallet policy.
fn multisig_policy(ms: Multisig) -> Result<WalletPolicy, Error> {
    use ledger_bitcoin_client::wallet::AddressType;
    let t = match ms.policy.script_type {
        ScriptType::P2wshMulti => AddressType::NativeSegwit,
        ScriptType::P2shP2wshMulti => AddressType::NestedSegwit,
        _ => return Err(Error::Device("not a multisig".into())),
    };
    WalletPolicy::new_multisig(
        gallium_hw::device_name(ms.name, MAX_NAME),
        Version::V2,
        t,
        ms.policy.threshold,
        ms.policy
            .keys
            .iter()
            .map(|k| ((k.fingerprint, k.path.clone()), k.xpub)),
        true,
    )
    .map_err(|e| Error::Device(format!("Ledger: {e:?}")))
}

/// This Ledger's key in `p`, checked to be its own.
fn own_key(c: &Client, p: &Policy) -> Result<(), Error> {
    let fp = c.get_master_fingerprint().map_err(device)?;
    let k = p.keys.iter().find(|k| k.fingerprint == fp).ok_or_else(|| {
        Error::Device(format!(
            "this Ledger [{fp}] holds none of the multisig's keys (another passphrase?)"
        ))
    })?;
    let x = c.get_extended_pubkey(&k.path, false).map_err(device)?;
    if x.public_key != k.xpub.public_key {
        return Err(Error::Device(format!(
            "the multisig's key [{fp}/{}] is not this Ledger's",
            k.path
        )));
    }
    Ok(())
}

impl Ledger {
    /// The multisig's policy and its registration on this device: the one
    /// kept, or a new one (the user checks the keys on the device).
    fn registered(
        &self,
        c: &Client,
        ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(WalletPolicy, [u8; 32]), Error> {
        own_key(c, ms.policy)?;
        let p = multisig_policy(ms)?;
        let id = p.id();
        if let Some(hmac) = self.registrations.get(&id) {
            // Kept for another Ledger (same keys, another device)? It
            // answers a wrong HMAC with an error: register again then.
            if c.get_wallet_address(&p, Some(&hmac), false, 0, false)
                .is_ok()
            {
                return Ok((p, hmac));
            }
        }
        ui.prompt(Prompt::Confirm);
        let (got, hmac) = c.register_wallet(&p).map_err(device)?;
        ui.prompt(Prompt::Working);
        if got != id {
            return Err(Error::Device("Ledger: registered another wallet".into()));
        }
        self.registrations.put(&id, &hmac)?;
        Ok((p, hmac))
    }
}

impl Driver for Ledger {
    fn id(&self) -> &'static str {
        "ledger"
    }

    fn name(&self) -> &'static str {
        if self.is_emulator() {
            "Ledger emulator"
        } else {
            "Ledger"
        }
    }

    fn present(&self) -> bool {
        self.is_emulator() || find().ok().flatten().is_some()
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        self.session(network, ui, |c| accounts(c, network, wanted))
    }

    fn sign(&self, psbt: &mut Psbt, network: Network, ui: &dyn Ui) -> Result<(), Error> {
        self.session(network, ui, |c| sign(c, psbt, ui))
    }

    fn show_address(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        self.session(network, ui, |c| {
            show_address(c, network, script_type, path, ui)
        })
    }

    fn sign_message(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        message: &[u8],
        ui: &dyn Ui,
    ) -> Result<(u8, [u8; 64]), Error> {
        self.session(network, ui, |c| {
            sign_message(c, script_type, path, message, ui)
        })
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        self.session(network, ui, |c| {
            let fingerprint = c.get_master_fingerprint().map_err(device)?;
            let xpub = c.get_extended_pubkey(path, false).map_err(device)?;
            if xpub.network != NetworkKind::from(network) || usize::from(xpub.depth) != path.len() {
                return Err(Error::Device(format!(
                    "Ledger: key for {path} is not of this network"
                )));
            }
            Ok(MultiKey {
                fingerprint,
                path: path.clone(),
                xpub,
            })
        })
    }

    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        network: Network,
        ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        self.session(network, ui, |c| {
            let (p, hmac) = self.registered(c, ms, ui)?;
            ui.prompt(Prompt::Confirm);
            let sigs = c.sign_psbt(psbt, &p, Some(&hmac)).map_err(device)?;
            ui.prompt(Prompt::Working);
            for (i, s) in sigs {
                if let SignPsbtYieldedObject::Partial(s) = s {
                    ledger_bitcoin_client::psbt::apply_partial_signature(psbt, i, s)
                        .map_err(|e| Error::Device(format!("Ledger: bad signature: {e:?}")))?;
                }
            }
            gallium_hw::check_signatures(psbt).map_err(|i| {
                Error::Device(format!(
                    "the Ledger's signature for input {i} does not fit: refused"
                ))
            })
        })
    }

    fn show_multisig_address(
        &self,
        network: Network,
        ms: Multisig,
        change: bool,
        index: u32,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        self.session(network, ui, |c| {
            let (p, hmac) = self.registered(c, ms, ui)?;
            ui.prompt(Prompt::Confirm);
            let a = c
                .get_wallet_address(&p, Some(&hmac), change, index, true)
                .map_err(device)?;
            let a = a
                .require_network(network)
                .map_err(|_| Error::Device("Ledger: address of another network".into()))?;
            Ok(a.to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn standard_accounts() {
        let a = DerivationPath::from_str("m/84'/0'/3'").unwrap();
        assert_eq!(type_of(&a), Some(ScriptType::P2wpkh));
        assert_eq!(template(ScriptType::P2tr), Some("tr(@0/**)"));
        assert!(template(ScriptType::P2wshMulti).is_none());
        let full = DerivationPath::from_str("m/86'/1'/0'/1/7").unwrap();
        let (acc, rest) = split_path(&full).unwrap();
        assert_eq!(acc.to_string(), "86'/1'/0'");
        assert_eq!(rest.len(), 2);
        assert_eq!(app_for(Network::Signet), "Bitcoin Test");
    }
}
