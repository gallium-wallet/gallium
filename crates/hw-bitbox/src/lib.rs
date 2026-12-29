//! BitBox02 (all editions, Nova included) through the vendor's library,
//! `bitbox-api`, with `gallium-usb` as its transport.
//!
//! Every call is one session ([`gallium_hw::Driver`]): find the device,
//! open the encrypted channel (Noise), wait while the user unlocks it,
//! show the pairing code the first time, do the work. The pairing (this
//! computer's channel key and the devices it has paired with) is kept in a
//! file of the signer's; a device seen before pairs without a code.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitbox_api::pb;
use bitbox_api::runtime::DefaultRuntime;
use bitbox_api::{BitBox, ConfigError, Keypath, NoiseConfig, NoiseConfigData, PairedBitBox};
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::{Network, NetworkKind, Psbt};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::{MultiKey, Policy};
use gallium_core::types::ScriptType;
use gallium_hw::{Driver, Error, Multisig, Prompt, Ui, account_path};

const VENDOR: u16 = 0x03eb;
const PRODUCT: u16 = 0x2403;
/// What the firmware calls itself (bootloaders are not these).
const FIRMWARES: [&str; 4] = [
    "BitBox02",
    "BitBox02BTC",
    "BitBox02 Nova Multi",
    "BitBox02 Nova BTC-only",
];
/// How often to look for a device while none is plugged in.
const LOOK: Duration = Duration::from_millis(500);
/// Longest wait for one USB report before checking for ✕.
const READ: Duration = Duration::from_millis(200);

type Paired = PairedBitBox<DefaultRuntime>;

/// The BitBox02 driver.
pub struct BitBox02 {
    /// The pairing file.
    pairing: PathBuf,
    #[cfg(feature = "simulator")]
    simulator: Option<String>,
}

impl BitBox02 {
    /// The driver, keeping its pairing in `pairing` (a file).
    pub fn new(pairing: PathBuf) -> BitBox02 {
        BitBox02 {
            pairing,
            #[cfg(feature = "simulator")]
            simulator: None,
        }
    }

    /// Talks to the BitBox02 simulator at `endpoint` (`127.0.0.1:15423`)
    /// instead of a device.
    #[cfg(feature = "simulator")]
    pub fn simulator(pairing: PathBuf, endpoint: &str) -> BitBox02 {
        BitBox02 {
            pairing,
            simulator: Some(endpoint.to_string()),
        }
    }

    /// Seeds the simulator with its test mnemonic (the simulator starts
    /// without one).
    #[cfg(feature = "simulator")]
    pub fn seed_simulator(&self, ui: &dyn Ui) -> Result<(), Error> {
        self.session(ui, async |bb| {
            if bb.device_info().await?.initialized {
                return Ok(());
            }
            bb.restore_from_mnemonic().await
        })
    }

    /// One session: `work` runs once the device is unlocked and paired.
    fn session<T>(
        &self,
        ui: &dyn Ui,
        work: impl AsyncFnOnce(&Paired) -> Result<T, bitbox_api::error::Error>,
    ) -> Result<T, Error> {
        let stop = Arc::new(AtomicBool::new(false));
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            // ✕ on the signer stops a read that waits on the device.
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    if ui.cancelled() {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            let r = self.run(ui, stop.clone(), work);
            done.store(true, Ordering::Relaxed);
            if stop.load(Ordering::Relaxed) {
                Err(Error::Cancelled)
            } else {
                r
            }
        })
    }

    fn run<T>(
        &self,
        ui: &dyn Ui,
        stop: Arc<AtomicBool>,
        work: impl AsyncFnOnce(&Paired) -> Result<T, bitbox_api::error::Error>,
    ) -> Result<T, Error> {
        let noise = Box::new(Pairing(self.pairing.clone()));
        #[cfg(feature = "simulator")]
        if let Some(endpoint) = &self.simulator {
            return pollster::block_on(async {
                let bb = BitBox::<DefaultRuntime>::from_simulator(Some(endpoint), noise)
                    .await
                    .map_err(device)?;
                paired(bb, ui, work).await
            });
        }
        let info = loop {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            if let Some(i) = find()? {
                break i;
            }
            ui.prompt(Prompt::Connect);
            std::thread::sleep(LOOK);
        };
        ui.prompt(Prompt::Working);
        let hid = gallium_usb::Hid::open(&info).map_err(|e| Error::Device(e.to_string()))?;
        pollster::block_on(async {
            let bb = BitBox::<DefaultRuntime>::from_transport(Box::new(Usb { hid, stop }), noise)
                .await
                .map_err(device)?;
            paired(bb, ui, work).await
        })
    }
}

async fn paired<T>(
    bb: BitBox<DefaultRuntime>,
    ui: &dyn Ui,
    work: impl AsyncFnOnce(&Paired) -> Result<T, bitbox_api::error::Error>,
) -> Result<T, Error> {
    ui.prompt(Prompt::Unlock);
    let pairing = bb.unlock_and_pair().await.map_err(device)?;
    if let Some(code) = pairing.get_pairing_code() {
        ui.prompt(Prompt::Pairing(code));
    }
    let paired = pairing.wait_confirm().await.map_err(device)?;
    ui.prompt(Prompt::Working);
    work(&paired).await.map_err(device)
}

/// The first BitBox02 plugged in (its firmware's HID interface).
fn find() -> Result<Option<gallium_usb::Info>, Error> {
    let all = gallium_usb::list(VENDOR, PRODUCT).map_err(|e| Error::Device(e.to_string()))?;
    Ok(all.into_iter().find(|d| {
        d.product_name
            .as_deref()
            .is_some_and(|n| FIRMWARES.contains(&n))
            && (d.usage_page == 0xffff || d.interface == 0)
    }))
}

fn device(e: bitbox_api::error::Error) -> Error {
    use bitbox_api::error::{BitBoxError, Error as E};
    match e {
        E::BitBox(BitBoxError::UserAbort) | E::NoisePairingRejected => Error::Declined,
        E::Version(v) => Error::Device(format!(
            "the BitBox02 needs firmware {v}: update it with the BitBoxApp"
        )),
        E::Communication(_) => Error::Device("the BitBox02 stopped answering".into()),
        e => Error::Device(format!("BitBox02: {e}")),
    }
}

fn coin(network: Network) -> pb::BtcCoin {
    match network {
        Network::Bitcoin => pb::BtcCoin::Btc,
        Network::Regtest => pb::BtcCoin::Rbtc,
        _ => pb::BtcCoin::Tbtc,
    }
}

fn simple(t: ScriptType) -> Option<pb::btc_script_config::SimpleType> {
    use pb::btc_script_config::SimpleType;
    match t {
        ScriptType::P2wpkh => Some(SimpleType::P2wpkh),
        ScriptType::P2shP2wpkh => Some(SimpleType::P2wpkhP2sh),
        ScriptType::P2tr => Some(SimpleType::P2tr),
        _ => None,
    }
}

/// Longest name the BitBox02 registers a multisig under.
const MAX_NAME: usize = 30;

/// The multisig as the BitBox02 takes it, with our key's account path.
/// Unknown to it until registered ([`registered`]).
fn multisig_config(
    p: &Policy,
    fp: Fingerprint,
) -> Result<(pb::BtcScriptConfig, Keypath, DerivationPath), Error> {
    use pb::btc_script_config::multisig::ScriptType as T;
    let ours = gallium_hw::own_key(p, fp).ok_or_else(|| {
        Error::Device(format!(
            "this BitBox02 [{fp}] holds none of the multisig's keys (another passphrase?)"
        ))
    })?;
    let t = match p.script_type {
        ScriptType::P2wshMulti => T::P2wsh,
        ScriptType::P2shP2wshMulti => T::P2wshP2sh,
        _ => return Err(Error::Device("not a multisig".into())),
    };
    let xpubs: Vec<Xpub> = p.keys.iter().map(|k| k.xpub).collect();
    let config =
        bitbox_api::btc::make_script_config_multisig(p.threshold as u32, &xpubs, ours as u32, t);
    let path = p.keys[ours].path.clone();
    Ok((config, Keypath::from(&path), path))
}

fn fingerprint(fp: &str) -> Result<Fingerprint, bitbox_api::error::Error> {
    Fingerprint::from_str(fp).map_err(|_| bitbox_api::error::Error::UnexpectedResponse)
}

/// Registers the multisig on the device if it is not yet (the user
/// checks its keys there and confirms).
async fn registered(
    bb: &Paired,
    ui: &dyn Ui,
    network: Network,
    ms: Multisig<'_>,
) -> Result<(pb::BtcScriptConfig, DerivationPath), bitbox_api::error::Error> {
    let fp = fingerprint(&bb.root_fingerprint().await?)?;
    let (config, keypath, path) =
        multisig_config(ms.policy, fp).map_err(|_| bitbox_api::error::Error::UnexpectedResponse)?;
    if !bb
        .btc_is_script_config_registered(coin(network), &config, Some(&keypath))
        .await?
    {
        ui.prompt(Prompt::Confirm);
        // Names are unique on the device: another multisig with the same
        // name gets a number.
        let base = gallium_hw::device_name(ms.name, MAX_NAME - 3);
        for n in 1.. {
            let name = if n == 1 {
                base.clone()
            } else {
                format!("{base} {n}")
            };
            match bb
                .btc_register_script_config(
                    coin(network),
                    &config,
                    Some(&keypath),
                    pb::btc_register_script_config_request::XPubType::AutoXpubTpub,
                    Some(&name),
                )
                .await
            {
                Err(bitbox_api::error::Error::BitBox(
                    bitbox_api::error::BitBoxError::Duplicate,
                )) if n < 99 => continue,
                r => {
                    r?;
                    break;
                }
            }
        }
        ui.prompt(Prompt::Working);
    }
    Ok((config, path))
}

/// Checks the device holds a key of the multisig before anything goes to
/// it, so "not yours" is said plainly instead of as a device error.
fn check_ours(fp: &str, p: &Policy) -> Result<(), bitbox_api::error::Error> {
    multisig_config(p, fingerprint(fp)?)
        .map(|_| ())
        .map_err(|_| bitbox_api::error::Error::UnexpectedResponse)
}

impl Driver for BitBox02 {
    fn id(&self) -> &'static str {
        "bitbox02"
    }

    fn name(&self) -> &'static str {
        "BitBox02"
    }

    fn present(&self) -> bool {
        find().ok().flatten().is_some()
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        // Single-key types it does (no legacy P2PKH).
        let wanted: Vec<_> = wanted
            .iter()
            .filter(|(t, _)| simple(*t).is_some())
            .map(|&(t, n)| (t, account_path(t, network, n)))
            .collect();
        let keypaths: Vec<Keypath> = wanted.iter().map(|(_, p)| Keypath::from(p)).collect();
        let xpub_type = if network == Network::Bitcoin {
            pb::btc_xpubs_request::XPubType::Xpub
        } else {
            pb::btc_xpubs_request::XPubType::Tpub
        };
        let (fp, xpubs) = self.session(ui, async |bb| {
            let fp = bb.root_fingerprint().await?;
            let xpubs = bb.btc_xpubs(coin(network), &keypaths, xpub_type).await?;
            Ok((fp, xpubs))
        })?;
        let fingerprint = Fingerprint::from_str(&fp)
            .map_err(|_| Error::Device(format!("BitBox02: bad fingerprint {fp:?}")))?;
        if xpubs.len() != wanted.len() {
            return Err(Error::Device("BitBox02: wrong number of keys".into()));
        }
        wanted
            .into_iter()
            .zip(xpubs)
            .map(|((script_type, path), x)| {
                let xpub = Xpub::from_str(&x)
                    .map_err(|e| Error::Device(format!("BitBox02: bad key: {e}")))?;
                if xpub.network != NetworkKind::from(network) || xpub.depth != 3 {
                    return Err(Error::Device(format!(
                        "BitBox02: key for {path} is not an account key of this network"
                    )));
                }
                Ok(Account {
                    script_type,
                    key: AccountXpub {
                        fingerprint,
                        path,
                        xpub,
                    },
                })
            })
            .collect()
    }

    fn sign(&self, psbt: &mut Psbt, network: Network, ui: &dyn Ui) -> Result<(), Error> {
        self.session(ui, async |bb| {
            ui.prompt(Prompt::Confirm);
            bb.btc_sign_psbt(
                coin(network),
                psbt,
                None,
                pb::btc_sign_init_request::FormatUnit::Default,
            )
            .await
        })
    }

    fn show_address(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        let config = simple(script_type).ok_or_else(|| {
            Error::Device(format!("BitBox02 does not do {}", script_type.short()))
        })?;
        let config = bitbox_api::btc::make_script_config_simple(config);
        let keypath = Keypath::from(path);
        self.session(ui, async |bb| {
            ui.prompt(Prompt::Confirm);
            bb.btc_address(coin(network), &keypath, &config, true).await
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
        // Taproot needs BIP-322, which the BitBox02 does not do.
        let config = match script_type {
            ScriptType::P2wpkh | ScriptType::P2shP2wpkh => simple(script_type),
            _ => None,
        }
        .ok_or_else(|| {
            Error::Device(format!(
                "BitBox02 signs messages with segwit and nested segwit addresses only, not {}",
                script_type.short()
            ))
        })?;
        if message.len() > MAX_MESSAGE {
            return Err(Error::Device(format!(
                "BitBox02 signs messages of up to {MAX_MESSAGE} bytes"
            )));
        }
        let config = pb::BtcScriptConfigWithKeypath {
            script_config: Some(bitbox_api::btc::make_script_config_simple(config)),
            keypath: Keypath::from(path).to_vec(),
        };
        let s = self.session(ui, async |bb| {
            ui.prompt(Prompt::Confirm);
            bb.btc_sign_message(coin(network), config, message).await
        })?;
        let compact: [u8; 64] = s
            .sig
            .as_slice()
            .try_into()
            .map_err(|_| Error::Device("BitBox02: bad signature".into()))?;
        Ok((s.recid, compact))
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        let xpub_type = if network == Network::Bitcoin {
            pb::btc_pub_request::XPubType::Xpub
        } else {
            pb::btc_pub_request::XPubType::Tpub
        };
        let keypath = Keypath::from(path);
        let (fp, x) = self.session(ui, async |bb| {
            let fp = bb.root_fingerprint().await?;
            let x = bb
                .btc_xpub(coin(network), &keypath, xpub_type, false)
                .await?;
            Ok((fp, x))
        })?;
        let fingerprint = Fingerprint::from_str(&fp)
            .map_err(|_| Error::Device(format!("BitBox02: bad fingerprint {fp:?}")))?;
        let xpub =
            Xpub::from_str(&x).map_err(|e| Error::Device(format!("BitBox02: bad key: {e}")))?;
        if xpub.network != NetworkKind::from(network) || usize::from(xpub.depth) != path.len() {
            return Err(Error::Device(format!(
                "BitBox02: key for {path} is not of this network"
            )));
        }
        Ok(MultiKey {
            fingerprint,
            path: path.clone(),
            xpub,
        })
    }

    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        network: Network,
        ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        // Every input must be the multisig: the library would stop on
        // anything else it cannot work out.
        if psbt
            .inputs
            .iter()
            .any(|i| i.witness_script.is_none() || i.bip32_derivation.is_empty())
        {
            return Err(Error::Device(
                "BitBox02: an input that is not of this multisig".into(),
            ));
        }
        self.with_key(ui, ms.policy, async |bb| {
            let (config, path) = registered(bb, ui, network, ms).await?;
            ui.prompt(Prompt::Confirm);
            bb.btc_sign_psbt(
                coin(network),
                psbt,
                Some(pb::BtcScriptConfigWithKeypath {
                    script_config: Some(config),
                    keypath: Keypath::from(&path).to_vec(),
                }),
                pb::btc_sign_init_request::FormatUnit::Default,
            )
            .await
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
        use bitcoin::bip32::ChildNumber;
        let rest = [
            ChildNumber::from_normal_idx(u32::from(change))
                .map_err(|e| Error::Device(e.to_string()))?,
            ChildNumber::from_normal_idx(index).map_err(|e| Error::Device(e.to_string()))?,
        ];
        self.with_key(ui, ms.policy, async |bb| {
            let (config, path) = registered(bb, ui, network, ms).await?;
            ui.prompt(Prompt::Confirm);
            bb.btc_address(
                coin(network),
                &Keypath::from(&path.extend(rest)),
                &config,
                true,
            )
            .await
        })
    }
}

impl BitBox02 {
    /// The master fingerprint, then `work` if the device holds one of
    /// `p`'s keys; a plain error otherwise.
    fn with_key<T>(
        &self,
        ui: &dyn Ui,
        p: &Policy,
        work: impl AsyncFnOnce(&Paired) -> Result<T, bitbox_api::error::Error>,
    ) -> Result<T, Error> {
        let mut theirs = None;
        let r = self.session(ui, async |bb| {
            let fp = bb.root_fingerprint().await?;
            if check_ours(&fp, p).is_err() {
                theirs = Some(fp);
                return Err(bitbox_api::error::Error::UnexpectedResponse);
            }
            work(bb).await
        });
        match theirs {
            Some(fp) => Err(Error::Device(format!(
                "this BitBox02 [{fp}] holds none of the multisig's keys (another passphrase?)"
            ))),
            None => r,
        }
    }
}

/// Longest message the BitBox02 signs (its firmware's limit).
const MAX_MESSAGE: usize = 1024;

/// USB reports, waiting in short steps so ✕ can stop a long wait (the
/// device waits on its user for as long as they take).
struct Usb {
    hid: gallium_usb::Hid,
    stop: Arc<AtomicBool>,
}

impl bitbox_api::Threading for Usb {}

#[async_trait::async_trait(?Send)]
impl bitbox_api::ReadWrite for Usb {
    fn write(&self, msg: &[u8]) -> Result<usize, bitbox_api::CommunicationError> {
        self.hid
            .write(msg)
            .map_err(|_| bitbox_api::CommunicationError::Write)
    }

    async fn read(&self) -> Result<Vec<u8>, bitbox_api::CommunicationError> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err(bitbox_api::CommunicationError::Read);
            }
            match self.hid.read(READ) {
                Ok(r) if !r.is_empty() => return Ok(r),
                Ok(_) => continue,
                Err(_) => return Err(bitbox_api::CommunicationError::Read),
            }
        }
    }
}

/// The pairing file: this computer's channel key and the devices paired.
/// Written owner-only; it holds no wallet keys (losing it only means
/// pairing again with a code).
struct Pairing(PathBuf);

impl bitbox_api::Threading for Pairing {}

impl NoiseConfig for Pairing {
    fn read_config(&self) -> Result<NoiseConfigData, ConfigError> {
        match std::fs::read(&self.0) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| ConfigError(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(NoiseConfigData::default()),
            Err(e) => Err(ConfigError(e.to_string())),
        }
    }

    fn store_config(&self, conf: &NoiseConfigData) -> Result<(), ConfigError> {
        let data = serde_json::to_vec(conf).map_err(|e| ConfigError(e.to_string()))?;
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir).map_err(|e| ConfigError(e.to_string()))?;
        }
        let tmp = self.0.with_extension("tmp");
        write_private(&tmp, &data).map_err(|e| ConfigError(e.to_string()))?;
        std::fs::rename(&tmp, &self.0).map_err(|e| ConfigError(e.to_string()))
    }
}

fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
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
    fn pairing_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("gallium-bitbox-{}", std::process::id()));
        let p = Pairing(dir.join("bitbox02.json"));
        assert!(p.read_config().unwrap().app_static_privkey.is_none());
        let conf = NoiseConfigData {
            app_static_privkey: Some([7; 32]),
            device_static_pubkeys: vec![vec![1, 2, 3]],
        };
        p.store_config(&conf).unwrap();
        let back = p.read_config().unwrap();
        assert_eq!(back.app_static_privkey, Some([7; 32]));
        assert_eq!(back.device_static_pubkeys, vec![vec![1, 2, 3]]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn types_it_does() {
        assert!(simple(ScriptType::P2pkh).is_none());
        assert!(simple(ScriptType::P2tr).is_some());
        assert_eq!(coin(Network::Signet), pb::BtcCoin::Tbtc);
    }
}
