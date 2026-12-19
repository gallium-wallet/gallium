//! Trezor (Model One, Model T, Safe 3, Safe 5, Safe 7) over USB.
//!
//! Two wires, one set of messages: the Safe 7 speaks only THP (Trezor Host
//! Protocol: an encrypted channel, paired once with a code), the others
//! Trezor's original protocol v1. Which one is found out by sending a v1
//! Cancel: THP firmware answers it with "invalid protocol". Everything
//! above the wire ([`client`], [`btc`]) is the same for both.
//!
//! Every call is one session ([`gallium_hw::Driver`]): find the device,
//! connect (pair the first time on a Safe 7), unlock (PIN on the device;
//! the Model One's through the signer's blank grid), open the wallet
//! (passphrase on the device; the Model One's typed on the signer), do the
//! work.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bitcoin::bip32::DerivationPath;
use bitcoin::{Network, Psbt};
use gallium_core::device::Account;
use gallium_core::multisig::MultiKey;
use gallium_core::types::ScriptType;
use gallium_hw::{Driver, Error, Multisig, Prompt, Ui};

pub mod btc;
pub mod client;
pub mod cpace;
pub mod link;
pub mod proto;
pub mod store;
pub mod thp;
pub mod v1;

use client::{Client, Device, Kept, SLICE, Wire, decode};
use proto::ty;

/// How often to look for a device while none is plugged in.
const LOOK: Duration = Duration::from_millis(500);
/// How long a device has to answer the first message.
const PROBE: Duration = Duration::from_secs(3);

/// The Trezor driver.
pub struct Trezor {
    /// The pairing file (Safe 7).
    pairing: PathBuf,
    /// The last call's session, for the next (see [`Kept`]).
    kept: Mutex<Option<Kept>>,
    /// Calls that carried on a kept session (for tests).
    pub resumed: std::sync::atomic::AtomicUsize,
    #[cfg(feature = "emulator")]
    emulator: Option<Emulator>,
}

/// The emulator's UDP address and where the pairing channel is shown.
#[cfg(feature = "emulator")]
pub struct Emulator {
    pub addr: String,
    pub hook: thp::PairingHook,
}

impl Trezor {
    /// The driver, keeping its pairings in `pairing` (a file).
    pub fn new(pairing: PathBuf) -> Trezor {
        Trezor {
            pairing,
            kept: Mutex::new(None),
            resumed: Default::default(),
            #[cfg(feature = "emulator")]
            emulator: None,
        }
    }

    /// Talks to the emulator at `addr` (`127.0.0.1:21324`) instead of USB.
    #[cfg(feature = "emulator")]
    pub fn emulator(pairing: PathBuf, addr: &str) -> (Trezor, thp::PairingHook) {
        let hook = thp::PairingHook::default();
        let t = Trezor {
            pairing,
            kept: Mutex::new(None),
            resumed: Default::default(),
            emulator: Some(Emulator {
                addr: addr.into(),
                hook: hook.clone(),
            }),
        };
        (t, hook)
    }

    fn hook(&self) -> Option<&thp::PairingHook> {
        #[cfg(feature = "emulator")]
        if let Some(e) = &self.emulator {
            return Some(&e.hook);
        }
        None
    }

    fn link(&self, ui: &dyn Ui) -> Result<Box<dyn link::Link>, Error> {
        #[cfg(feature = "emulator")]
        if let Some(e) = &self.emulator {
            return Ok(Box::new(link::Udp::connect(&e.addr)?));
        }
        let found = loop {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            if let Some(f) = link::find()? {
                break f;
            }
            ui.prompt(Prompt::Connect);
            std::thread::sleep(LOOK);
        };
        link::open(&found)
    }

    /// One session: `work` runs once the device is unlocked and its
    /// wallet open. The wallet stays open for the next call (the last
    /// session is kept, see [`Kept`]) unless the call failed: a wrong
    /// passphrase is then asked for again.
    pub fn session<T>(
        &self,
        ui: &dyn Ui,
        work: impl FnOnce(&mut Client) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let kept = self.kept.lock().unwrap_or_else(|p| p.into_inner()).take();
        let link = self.link(ui)?;
        ui.prompt(Prompt::Working);
        let pairings = store::Store(self.pairing.clone());
        let mut c = match kept {
            Some(Kept::Thp { channel, device }) => match channel.resume(link, device, ui) {
                Ok(c) => {
                    self.resumed
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    c
                }
                Err(Error::Cancelled) => return Err(Error::Cancelled),
                // Gone (unplugged since, another Trezor): a new channel.
                Err(_) => connect(self.link(ui)?, &pairings, ui, self.hook(), true, None)?,
            },
            Some(Kept::V1 { session_id }) => {
                let c = connect(link, &pairings, ui, self.hook(), true, Some(&session_id))?;
                if c.device.features.session_id.as_deref() == Some(&session_id[..]) {
                    self.resumed
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                c
            }
            None => connect(link, &pairings, ui, self.hook(), true, None)?,
        };
        let r = work(&mut c);
        if matches!(r, Ok(_) | Err(Error::Declined)) {
            *self.kept.lock().unwrap_or_else(|p| p.into_inner()) = c.into_kept();
        }
        r
    }

    /// Puts a test seed on the emulator (which starts without one).
    #[cfg(feature = "emulator")]
    pub fn load_test_seed(
        &self,
        ui: &dyn Ui,
        mnemonic: &str,
        pin: Option<&str>,
        passphrase: bool,
    ) -> Result<(), Error> {
        let link = self.link(ui)?;
        let mut c = connect(
            link,
            &store::Store(self.pairing.clone()),
            ui,
            self.hook(),
            false,
            None,
        )?;
        if c.device.features.initialized != Some(true) {
            c.call::<proto::Empty>(
                ty::LOAD_DEVICE,
                &proto::LoadDevice {
                    mnemonics: vec![mnemonic.into()],
                    pin: pin.map(str::to_string),
                    passphrase_protection: Some(passphrase),
                    label: Some("Gallium test".into()),
                },
                ty::SUCCESS,
            )?;
        }
        // Locked, so the next session asks for the PIN.
        if pin.is_some() {
            c.call::<proto::Empty>(ty::LOCK_DEVICE, &proto::Empty {}, ty::SUCCESS)?;
        }
        Ok(())
    }
}

/// The device is ready (for a wallet, if `wallet`).
pub(crate) fn check_ready(d: &Device, wallet: bool) -> Result<(), Error> {
    if d.features.bootloader_mode == Some(true) {
        return Err(Error::Device(
            "the Trezor is in bootloader mode: unplug it and plug it in again".into(),
        ));
    }
    if wallet && d.features.initialized == Some(false) {
        return Err(Error::Device(
            "the Trezor has no wallet yet: set it up with Trezor Suite".into(),
        ));
    }
    Ok(())
}

/// Which wire the device speaks, then a connection over it.
fn connect<'a>(
    mut link: Box<dyn link::Link>,
    pairings: &store::Store,
    ui: &'a dyn Ui,
    hook: Option<&thp::PairingHook>,
    wallet: bool,
    session_id: Option<&[u8]>,
) -> Result<Client<'a>, Error> {
    // A v1 Cancel: v1 firmware answers it (and leaves any screen it was
    // on), THP firmware says it is the wrong protocol.
    v1::write(link.as_mut(), ty::CANCEL, &[])?;
    let mut reader = v1::Reader::default();
    let until = Instant::now() + PROBE;
    let thp = loop {
        if ui.cancelled() {
            return Err(Error::Cancelled);
        }
        if Instant::now() > until {
            return Err(Error::Device("the Trezor does not answer".into()));
        }
        match v1::read(link.as_mut(), &mut reader, SLICE)? {
            Some((ty::FAILURE, d)) => {
                let f: proto::Failure = decode(&d)?;
                break f.code == Some(proto::failure::INVALID_PROTOCOL);
            }
            Some(_) => break false,
            None => {}
        }
    };
    if thp {
        return thp::open(link, pairings, ui, hook, wallet);
    }
    let mut c = Client::new(Wire::V1 { link, reader }, ui);
    let features: proto::Features = c.call(
        ty::INITIALIZE,
        // The last session's id: the device carries it on (its wallet
        // open, passphrase and all) if it still has it.
        &proto::Initialize {
            session_id: session_id.map(<[u8]>::to_vec),
        },
        ty::FEATURES,
    )?;
    c.device = Device::from_features(features);
    check_ready(&c.device, wallet)?;
    // Newer models take the PIN on the device when the first request
    // needs the wallet; the Model One asks for it (see Client::call_raw).
    if c.device.features.unlocked == Some(false) && !c.device.model_one {
        c.prompt(Prompt::Unlock);
    }
    Ok(c)
}

impl Driver for Trezor {
    fn id(&self) -> &'static str {
        "trezor"
    }

    fn name(&self) -> &'static str {
        "Trezor"
    }

    fn present(&self) -> bool {
        link::find().ok().flatten().is_some()
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        self.session(ui, |c| btc::accounts(c, network, wanted))
    }

    fn sign(&self, psbt: &mut Psbt, network: Network, ui: &dyn Ui) -> Result<(), Error> {
        self.session(ui, |c| btc::sign(c, psbt, network, None))
    }

    fn show_address(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        self.session(ui, |c| btc::show_address(c, network, script_type, path))
    }

    fn sign_message(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        message: &[u8],
        ui: &dyn Ui,
    ) -> Result<(u8, [u8; 64]), Error> {
        self.session(ui, |c| {
            btc::sign_message(c, network, script_type, path, message)
        })
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        self.session(ui, |c| btc::key(c, network, path))
    }

    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        network: Network,
        ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        self.session(ui, |c| btc::sign(c, psbt, network, Some(ms.policy)))
    }

    fn show_multisig_address(
        &self,
        network: Network,
        ms: Multisig,
        change: bool,
        index: u32,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        self.session(ui, |c| {
            btc::show_multisig_address(c, network, ms.policy, change, index)
        })
    }
}
