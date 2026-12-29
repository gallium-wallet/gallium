//! Trezor (Model One, Model T, Safe 3, Safe 5, Safe 7) over USB, the Safe 7
//! over Bluetooth too.
//!
//! Two wires, one set of messages: the Safe 7 speaks only THP (Trezor Host
//! Protocol: an encrypted channel, paired once with a code), the others
//! Trezor's original protocol v1. Which one is found out by sending a v1
//! Cancel: THP firmware answers it with "invalid protocol". Over Bluetooth
//! it is always THP. Everything above the wire ([`client`], [`btc`]) is the same for both.
//!
//! Every call is one session ([`gallium_hw::Driver`]): find the device,
//! connect (pair the first time on a Safe 7), unlock (PIN on the device;
//! the Model One's through the signer's blank grid), open the wallet
//! (passphrase on the device; the Model One's typed on the signer), do the
//! work.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bitcoin::bip32::{DerivationPath, Fingerprint};
use bitcoin::{Network, Psbt};
use gallium_core::device::Account;
use gallium_core::multisig::MultiKey;
use gallium_core::types::ScriptType;
use gallium_hw::radio::Radio;
use gallium_hw::{Driver, Error, Multisig, OldFirmware, Prompt, Ui};

pub mod air;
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

/// How long a device has to answer the first message.
const PROBE: Duration = Duration::from_secs(3);

/// The Trezor driver.
pub struct Trezor {
    /// The pairing file (Safe 7).
    pairing: PathBuf,
    /// Bluetooth, where there is any.
    radio: Option<Arc<dyn Radio>>,
    /// What the Trezor calls this computer (Safe 7).
    host: String,
    /// The wallets left open, for the next calls.
    kept: Mutex<Kept>,
    /// The last device's firmware, if it is an old one.
    old: Mutex<Option<OldFirmware>>,
    /// Whether the Trezor last used has its passphrase on.
    passphrase: Mutex<Option<bool>>,
    /// Calls that carried on a kept session (for tests).
    pub resumed: std::sync::atomic::AtomicUsize,
    #[cfg(feature = "emulator")]
    emulator: Option<Emulator>,
}

/// The emulator's UDP address and where the pairing channel is shown.
#[cfg(feature = "emulator")]
pub struct Emulator {
    pub addr: String,
    pub unplugged: std::sync::atomic::AtomicBool,
    pub hook: thp::PairingHook,
}

impl Trezor {
    /// The driver, keeping its pairings in `pairing` (a file); with
    /// `radio`, over Bluetooth too. `computer` is this computer's name, for
    /// the Trezor to show.
    pub fn new(
        pairing: PathBuf,
        radio: Option<Arc<dyn Radio>>,
        computer: Option<String>,
    ) -> Trezor {
        Trezor {
            pairing,
            radio,
            host: thp::host_name(computer.as_deref()),
            kept: Default::default(),
            old: Default::default(),
            passphrase: Default::default(),
            resumed: Default::default(),
            #[cfg(feature = "emulator")]
            emulator: None,
        }
    }

    /// Talks to the emulator at `addr` (`127.0.0.1:21324`) instead of USB.
    #[cfg(feature = "emulator")]
    pub fn emulator(
        pairing: PathBuf,
        addr: &str,
        radio: Option<Arc<dyn Radio>>,
    ) -> (Trezor, thp::PairingHook) {
        let hook = thp::PairingHook::default();
        let t = Trezor {
            pairing,
            radio,
            host: thp::host_name(Some("somepc.lan")),
            kept: Default::default(),
            old: Default::default(),
            passphrase: Default::default(),
            resumed: Default::default(),
            emulator: Some(Emulator {
                addr: addr.into(),
                unplugged: Default::default(),
                hook: hook.clone(),
            }),
        };
        (t, hook)
    }

    /// Unplugs the emulator's USB port, or plugs it in again.
    #[cfg(feature = "emulator")]
    pub fn emulator_unplugged(&self, yes: bool) {
        if let Some(e) = &self.emulator {
            e.unplugged.store(yes, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn hook(&self) -> Option<&thp::PairingHook> {
        #[cfg(feature = "emulator")]
        if let Some(e) = &self.emulator {
            return Some(&e.hook);
        }
        None
    }

    /// `again`: the name of the one to connect to once more.
    fn link(&self, ui: &dyn Ui, again: Option<&str>) -> Result<Box<dyn link::Link>, Error> {
        let known: Vec<String> = store::Store(self.pairing.clone())
            .load()
            .into_iter()
            .filter_map(|c| c.name)
            .collect();
        air::find(self, self.radio.as_deref(), &known, again, ui)
    }

    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `work` runs once the device is unlocked and the wallet
    /// [`Ui::wallet`] asks for is open: in the session kept for it, or in
    /// a new one (its passphrase asked, and checked to open that wallet).
    /// Without one, always a new session, so that another passphrase can
    /// be typed. Wallets stay open for later calls, several at a time.
    pub fn session<T>(
        &self,
        ui: &dyn Ui,
        work: impl FnOnce(&mut Client) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut c = self.open(ui)?;
        *self.old.lock().unwrap_or_else(|p| p.into_inner()) =
            (!c.device.sorts_multisig()).then(|| {
                let (a, b, p) = c.device.firmware();
                OldFirmware {
                    version: format!("{a}.{b}.{p}"),
                    app: "Trezor Suite",
                }
            });
        let r = self.check_wallet(&mut c, ui.wallet());
        // The THP channel is still good after another wallet's passphrase:
        // the next call only asks for that again.
        let good = r.is_ok() || matches!(r, Err(Error::Device(_)) if c.root.is_some());
        let r = match r {
            Ok(()) => {
                c.learn_passphrase()?;
                *self.passphrase.lock().unwrap_or_else(|p| p.into_inner()) =
                    c.device.features.passphrase_protection;
                work(&mut c)
            }
            Err(e) if good => {
                self.kept().channel = released(c);
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if let Some(channel) = released(c) {
            let mut kept = self.kept();
            if matches!(r, Ok(_) | Err(Error::Declined)) {
                kept.channel = Some(channel);
            } else {
                kept.channel_lost();
            }
        }
        r
    }

    /// Connects, in the session kept for the wallet asked for (then
    /// `Client::root` is set) or in a new one.
    fn open<'a>(&self, ui: &'a dyn Ui) -> Result<Client<'a>, Error> {
        let link = self.link(ui, None)?;
        let name = link.name().map(str::to_string);
        let pairings = store::Store(self.pairing.clone());
        let want = ui.wallet();
        let resumed = |c: &mut Client| {
            c.root = want;
            self.resumed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        };
        let (channel, number, free, id, other) = {
            let mut k = self.kept();
            let is = |f: &Fingerprint| Some(*f) == want;
            let number = k.thp.iter().find(|(f, _)| is(f)).map(|(_, n)| *n);
            let id = k.v1.iter().find(|(f, _)| is(f)).map(|(_, id)| id.clone());
            // Over another kind of link, or with another Trezor, a channel
            // of its own.
            let same = |c: &thp::Channel| c.kind() == link.kind() && c.name() == link.name();
            let was = k.channel.take();
            let other = was.as_ref().is_some_and(|(c, _)| !same(c));
            let channel = was.filter(|_| !other);
            (channel, number, k.free_session(), id, other)
        };
        if let Some((channel, device)) = channel {
            ui.step("Resuming the encrypted channel");
            match channel.resume(link, device, number.unwrap_or(0), ui) {
                Ok(mut c) => {
                    match number {
                        Some(_) => resumed(&mut c),
                        None => {
                            ui.step("Opening the wallet");
                            thp::new_session(&mut c, free)?;
                        }
                    }
                    return Ok(c);
                }
                Err(e) if e == Error::Cancelled || e == air::closed() => return Err(e),
                // Gone (unplugged since, another Trezor): a new channel.
                Err(_) => {}
            }
            self.kept().channel_lost();
            ui.step("No answer: connecting again");
            let link = self.link(ui, name.as_deref())?;
            return self.connect_moved(link, &pairings, ui, None);
        }
        {
            let mut k = self.kept();
            if other {
                k.thp.clear();
                k.moved.clear();
            }
            k.channel_lost();
        }
        let mut c = self.connect_moved(link, &pairings, ui, id.as_deref())?;
        if id.is_some() && c.device.features.session_id == id {
            resumed(&mut c);
        }
        Ok(c)
    }

    /// Connects on a new channel, in the session moved there from the last
    /// one if it still opens the wallet asked for.
    fn connect_moved<'a>(
        &self,
        link: Box<dyn link::Link>,
        pairings: &store::Store,
        ui: &'a dyn Ui,
        id: Option<&[u8]>,
    ) -> Result<Client<'a>, Error> {
        let wallet = {
            let k = self.kept();
            let want = ui.wallet();
            thp::Open {
                moved: k.moved.iter().find(|(f, _)| Some(*f) == want).copied(),
                free: k.free_session(),
            }
        };
        let c = self.connect(link, pairings, ui, id, wallet)?;
        if let Some((fp, n)) = wallet.moved {
            let mut k = self.kept();
            k.moved.retain(|(f, _)| *f != fp);
            if c.root == Some(fp) {
                k.thp.push((fp, n));
                self.resumed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        Ok(c)
    }

    /// [`connect`], once more on a new link if nothing comes back.
    fn connect<'a>(
        &self,
        link: Box<dyn link::Link>,
        pairings: &store::Store,
        ui: &'a dyn Ui,
        id: Option<&[u8]>,
        wallet: thp::Open,
    ) -> Result<Client<'a>, Error> {
        let name = link.name().map(str::to_string);
        match connect(
            link,
            pairings,
            &self.host,
            ui,
            self.hook(),
            Some(wallet),
            id,
        ) {
            Err(e) if e == thp::silent() => {
                ui.step("No answer: connecting again");
                let link = self.link(ui, name.as_deref())?;
                connect(
                    link,
                    pairings,
                    &self.host,
                    ui,
                    self.hook(),
                    Some(wallet),
                    id,
                )
            }
            r => r,
        }
    }

    /// Finds out which wallet a new session opened, and keeps the session
    /// for it if it is the one wanted.
    fn check_wallet(&self, c: &mut Client, want: Option<Fingerprint>) -> Result<(), Error> {
        if c.root.is_some() {
            return Ok(());
        }
        c.ui.step("Checking which wallet it is");
        let root = btc::root_fingerprint(c, Network::Bitcoin)?;
        c.root = Some(root);
        if let Some(want) = want.filter(|w| *w != root) {
            return Err(Error::Device(format!(
                "this Trezor opened its wallet [{root}], not [{want}]: another passphrase, or another Trezor? Try again to type it again"
            )));
        }
        let mut kept = self.kept();
        kept.forget(root);
        match &c.wire {
            Wire::V1 { .. } => {
                if let Some(id) = &c.device.features.session_id {
                    kept.v1.push((root, id.clone()));
                }
            }
            Wire::Thp(ch) => kept.thp.push((root, ch.session())),
        }
        Ok(())
    }

    /// Locks the emulator: its next use asks for the PIN.
    #[cfg(feature = "emulator")]
    pub fn lock(&self, ui: &dyn Ui) -> Result<(), Error> {
        self.session(ui, |c| {
            c.call::<proto::Empty>(ty::LOCK_DEVICE, &proto::Empty {}, ty::SUCCESS)
        })
        .map(drop)
    }

    /// Turns the emulator's passphrase setting on or off.
    #[cfg(feature = "emulator")]
    pub fn use_passphrase(&self, ui: &dyn Ui, on: bool) -> Result<(), Error> {
        self.session(ui, |c| {
            let m = proto::ApplySettings {
                use_passphrase: Some(on),
            };
            c.call::<proto::Empty>(ty::APPLY_SETTINGS, &m, ty::SUCCESS)
        })
        .map(drop)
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
        let link = self.link(ui, None)?;
        let mut c = connect(
            link,
            &store::Store(self.pairing.clone()),
            &self.host,
            ui,
            self.hook(),
            None,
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

impl air::Cable for Trezor {
    fn present(&self) -> bool {
        #[cfg(feature = "emulator")]
        if let Some(e) = &self.emulator {
            return !e.unplugged.load(std::sync::atomic::Ordering::Relaxed);
        }
        link::find().ok().flatten().is_some()
    }

    fn open(&self) -> Result<Option<Box<dyn link::Link>>, Error> {
        #[cfg(feature = "emulator")]
        if let Some(e) = &self.emulator {
            if !air::Cable::present(self) {
                return Ok(None);
            }
            return Ok(Some(Box::new(link::Udp::connect(&e.addr)?)));
        }
        link::find()?.as_ref().map(link::open).transpose()
    }
}

/// The THP channel, to keep for the next call; the device itself is let
/// go, so other programs can use it meanwhile.
fn released(c: Client) -> Option<(Box<thp::Channel>, Device)> {
    c.into_channel().map(|(mut channel, device)| {
        channel.close();
        (channel, device)
    })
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
    host: &str,
    ui: &'a dyn Ui,
    hook: Option<&thp::PairingHook>,
    wallet: Option<thp::Open>,
    session_id: Option<&[u8]>,
) -> Result<Client<'a>, Error> {
    if link.kind() == link::Kind::Bluetooth {
        return thp::open(link, pairings, host, ui, hook, wallet);
    }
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
        return thp::open(link, pairings, host, ui, hook, wallet);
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
    check_ready(&c.device, wallet.is_some())?;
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
        air::Cable::present(self)
    }

    fn old_firmware(&self) -> Option<OldFirmware> {
        self.old.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn uses_passphrase(&self) -> Option<bool> {
        *self.passphrase.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn forget(&self, wallet: Fingerprint) {
        self.kept().forget(wallet);
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        self.session(ui, |c| {
            ui.step("Reading its accounts");
            btc::accounts(c, network, wanted)
        })
    }

    fn sign(&self, psbt: &mut Psbt, network: Network, ui: &dyn Ui) -> Result<(), Error> {
        self.session(ui, |c| {
            ui.step("Sending it the transaction");
            btc::sign(c, psbt, network, None)
        })
    }

    fn show_address(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        self.session(ui, |c| {
            ui.step("Asking for the address");
            btc::show_address(c, network, script_type, path)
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
        self.session(ui, |c| {
            ui.step("Sending it the message");
            btc::sign_message(c, network, script_type, path, message)
        })
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        self.session(ui, |c| {
            ui.step("Reading its key");
            btc::key(c, network, path)
        })
    }

    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        network: Network,
        ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        self.session(ui, |c| {
            ui.step("Sending it the transaction");
            btc::sign(c, psbt, network, Some(ms.policy))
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
        self.session(ui, |c| {
            ui.step("Asking for the address");
            btc::show_multisig_address(c, network, ms.policy, change, index)
        })
    }
}
