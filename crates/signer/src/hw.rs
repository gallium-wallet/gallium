//! Hardware wallets (USB and NFC): which driver a device id has, and the
//! go-between that carries a driver's prompts (on its worker thread) to
//! the screen.
//!
//! Drivers are crates of their own (`gallium-hw-bitbox`, …), each behind a
//! feature of this crate, so a build can leave a device out.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bitcoin::bip32::Fingerprint;
use gallium_hw::{Ask, Driver, Error, Prompt, Question, Ui, Via, Zeroizing, radio};
use gallium_pipe::radio::{Radio, RadioLink};

type Drivers = std::sync::Mutex<std::collections::HashMap<String, Arc<dyn Driver>>>;

/// The drivers made so far, by device id.
static DRIVERS: OnceLock<Drivers> = OnceLock::new();

/// The devices turned off in Settings, as last read or saved.
static OFF: OnceLock<std::sync::Mutex<Vec<String>>> = OnceLock::new();

/// `<config>/Gallium/signer/devices-off`: the ids of devices turned off,
/// one per line.
fn off_path() -> Option<std::path::PathBuf> {
    gallium_store::config_dir().map(|d| d.join("signer").join("devices-off"))
}

/// A weakness of some device that the user may accept, in the signer's
/// Settings only ("Device quirks"): the app neither reads nor sets it. All
/// are off unless accepted.
pub const KEYCARD_3: &str = "keycard-3";

/// Id, name and what accepting it means.
pub const QUIRKS: [(&str, &str, &str); 1] = [(
    KEYCARD_3,
    "Version 3 Keycards",
    "Use Keycards of version 3. Such a card cannot prove that it is the one taking your PIN: a counterfeit card, or hardware at the reader, could receive it. The PIN page says so each time.",
)];

/// `<config>/Gallium/signer/device-quirks`: the quirks accepted, one per
/// line. Read each time: rare, and short.
fn quirks_path() -> Option<std::path::PathBuf> {
    gallium_store::config_dir().map(|d| d.join("signer").join("device-quirks"))
}

/// The ids of `QUIRKS` in the file's text; anything else is ignored.
fn read_quirks(text: &str) -> Vec<&'static str> {
    QUIRKS
        .iter()
        .map(|q| q.0)
        .filter(|id| text.lines().any(|l| l.trim() == *id))
        .collect()
}

fn accepted_quirks() -> Vec<&'static str> {
    let text = quirks_path()
        .and_then(|p| std::fs::read(p).ok())
        .filter(|b| b.len() <= 4096)
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    read_quirks(&text)
}

pub fn quirk_accepted(id: &str) -> bool {
    accepted_quirks().contains(&id)
}

/// Accepts a quirk or not, and saves it. Accepting is done only after ✓
/// ([`crate::device::Device::ask_quirk`]).
pub fn set_quirk(id: &str, on: bool) -> Result<(), String> {
    let mut all = accepted_quirks();
    all.retain(|q| *q != id);
    if let Some(q) = QUIRKS.iter().find(|q| q.0 == id && on) {
        all.push(q.0);
    }
    let p = quirks_path().ok_or("no config folder")?;
    gallium_store::write(&p, all.join("\n").as_bytes()).map_err(|e| e.to_string())
}

/// What can be turned off besides the devices: the camera (every QR
/// read), NFC (every card on a reader: TAPSIGNER, SATSCARD, Tangem, Keycard) and
/// Bluetooth (the radio, whatever the device).
///
/// And whether `gallium-bluetooth` shows its window, which is no code
/// that could be kept from running, only something to see.
///
/// And on Linux whether a screen reader reaches the signer: settled by the
/// lock-down, so a change counts from the signer's next start.
pub const FEATURES: [(&str, &str); 5] = [
    ("camera", "Camera"),
    ("nfc", "NFC"),
    ("bluetooth", "Bluetooth"),
    (BLUETOOTH_WINDOW, "Bluetooth window"),
    (SCREEN_READER, "Screen reader"),
];

pub const SCREEN_READER: &str = "screen-reader";

pub const BLUETOOTH_WINDOW: &str = "bluetooth-window";

/// The way to Bluetooth, through the app (`--pipe` only).
static RADIO: OnceLock<Arc<Radio>> = OnceLock::new();

/// Sets the way to Bluetooth, on or off as in Settings.
pub fn install_radio(radio: Arc<Radio>) {
    radio.allow(!is_off("bluetooth"));
    let _ = RADIO.set(radio);
    bluetooth_window();
}

/// `gallium-bluetooth` shows its window, in the signer's skin, or not, as in
/// Settings: from the next time it starts.
pub fn bluetooth_window() {
    if let Some(r) = RADIO.get() {
        let all = crate::skins::builtin();
        let skin = &all[crate::skin_choice::chosen(&all)].name;
        r.window((!is_off(BLUETOOTH_WINDOW)).then_some(skin.as_str()));
    }
}

/// Bluetooth for a driver, where `gallium-bluetooth` can use it (macOS,
/// Linux, Windows) and the app is there to pass it on.
#[allow(dead_code)]
fn bluetooth() -> Option<Arc<dyn radio::Radio>> {
    RADIO
        .get()
        .filter(|_| gallium_pipe::radio::HERE)
        .map(|r| Arc::new(Air(r.clone())) as Arc<dyn radio::Radio>)
}

struct Air(Arc<Radio>);

/// The radio's use for one search and the connection made from it: given
/// up when dropped, unless someone has searched since.
struct Hold {
    radio: Arc<Radio>,
    scan: u32,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.radio.release(self.scan);
    }
}

struct AirSearch {
    kind: &'static str,
    hold: Hold,
}

struct AirLink {
    link: RadioLink,
    hold: Hold,
}

impl Hold {
    /// Error `e`, or that the user closed Bluetooth.
    fn why(&self, e: String) -> String {
        match self.radio.closed() {
            true => radio::CLOSED.into(),
            false => e,
        }
    }
}

impl radio::Radio for Air {
    fn on(&self) -> bool {
        self.0.allowed()
    }

    fn look(&self, kind: &'static str) -> Result<Box<dyn radio::Search>, String> {
        let hold = Hold {
            scan: self.0.scan()?,
            radio: self.0.clone(),
        };
        Ok(Box::new(AirSearch { kind, hold }))
    }
}

/// For the user to pair the device with the computer: a little more than
/// `gallium-bluetooth` waits, so that its reason is the one shown.
const PAIR: Duration = Duration::from_secs(150);

impl radio::Search for AirSearch {
    fn found(&self) -> Vec<radio::Nearby> {
        self.hold
            .radio
            .found()
            .into_iter()
            .filter(|f| f.kind == self.kind)
            .map(|f| radio::Nearby {
                device: f.device,
                name: f.name,
                pairing: f.says.pairing,
                full: f.says.full,
            })
            .collect()
    }

    fn problem(&self) -> Option<String> {
        self.hold.radio.problem()
    }

    fn closed(&self) -> bool {
        self.hold.radio.closed()
    }

    fn connect(
        self: Box<Self>,
        device: u32,
        cancelled: &dyn Fn() -> bool,
        same: &radio::Same,
    ) -> Result<Box<dyn radio::RadioLink>, String> {
        let link = self
            .hold
            .radio
            .connect(device, PAIR, cancelled, &|code, moot| {
                same(&code.to_string(), moot)
            })
            .map_err(|e| self.hold.why(e))?;
        Ok(Box::new(AirLink {
            link,
            hold: self.hold,
        }))
    }
}

impl radio::RadioLink for AirLink {
    fn write(&mut self, packet: &[u8]) -> Result<(), String> {
        self.link.write(packet).map_err(|e| self.hold.why(e))
    }

    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        self.link.read(timeout).map_err(|e| self.hold.why(e))
    }
}

/// What can be turned off: the devices this build supports (the QR
/// ones and each driver compiled in), then the camera and NFC, and Bluetooth where
/// `gallium-bluetooth` can use it (macOS, Linux,
/// Windows), and on Linux screen readers.
pub fn switches() -> Vec<(&'static str, &'static str)> {
    gallium_core::types::DEVICES
        .into_iter()
        .filter(|(id, _)| gallium_hw_qr::profile(id).is_some() || built_in(id))
        .chain(FEATURES)
        .filter(|(id, _)| !id.starts_with("bluetooth") || gallium_pipe::radio::HERE)
        .filter(|(id, _)| *id != SCREEN_READER || cfg!(target_os = "linux"))
        .collect()
}

/// The name of a device or feature id.
pub fn name(id: &str) -> &str {
    FEATURES
        .iter()
        .find(|(i, _)| *i == id)
        .map_or_else(|| gallium_core::types::device_name(id), |(_, n)| *n)
}

/// The ids in the file that name a device or feature; anything else is
/// ignored.
fn read_off(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| {
            gallium_core::types::DEVICES
                .iter()
                .chain(FEATURES.iter())
                .any(|(id, _)| id == l)
        })
        .map(String::from)
        .collect()
}

fn off() -> std::sync::MutexGuard<'static, Vec<String>> {
    OFF.get_or_init(|| {
        // A few ids: anything longer is not ours.
        let text = off_path()
            .and_then(|p| std::fs::read(p).ok())
            .filter(|b| b.len() <= 4096)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        std::sync::Mutex::new(read_off(&text))
    })
    .lock()
    .unwrap_or_else(|p| p.into_inner())
}

/// Whether device or feature `id` is turned off in Settings: a device's
/// driver is never made, the camera never opened. An NFC device is off
/// with NFC.
pub fn is_off(id: &str) -> bool {
    let o = off();
    o.iter().any(|d| d == id || (d == "nfc" && is_nfc(id)))
}

/// Whether device `id` is a card on an NFC reader.
pub fn is_nfc(id: &str) -> bool {
    matches!(id, "tapsigner" | "tangem" | "keycard")
}

/// The SATSCARD reader, unless NFC is off or not built in.
#[cfg(feature = "cktap")]
pub fn satscard() -> Result<gallium_hw_cktap::Satscard, String> {
    check_on("nfc")?;
    Ok(gallium_hw_cktap::Satscard::new())
}

/// An error naming device or feature `id` if it is turned off.
pub fn check_on(id: &str) -> Result<(), String> {
    if is_nfc(id) && is_off("nfc") {
        return Err("NFC is turned off in the signer's Settings (Devices)".into());
    }
    if is_off(id) {
        return Err(format!(
            "{} is turned off in the signer's Settings (Devices)",
            name(id)
        ));
    }
    Ok(())
}

/// Turns device `id` on or off, and saves it. Turning it off drops its
/// driver (and any session it held); NFC off drops the NFC devices',
/// Bluetooth off ends its connection and the program that uses it.
pub fn set_on(id: &str, on: bool) -> Result<(), String> {
    let text = {
        let mut o = off();
        o.retain(|d| d != id);
        if !on {
            o.push(id.to_string());
        }
        o.join("\n")
    };
    if id == "bluetooth"
        && let Some(r) = RADIO.get()
    {
        r.allow(on);
    }
    if !on && let Some(all) = DRIVERS.get() {
        all.lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|d, _| d != id && !(id == "nfc" && is_nfc(d)));
    }
    if id == BLUETOOTH_WINDOW {
        bluetooth_window();
    }
    let p = off_path().ok_or("no config folder")?;
    gallium_store::write(&p, text.as_bytes()).map_err(|e| e.to_string())
}

/// Whether this build has a driver for device `id` (a cargo feature
/// each).
pub fn built_in(id: &str) -> bool {
    (id == "bitbox02" && cfg!(feature = "bitbox"))
        || (id == "trezor" && cfg!(feature = "trezor"))
        || (id == "ledger" && cfg!(feature = "ledger"))
        || (id == "coldcard" && cfg!(feature = "coldcard"))
        || (id == "tapsigner" && cfg!(feature = "cktap"))
        || (id == "tangem" && cfg!(feature = "tangem"))
        || (id == "keycard" && cfg!(feature = "keycard"))
}

/// The driver for device `id`, if this build has one and it is on: one
/// per device for the signer's lifetime, so a driver can keep a session
/// open between calls (a Trezor's wallet, passphrase and all).
pub fn driver(id: &str) -> Option<Arc<dyn Driver>> {
    if is_off(id) {
        return None;
    }
    let mut all = DRIVERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(d) = all.get(id) {
        return Some(d.clone());
    }
    let d = new_driver(id)?;
    all.insert(id.to_string(), d.clone());
    Some(d)
}

/// The drivers forget the open wallet with master fingerprint `fp` (the
/// last Gallium wallet using it was closed): its passphrase is asked again.
pub fn forget(fp: Fingerprint) {
    if let Some(all) = DRIVERS.get() {
        for d in all.lock().unwrap_or_else(|p| p.into_inner()).values() {
            d.forget(fp);
        }
    }
}

fn new_driver(id: &str) -> Option<Arc<dyn Driver>> {
    match id {
        #[cfg(feature = "bitbox")]
        "bitbox02" => Some(Arc::new(gallium_hw_bitbox::BitBox02::new(pairing_file(
            "bitbox02.json",
        )?))),
        #[cfg(feature = "ledger")]
        "ledger" => Some(Arc::new(match ledger_emulator() {
            #[cfg(feature = "demo")]
            Some(port) => gallium_hw_ledger::Ledger::emulator(port),
            _ => gallium_hw_ledger::Ledger::new(pairing_file("ledger.json")?),
        })),
        #[cfg(feature = "trezor")]
        "trezor" => Some(Arc::new(gallium_hw_trezor::Trezor::new(
            pairing_file("trezor.json")?,
            bluetooth(),
            gallium_harden::computer_name(),
        ))),
        #[cfg(feature = "coldcard")]
        "coldcard" => Some(Arc::new(gallium_hw_coldcard::Coldcard::new())),
        #[cfg(feature = "cktap")]
        "tapsigner" => Some(Arc::new(gallium_hw_cktap::Tapsigner::new())),
        #[cfg(feature = "tangem")]
        "tangem" => Some(Arc::new(gallium_hw_tangem::Tangem::new())),
        #[cfg(feature = "keycard")]
        "keycard" => Some(Arc::new(
            gallium_hw_keycard::Keycard::new().accept_version_3(|| quirk_accepted(KEYCARD_3)),
        )),
        _ => None,
    }
}

/// The Ledger emulator's port, when the signer was started with
/// `--ledger-emulator PORT` (demo builds only).
#[cfg(feature = "demo")]
static LEDGER_EMULATOR: OnceLock<u16> = OnceLock::new();

/// Uses the Ledger emulator on `127.0.0.1:port` instead of USB Ledgers,
/// for this whole run. Only before the first driver is made.
#[cfg(feature = "demo")]
pub fn use_ledger_emulator(port: u16) {
    let _ = LEDGER_EMULATOR.set(port);
}

/// Never without feature `demo`.
pub fn ledger_emulator() -> Option<u16> {
    #[cfg(feature = "demo")]
    return LEDGER_EMULATOR.get().copied();
    #[cfg(not(feature = "demo"))]
    None
}

/// Whether device `id` is an emulator in this run.
pub fn is_emulated(id: &str) -> bool {
    id == "ledger" && ledger_emulator().is_some()
}

/// The driver for a wallet's device. With the emulator in place of a
/// device, only demo wallets get it: a real wallet's transactions never go
/// to something that only plays a device.
pub fn wallet_driver(id: &str, demo: bool) -> Result<Option<Arc<dyn Driver>>, String> {
    check_on(id)?;
    if is_emulated(id) && !demo {
        return Err(
            "the signer runs with the Ledger emulator (demo mode): real Ledger wallets are off"
                .into(),
        );
    }
    Ok(driver(id))
}

/// Where a driver keeps its pairing with this computer.
#[allow(dead_code)]
fn pairing_file(name: &str) -> Option<std::path::PathBuf> {
    gallium_store::config_dir().map(|d| d.join("signer").join(name))
}

/// The worker thread's [`Ui`]: prompts go to the device screen of the call
/// they belong to; ✕ there sets `cancel`.
pub struct Relay {
    pub call: u64,
    pub cancel: Arc<AtomicBool>,
    /// The wallet the call is for ([`Ui::wallet`]).
    pub wallet: Option<Fingerprint>,
    /// The way the user chose ([`Ui::via`]).
    pub via: Option<Via>,
}

impl Relay {
    /// Has `show` ask the user something; the place of what they pick.
    fn picked(
        &self,
        moot: &mut dyn FnMut() -> bool,
        show: impl FnOnce(&mut crate::device::Device, std::sync::mpsc::Sender<usize>) + Send + 'static,
    ) -> Result<Option<usize>, Error> {
        use std::sync::mpsc::RecvTimeoutError;
        let (tx, rx) = std::sync::mpsc::channel();
        slint::invoke_from_event_loop(move || crate::device::with_device(|d| show(d, tx)))
            .map_err(|_| Error::Cancelled)?;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(i) => return Ok(Some(i)),
                Err(RecvTimeoutError::Timeout) if !self.cancelled() => {
                    if moot() {
                        return Ok(None);
                    }
                }
                Err(_) => return Err(Error::Cancelled),
            }
        }
    }
}

impl Ui for Relay {
    fn prompt(&self, p: Prompt) {
        let call = self.call;
        let _ = slint::invoke_from_event_loop(move || {
            crate::device::with_device(|d| d.hw_prompt(call, p))
        });
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn stop(&self) -> Option<Arc<AtomicBool>> {
        Some(self.cancel.clone())
    }

    fn wallet(&self) -> Option<Fingerprint> {
        self.wallet
    }

    fn via(&self) -> Option<Via> {
        self.via
    }

    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        self.ask_while(what, &mut || false)?.ok_or(Error::Cancelled)
    }

    fn ask_while(
        &self,
        what: Ask,
        moot: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Zeroizing<String>>, Error> {
        use std::sync::mpsc::RecvTimeoutError;
        let (tx, rx) = std::sync::mpsc::channel();
        let call = self.call;
        slint::invoke_from_event_loop(move || {
            crate::device::with_device(|d| d.hw_ask(call, what, tx))
        })
        .map_err(|_| Error::Cancelled)?;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(a) => return Ok(Some(a)),
                Err(RecvTimeoutError::Timeout) if !self.cancelled() => {
                    if moot() {
                        return Ok(None);
                    }
                }
                Err(_) => return Err(Error::Cancelled),
            }
        }
    }

    fn choose(
        &self,
        what: Question,
        moot: &mut dyn FnMut() -> bool,
    ) -> Result<Option<usize>, Error> {
        let call = self.call;
        self.picked(moot, move |d, tx| d.hw_choose(call, &what, tx))
    }

    fn same_code(&self, device: &str, code: &str, moot: &mut dyn FnMut() -> bool) -> bool {
        let (call, device, code) = (self.call, device.to_string(), code.to_string());
        let r = self.picked(moot, move |d, tx| d.hw_same_code(call, &device, &code, tx));
        matches!(r, Ok(Some(_)))
    }

    fn step(&self, what: &'static str) {
        let call = self.call;
        let _ = slint::invoke_from_event_loop(move || {
            crate::device::with_device(|d| d.hw_step(call, what))
        });
    }

    fn bluetooth(&self, on: bool) {
        let call = self.call;
        let _ = slint::invoke_from_event_loop(move || {
            crate::device::with_device(|d| d.hw_bluetooth(call, on))
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn quirks_are_off_unless_named() {
        assert!(super::read_quirks("").is_empty());
        assert!(super::read_quirks("keycard\nkeycard-4\n").is_empty());
        assert_eq!(super::read_quirks(" keycard-3 \n"), [super::KEYCARD_3]);
        // Not a switch: the app is not told of it, and cannot set it.
        assert!(super::switches().iter().all(|s| s.0 != super::KEYCARD_3));
    }

    use super::*;

    /// The file names devices; anything else in it is ignored.
    #[test]
    fn devices_off_file() {
        assert_eq!(
            read_off(
                "trezor\n ledger \nnot-a-device\n\n../x\ncamera\nnfc\nbluetooth\nbluetooth-window\nscreen-reader"
            ),
            vec![
                "trezor",
                "ledger",
                "camera",
                "nfc",
                "bluetooth",
                "bluetooth-window",
                "screen-reader"
            ]
        );
        assert_eq!(name("camera"), "Camera");
        assert_eq!(name("passport"), "Passport");
        assert!(read_off("").is_empty());
        assert!(["tapsigner", "tangem", "keycard"].into_iter().all(is_nfc));
        // The Shell is read with the camera.
        assert!(!is_nfc("trezor") && !is_nfc("keycard-shell"));
    }
}
