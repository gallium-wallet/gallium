//! USB hardware wallets: which driver a device id has, and the go-between
//! that carries a driver's prompts (on its worker thread) to the screen.
//!
//! Drivers are crates of their own (`gallium-hw-bitbox`, …), each behind a
//! feature of this crate, so a build can leave a device out.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use gallium_hw::{Ask, Driver, Error, Prompt, Ui, Zeroizing};

/// The driver for device `id`, if this build has one: one per device for
/// the signer's lifetime, so a driver can keep a session open between
/// calls (a Trezor's wallet, passphrase and all).
pub fn driver(id: &str) -> Option<Arc<dyn Driver>> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static DRIVERS: OnceLock<Mutex<HashMap<String, Arc<dyn Driver>>>> = OnceLock::new();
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
        "trezor" => Some(Arc::new(gallium_hw_trezor::Trezor::new(pairing_file(
            "trezor.json",
        )?))),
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

    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        use std::sync::mpsc::RecvTimeoutError;
        let (tx, rx) = std::sync::mpsc::channel();
        let call = self.call;
        slint::invoke_from_event_loop(move || {
            crate::device::with_device(|d| d.hw_ask(call, what, tx))
        })
        .map_err(|_| Error::Cancelled)?;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(a) => return Ok(a),
                Err(RecvTimeoutError::Timeout) if !self.cancelled() => {}
                Err(_) => return Err(Error::Cancelled),
            }
        }
    }
}
