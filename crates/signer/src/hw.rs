//! USB hardware wallets: which driver a device id has, and the go-between
//! that carries a driver's prompts (on its worker thread) to the screen.
//!
//! Drivers are crates of their own (`gallium-hw-bitbox`, …), each behind a
//! feature of this crate, so a build can leave a device out.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gallium_hw::{Driver, Prompt, Ui};

/// The driver for device `id`, if this build has one.
pub fn driver(id: &str) -> Option<Arc<dyn Driver>> {
    match id {
        #[cfg(feature = "bitbox")]
        "bitbox02" => Some(Arc::new(gallium_hw_bitbox::BitBox02::new(pairing_file(
            "bitbox02.json",
        )?))),
        _ => None,
    }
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
}
