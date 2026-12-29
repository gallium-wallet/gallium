//! The private-key export window: the keys the device just released, one
//! line per address, to copy. Closing it forgets them (the text is
//! cleared; nothing is written anywhere).

use std::cell::RefCell;

use slint::{ComponentHandle, SharedString};

use crate::SignerExport;

thread_local! {
    static WINDOW: RefCell<Option<SignerExport>> = const { RefCell::new(None) };
}

/// Shows the keys of `wallet` (replacing any shown before).
pub fn open(wallet: &str, summary: &str, keys: &str) {
    let (wallet, summary, keys) = (
        SharedString::from(wallet),
        SharedString::from(summary),
        SharedString::from(keys),
    );
    // From the event loop, not inside the device's own callback.
    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
        WINDOW.with(|cell| {
            let mut c = cell.borrow_mut();
            if c.is_none() {
                let Ok(w) = SignerExport::new() else {
                    return;
                };
                let weak = w.as_weak();
                w.on_dismiss(move || {
                    if let Some(w) = weak.upgrade() {
                        forget(&w);
                        let _ = w.hide();
                        crate::focus::back_to_app();
                    }
                });
                w.window().on_close_requested({
                    let weak = w.as_weak();
                    move || {
                        if let Some(w) = weak.upgrade() {
                            forget(&w);
                        }
                        crate::focus::back_to_app();
                        slint::CloseRequestResponse::HideWindow
                    }
                });
                *c = Some(w);
            }
            if let Some(w) = c.as_ref() {
                w.set_wallet(wallet);
                w.set_summary(summary);
                w.set_keys(keys);
                w.set_copied(SharedString::new());
                let _ = w.show();
            }
        });
    });
}

fn forget(w: &SignerExport) {
    w.set_keys(SharedString::new());
    w.set_copied(SharedString::new());
}
