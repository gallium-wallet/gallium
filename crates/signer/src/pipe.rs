//! `--pipe`: the signer as Illidium's child process. Calls arrive on stdin,
//! replies go to stdout (see `illidium-pipe`); the device (`device.rs`)
//! handles them. The signer quits when the app closes the pipe, and tells
//! the app before it quits on its own (power button).

use std::sync::{Arc, OnceLock};

use illidium_pipe::{Event, Incoming, Outbox, Reply};
use illidium_store::KdfParams;
use slint::ComponentHandle;
use zeroize::Zeroizing;

use crate::device::{self, Device, with_device};
use crate::wallets::Wallets;
use crate::{SignerSettings, SignerWindow, phrase, skins};

/// Sends the final replies, then leaves the event loop.
fn quit() {
    with_device(|d| d.flush());
    let _ = slint::quit_event_loop();
}

pub fn run() {
    let ui = SignerWindow::new().expect("window");
    let all = skins::builtin();
    let chosen = skins::chosen(&all);
    ui.set_skin(all[chosen].to_skin());
    ui.set_skin_index(chosen as i32);
    ui.set_skins(slint::ModelRc::new(slint::VecModel::from(
        all.iter()
            .map(|s| slint::SharedString::from(s.name.as_str()))
            .collect::<Vec<_>>(),
    )));
    let (phrase, new_phrase) = phrase::path()
        .ok_or_else(|| "no config directory".to_string())
        .and_then(|p| phrase::load_or_create(&p))
        .unwrap_or_else(|e| {
            eprintln!("illidium-signer: security phrase: {e}");
            ("(no security phrase)".into(), false)
        });

    // The reader thread hands every call to the UI thread.
    let outbox: Arc<OnceLock<Outbox<Reply>>> = Arc::default();
    let out = illidium_pipe::serve_stdio(move |m| {
        let _ = slint::invoke_from_event_loop(move || match m {
            Incoming::Msg(call) => with_device(|d| d.handle(call)),
            Incoming::End(why) => {
                if let Some(why) = why {
                    eprintln!("illidium-signer: session ended: {why}");
                }
                quit();
            }
        });
    });
    let _ = outbox.set(out.clone());
    let wallets = Wallets::new(illidium_store::wallets_dir(), KdfParams::STRONG);
    device::install(Device::new(
        ui.clone_strong(),
        out,
        wallets,
        &phrase,
        new_phrase,
    ));

    // Switching the device off: tell the app, then quit.
    let closing = {
        let ob = outbox.clone();
        move || {
            if let Some(out) = ob.get() {
                out.send(Reply::Event {
                    event: Event::Closing,
                });
            }
            quit();
        }
    };
    ui.on_power(closing.clone());
    ui.window().on_close_requested(move || {
        closing();
        slint::CloseRequestResponse::HideWindow
    });
    ui.on_pick_skin({
        let weak = ui.as_weak();
        move |i| {
            let (Some(ui), Some(s)) = (weak.upgrade(), all.get(i as usize)) else {
                return;
            };
            ui.set_skin(s.to_skin());
            ui.set_skin_index(i);
            skins::choose(s);
        }
    });
    ui.on_minimize({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.window().set_minimized(true);
            }
        }
    });
    ui.on_open_settings(|| {
        thread_local! {
            static SETTINGS: std::cell::RefCell<Option<SignerSettings>> = const { std::cell::RefCell::new(None) };
        }
        SETTINGS.with(|cell| {
            let mut c = cell.borrow_mut();
            if c.is_none() {
                let Ok(w) = SignerSettings::new() else { return };
                let weak = w.as_weak();
                w.on_dismiss(move || {
                    if let Some(w) = weak.upgrade() {
                        let _ = w.hide();
                    }
                });
                *c = Some(w);
            }
            if let Some(w) = c.as_ref() {
                let _ = w.show();
            }
        });
    });
    ui.on_start_drag({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                crate::drag(ui.window());
            }
        }
    });
    ui.on_confirmed(|| with_device(|d| d.confirmed()));
    ui.on_rejected(|| with_device(|d| d.rejected()));
    ui.on_submit_password(|pw| {
        let pw = Zeroizing::new(pw.to_string());
        with_device(move |d| d.submit_password(pw));
    });
    ui.on_word_edited(|t| with_device(|d| d.seed_edited(&t)));
    ui.on_entropy_move(|x, y| with_device(|d| d.entropy_mouse(x, y)));
    ui.on_word_entered(|t| {
        let t = Zeroizing::new(t.to_string());
        with_device(move |d| d.seed_entered(&t));
    });
    // Keys from the device keyboard (no OS keystrokes).
    ui.on_key({
        let weak = ui.as_weak();
        move |k| {
            let Some(ui) = weak.upgrade() else { return };
            let mut taken = false;
            with_device(|d| taken = d.seed_key(&k) || d.entropy_key(&k));
            if taken {
                return;
            }
            let mut pw = Zeroizing::new(ui.get_password().to_string());
            match k.as_str() {
                "⌫" => {
                    pw.pop();
                }
                "⏎" => {
                    with_device(move |d| d.submit_password(pw));
                    return;
                }
                c => pw.push_str(c),
            }
            ui.set_password(pw.as_str().into());
        }
    });

    // The device waits in the background until a request needs it (or,
    // on the first run, to show its new security phrase).
    if new_phrase {
        ui.show().expect("show");
    }
    slint::run_event_loop_until_quit().expect("event loop");
}
