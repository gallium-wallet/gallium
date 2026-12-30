//! `--pipe`: the signer as Gallium's child process. Calls arrive on stdin,
//! replies go to stdout (see `gallium-pipe`); the device (`device.rs`)
//! handles them. The signer quits when the app closes the pipe, and tells
//! the app before it quits on its own (power button).

use std::sync::{Arc, OnceLock};

use gallium_pipe::radio::Radio;
use gallium_pipe::{Call, Event, Incoming, Outbox, Reply, Request};
use gallium_store::KdfParams;
use slint::ComponentHandle;
use zeroize::Zeroizing;

use crate::device::{self, Device, with_device};
use crate::wallets::Wallets;
use crate::{SignerWindow, phrase, skin_choice, skins};

/// Sends the final replies, then leaves the event loop.
fn quit() {
    with_device(|d| d.flush());
    let _ = slint::quit_event_loop();
}

/// [`quit`], once what runs now is done with the device.
pub fn quit_soon() {
    let _ = slint::invoke_from_event_loop(quit);
}

/// Other programs do not get what is typed on a page that takes keys, as
/// long as the signer's window has the keyboard.
#[cfg(target_os = "macos")]
fn secure_typing(ui: &SignerWindow) {
    use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
    let focused = std::rc::Rc::new(std::cell::Cell::new(false));
    let set = {
        let (weak, focused) = (ui.as_weak(), focused.clone());
        move || {
            let typing = weak.upgrade().is_some_and(|ui| ui.get_takes_keys());
            gallium_harden::secure_typing(typing && focused.get());
        }
    };
    ui.on_takes_keys_changed(set.clone());
    ui.window().on_winit_window_event(move |_, e| {
        if let WindowEvent::Focused(on) = e {
            focused.set(*on);
            set();
        }
        EventResult::Propagate
    });
}

/// The signer cannot show its window: says why, and ends.
fn stop<T>(why: &slint::PlatformError) -> T {
    gallium_harden::fail(
        "Gallium Signer",
        &format!("Gallium Signer could not start: {why}"),
    );
    std::process::exit(1)
}

pub fn run() {
    let ui = SignerWindow::new().unwrap_or_else(|e| stop(&e));
    #[cfg(windows)]
    crate::shape::install(&ui);
    // The name of its .desktop file: whose icon the windows have.
    #[cfg(target_os = "linux")]
    let _ = slint::set_xdg_app_id("org.gallium.wallet.signer");
    let all = skins::builtin();
    let chosen = skin_choice::chosen(&all);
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
            eprintln!("gallium-signer: security phrase: {e}");
            ("(no security phrase)".into(), false)
        });

    // The reader thread hands every call to the UI thread; what comes from
    // the radio goes straight to it, as a driver may be waiting for it.
    let outbox: Arc<OnceLock<Outbox<Reply>>> = Arc::default();
    let radio = Arc::new(Radio::new({
        let ob = outbox.clone();
        move |msg| ob.get().is_some_and(|o| o.send(Reply::Radio { msg }))
    }));
    crate::hw::install_radio(radio.clone());
    let out = gallium_pipe::serve_stdio(move |m| {
        let m = match m {
            Incoming::Msg(Call {
                req: Request::Radio { msg },
                ..
            }) => return radio.deliver(msg),
            m => m,
        };
        let _ = slint::invoke_from_event_loop(move || match m {
            Incoming::Msg(call) => with_device(|d| d.handle(call)),
            Incoming::End(why) => {
                if let Some(why) = why {
                    eprintln!("gallium-signer: session ended: {why}");
                }
                quit();
            }
        });
    });
    let _ = outbox.set(out.clone());
    #[cfg(target_os = "linux")]
    crate::front::install(out.clone());
    let wallets = Wallets::new(gallium_store::wallets_dir(), KdfParams::STRONG);
    device::install(Device::new(
        ui.clone_strong(),
        out,
        wallets,
        &phrase,
        new_phrase,
    ));

    gallium_harden::on_flood({
        let ob = outbox.clone();
        move || {
            if let Some(out) = ob.get() {
                out.send(Reply::Event {
                    event: Event::StoppedItself,
                });
            }
            let _ = slint::invoke_from_event_loop(quit);
            // Time to write what is unsaved, if the event loop still runs.
            std::thread::sleep(std::time::Duration::from_secs(3));
            gallium_harden::end_now()
        }
    });
    #[cfg(target_os = "macos")]
    secure_typing(&ui);

    // Switching the device off: tell the app, then quit.
    let closing = {
        let ob = outbox.clone();
        move || {
            if let Some(out) = ob.get() {
                out.send(Reply::Event {
                    event: Event::Closing,
                });
            }
            crate::focus::leave();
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
            skin_choice::choose(s);
            crate::hw::bluetooth_window();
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
    ui.on_open_settings(crate::settings::open);
    ui.on_open_approvals(crate::approvals::open);
    ui.on_start_drag({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                crate::drag(&ui);
            }
        }
    });
    ui.on_confirmed(|| with_device(|d| d.confirmed()));
    ui.on_rejected(|| with_device(|d| d.rejected()));
    ui.on_choose(|i| {
        if let Ok(i) = usize::try_from(i) {
            with_device(|d| d.chosen(i));
        }
    });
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
    slint::run_event_loop_until_quit().unwrap_or_else(|e| stop(&e));
}
