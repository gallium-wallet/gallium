//! Coming to the front on Linux with Wayland, where a window cannot do it
//! by itself (`gallium_wayland`): the signer tells the app that it wants
//! to, and the app, whose window the user just clicked in, answers with a
//! token from the desktop. Other systems need none of this.

use std::cell::{Cell, RefCell};

use gallium_pipe::{Event, Outbox, Reply};
use slint::ComponentHandle;
use slint::winit_030::WinitWindowAccessor;

/// Brings a window to the front with a token.
type Raise = Box<dyn FnOnce(&str)>;

thread_local! {
    /// To the app; none in the preview.
    static OUT: RefCell<Option<Outbox<Reply>>> = const { RefCell::new(None) };
    /// The app was asked and has not answered yet.
    static ASKED: Cell<bool> = const { Cell::new(false) };
    /// For the window that last wanted it.
    static WINDOW: RefCell<Option<Raise>> = const { RefCell::new(None) };
}

pub fn install(out: Outbox<Reply>) {
    OUT.set(Some(out));
}

/// Asks the app for a token for `ui`'s window, once the system has made it
/// and if it does not have the focus.
pub fn ask<T: ComponentHandle + 'static>(ui: &T) {
    let weak = ui.as_weak();
    let _ = slint::spawn_local(async move {
        let Some(ui) = weak.upgrade() else { return };
        let Ok(window) = ui.window().winit_window().await else {
            return;
        };
        if !gallium_wayland::is_wayland(&*window) || window.has_focus() {
            return;
        }
        WINDOW.set(Some(Box::new(move |token| {
            if let Some(ui) = weak.upgrade() {
                ui.window()
                    .with_winit_window(|w| gallium_wayland::activate(w, token));
            }
        })));
        if !ASKED.replace(true) {
            OUT.with_borrow(|out| {
                if let Some(out) = out {
                    out.send(Reply::Event {
                        event: Event::WantsFront,
                    });
                }
            });
        }
    });
}

/// The app's answer: without a token (the user is in another program) the
/// window stays where it is.
pub fn answered(token: Option<&str>) {
    // One the signer did not ask for is not used.
    if !ASKED.replace(false) {
        return;
    }
    if let (Some(raise), Some(token)) = (WINDOW.take(), token) {
        raise(token);
    }
}
