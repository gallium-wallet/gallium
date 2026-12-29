//! Linux with Wayland: a window that is already open comes to the front
//! only with a token the desktop gave for it: with a click on a
//! notification, or to the program the user is in ([`token`]), which may
//! pass it to another one. Until a window uses the token, the desktop may
//! show a busy cursor (GNOME for up to half a minute). winit uses one only
//! for a new window, and asks for one without saying which click or key it
//! is for, which GNOME does not accept: so this makes the calls it lacks,
//! on its connection.
#![cfg(target_os = "linux")]

use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use wayland_backend::client::{Backend, ObjectId};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_keyboard::{self, WlKeyboard};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::{self, WlSeat};
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, WEnum, delegate_noop};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_token_v1::{
    self, XdgActivationTokenV1,
};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;

/// Whether `window` is a Wayland one (else X11).
pub fn is_wayland(window: &impl HasDisplayHandle) -> bool {
    matches!(
        window.display_handle().map(|d| d.as_raw()),
        Ok(RawDisplayHandle::Wayland(_))
    )
}

/// winit's connection, to be used while `window` is borrowed.
fn connection(window: &impl HasDisplayHandle) -> Option<Connection> {
    let RawDisplayHandle::Wayland(d) = window.display_handle().ok()?.as_raw() else {
        return None;
    };
    // SAFETY: winit's live connection: it outlives `window`, which the
    // callers borrow for as long as they use this.
    let backend = unsafe { Backend::from_foreign_display(d.display.as_ptr().cast()) };
    Some(Connection::from_backend(backend))
}

/// Brings `window` to the front with `token`. Returns whether it was asked
/// for: not on X11, nor where the desktop does not have this.
pub fn activate(window: &(impl HasDisplayHandle + HasWindowHandle), token: &str) -> bool {
    try_activate(window, token).is_some()
}

fn try_activate(window: &(impl HasDisplayHandle + HasWindowHandle), token: &str) -> Option<()> {
    let conn = connection(window)?;
    let RawWindowHandle::Wayland(w) = window.window_handle().ok()?.as_raw() else {
        return None;
    };
    // SAFETY: the live surface of `window`, borrowed for this whole
    // function; its interface is checked by the call.
    let id = unsafe { ObjectId::from_ptr(WlSurface::interface(), w.surface.as_ptr().cast()) };
    let surface = WlSurface::from_id(&conn, id.ok()?).ok()?;
    let (globals, queue) = registry_queue_init::<Asked>(&conn).ok()?;
    let activation: XdgActivationV1 = globals.bind(&queue.handle(), 1..=1, ()).ok()?;
    activation.activate(token.into(), &surface);
    activation.destroy();
    conn.flush().ok()
}

/// A token for another window, of this program or one it is passed to, to
/// come to the front in place of the window the user is in. `None` if the
/// user is not in a window of this program, or the desktop has no tokens
/// (or on X11), or the computer has no keyboard: it is the focus of the
/// keyboard that proves where the user is. `window` is any window of the
/// program.
pub fn token(window: &impl HasDisplayHandle) -> Option<String> {
    let conn = connection(window)?;
    let (globals, mut queue) = registry_queue_init::<Asked>(&conn).ok()?;
    let qh = queue.handle();
    let activation: XdgActivationV1 = globals.bind(&qh, 1..=1, ()).ok()?;
    let mut asked = Asked::default();
    // From version 3 on a keyboard can be released.
    let seat: WlSeat = globals.bind(&qh, 3..=5, ()).ok()?;
    queue.roundtrip(&mut asked).ok()?;
    if asked.has_keyboard {
        // A new keyboard is told at once which window of this program has
        // the focus, with the serial that proves it.
        let keyboard = seat.get_keyboard(&qh, ());
        let answered = queue.roundtrip(&mut asked);
        keyboard.release();
        if answered.is_ok()
            && let Some((serial, surface)) = asked.focus.take()
        {
            let request = activation.get_activation_token(&qh, ());
            request.set_serial(serial, &seat);
            request.set_surface(&surface);
            request.commit();
            let _ = queue.roundtrip(&mut asked);
            request.destroy();
        }
    }
    if seat.version() >= 5 {
        seat.release();
    }
    activation.destroy();
    let _ = conn.flush();
    asked.token
}

/// What the desktop answered.
#[derive(Default)]
struct Asked {
    has_keyboard: bool,
    focus: Option<(u32, WlSurface)>,
    token: Option<String>,
}

impl Dispatch<WlSeat, ()> for Asked {
    fn event(
        asked: &mut Self,
        _: &WlSeat,
        event: wl_seat::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(c),
        } = event
        {
            asked.has_keyboard = c.contains(wl_seat::Capability::Keyboard);
        }
    }
}

impl Dispatch<WlKeyboard, ()> for Asked {
    fn event(
        asked: &mut Self,
        _: &WlKeyboard,
        event: wl_keyboard::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_keyboard::Event::Enter {
                serial, surface, ..
            } => asked.focus = Some((serial, surface)),
            wl_keyboard::Event::Leave { .. } => asked.focus = None,
            _ => {}
        }
    }
}

impl Dispatch<XdgActivationTokenV1, ()> for Asked {
    fn event(
        asked: &mut Self,
        _: &XdgActivationTokenV1,
        event: xdg_activation_token_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_activation_token_v1::Event::Done { token } = event {
            asked.token = Some(token);
        }
    }
}

impl Dispatch<WlRegistry, GlobalListContents> for Asked {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

// Has no events.
delegate_noop!(Asked: XdgActivationV1);
