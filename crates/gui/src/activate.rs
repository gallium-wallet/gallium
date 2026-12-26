//! Linux with Wayland: a window that is already open comes to the front
//! only with a token the desktop gave for it, such as with a click on a
//! notification. Until a window uses the token, the desktop shows a busy
//! cursor (GNOME for up to half a minute). winit uses one only for a new
//! window, so this makes the one call it lacks, on its connection.

#![allow(unsafe_code)]

use slint::winit_030::winit::raw_window_handle::{
    HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle,
};
use slint::winit_030::winit::window::Window;
use wayland_backend::client::{Backend, ObjectId};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry::WlRegistry, wl_surface::WlSurface};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;

/// Brings `window` to the front with `token`. Returns whether it was asked
/// for: not on X11, nor where the desktop does not have this.
pub fn activate(window: &Window, token: &str) -> bool {
    let (Ok(d), Ok(w)) = (window.display_handle(), window.window_handle()) else {
        return false;
    };
    let (RawDisplayHandle::Wayland(d), RawWindowHandle::Wayland(w)) = (d.as_raw(), w.as_raw())
    else {
        return false;
    };
    // SAFETY: winit's live connection: it outlives `window`, which is
    // borrowed for this whole function, and what is made here ends with it.
    let backend = unsafe { Backend::from_foreign_display(d.display.as_ptr().cast()) };
    // SAFETY: the live surface of `window`, borrowed as above; its interface
    // is checked by the call.
    let id = unsafe { ObjectId::from_ptr(WlSurface::interface(), w.surface.as_ptr().cast()) };
    let conn = Connection::from_backend(backend);
    let Ok(surface) = id.and_then(|id| WlSurface::from_id(&conn, id)) else {
        return false;
    };
    let Ok((globals, queue)) = registry_queue_init::<Nothing>(&conn) else {
        return false;
    };
    let Ok(activation) = globals.bind::<XdgActivationV1, _, _>(&queue.handle(), 1..=1, ()) else {
        return false;
    };
    activation.activate(token.into(), &surface);
    activation.destroy();
    conn.flush().is_ok()
}

/// Listens to nothing: the calls above have no answers.
struct Nothing;

impl Dispatch<WlRegistry, GlobalListContents> for Nothing {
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

impl Dispatch<XdgActivationV1, ()> for Nothing {
    fn event(
        _: &mut Self,
        _: &XdgActivationV1,
        _: <XdgActivationV1 as Proxy>::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}
