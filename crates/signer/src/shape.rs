//! Windows: the device's window is cut to the device's shape
//! (`gallium_shape`): on some graphics drivers the see-through part around
//! it is black.

use std::cell::Cell;
use std::rc::Rc;

use gallium_shape::Rounded;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::ComponentHandle;
use slint::winit_030::{EventResult, WinitWindowAccessor};

use crate::SignerWindow;

/// Keeps the window cut to the device: when it is first shown, when the
/// keyboard slides out, on a screen of another scale.
pub fn install(ui: &SignerWindow) {
    // The window and the shape it was last given.
    let last = Rc::new(Cell::new(None));
    let weak = ui.as_weak();
    let cut = Rc::new(move || {
        if let Some(ui) = weak.upgrade() {
            apply(&ui, &last);
        }
    });
    ui.on_reshaped({
        let cut = cut.clone();
        move || cut()
    });
    ui.window().on_winit_window_event(move |_, _| {
        cut();
        EventResult::Propagate
    });
}

fn apply(ui: &SignerWindow, last: &Cell<Option<(isize, Rounded)>>) {
    let window = ui.window();
    let scale = window.scale_factor();
    let px = |v: f32| (v * scale).round() as i32;
    let (x, y) = (px(ui.get_device_x()), px(ui.get_device_y()));
    let shape = Rounded {
        x,
        y,
        width: px(ui.get_device_x() + ui.get_device_width()) - x,
        height: px(ui.get_device_y() + ui.get_device_height()) - y,
        radius: px(ui.get_device_radius()),
    };
    window.with_winit_window(|w| {
        let Ok(RawWindowHandle::Win32(handle)) = w.window_handle().map(|h| h.as_raw()) else {
            return;
        };
        let now = Some((handle.hwnd.get(), shape));
        if last.get() != now && gallium_shape::cut(w, shape) {
            last.set(now);
        }
    });
}
