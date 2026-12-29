//! The program's window (the signer's Settings: "Bluetooth window"): the
//! devices connected, a light for every packet, and an X that ends it all.
//! It is told what goes on and decides nothing.

use slint::winit_030::{WinitWindowAccessor, winit};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};

use crate::BluetoothWindow;
use crate::ble::Kill;

#[allow(dead_code)]
#[path = "../../signer/src/skins.rs"]
mod skins;

/// Tells the window what goes on, if there is one.
#[derive(Clone, Default)]
pub struct Show(Option<Weak<BluetoothWindow>>);

impl Show {
    fn tell(&self, f: impl FnOnce(BluetoothWindow) + Send + 'static) {
        if let Some(w) = &self.0 {
            let _ = w.upgrade_in_event_loop(f);
        }
    }

    /// Nothing is connected; `busy`: looking or connecting.
    pub fn status(&self, text: String, busy: bool) {
        self.tell(move |w| {
            w.set_devices(ModelRc::default());
            w.set_status(text.into());
            w.set_busy(busy);
        });
    }

    pub fn connected(&self, name: String) {
        self.tell(move |w| {
            w.set_devices(ModelRc::new(VecModel::from(vec![SharedString::from(name)])));
            w.set_busy(false);
        });
    }

    /// A packet went by.
    pub fn packet(&self) {
        self.tell(|w| w.set_packets(w.get_packets().wrapping_add(1)));
    }
}

/// Runs `work` with a window in the signer's skin `skin` (the first one if
/// there is none of that name), then ends the program. Without a window if
/// the system gives none.
pub fn run(skin: &str, kill: Kill, work: impl FnOnce(Show) + Send + 'static) {
    let w = match open(skin, kill) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("gallium-bluetooth: no window: {e}");
            return work(Show::default());
        }
    };
    let show = Show(Some(w.as_weak()));
    std::thread::spawn(move || {
        work(show);
        gallium_harden::end_now();
    });
    if let Err(e) = slint::run_event_loop_until_quit() {
        eprintln!("gallium-bluetooth: window: {e}");
    }
    // Without its window it still serves, until `work` ends.
    loop {
        std::thread::park();
    }
}

/// Whether an X11 server answers at `DISPLAY`: Xwayland's on Wayland.
#[cfg(target_os = "linux")]
fn x11() -> bool {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};
    let display = std::env::var("DISPLAY").unwrap_or_default();
    let number = display.strip_prefix(':').unwrap_or_default();
    let number = number.split('.').next().unwrap_or_default();
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let path = format!("/tmp/.X11-unix/X{number}");
    UnixStream::connect(&path).is_ok()
        || SocketAddr::from_abstract_name(&path).is_ok_and(|a| UnixStream::connect_addr(&a).is_ok())
}

/// Windows: keeps the window cut to the body drawn in it, on screens of
/// another scale too. On some graphics drivers what is around it is black.
#[cfg(windows)]
fn shape(w: &BluetoothWindow) {
    let last = std::cell::Cell::new(None);
    let weak = w.as_weak();
    w.window().on_winit_window_event(move |window, _| {
        let Some(ui) = weak.upgrade() else {
            return slint::winit_030::EventResult::Propagate;
        };
        let (size, scale) = (window.size(), window.scale_factor());
        let shape = gallium_shape::Rounded {
            x: 0,
            y: 0,
            width: size.width as i32,
            height: size.height as i32,
            radius: (ui.get_radius() * scale).round() as i32,
        };
        if last.get() != Some(shape)
            && window.with_winit_window(|w| gallium_shape::cut(w, shape)) == Some(true)
        {
            last.set(Some(shape));
        }
        slint::winit_030::EventResult::Propagate
    });
}

fn open(skin: &str, kill: Kill) -> Result<BluetoothWindow, slint::PlatformError> {
    // Seen, never in front: what is typed goes on going to the signer.
    let system = slint::BackendSelector::new();
    #[cfg(target_os = "macos")]
    let system = {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        let mut events = winit::event_loop::EventLoop::with_user_event();
        events
            .with_activation_policy(ActivationPolicy::Accessory)
            .with_activate_ignoring_other_apps(false);
        system
            .with_winit_window_attributes_hook(|a| a.with_active(false))
            .with_winit_event_loop_builder(events)
    };
    // Always above the others, so not in the taskbar as well.
    #[cfg(windows)]
    let system = {
        use winit::platform::windows::WindowAttributesExtWindows;
        system.with_winit_window_attributes_hook(|a| a.with_active(false).with_skip_taskbar(true))
    };
    // On Wayland only the desktop places windows, and it gives a new one the
    // keyboard. Its X11 side does as it is told.
    #[cfg(target_os = "linux")]
    let system = if x11() {
        use winit::platform::x11::{EventLoopBuilderExtX11, WindowAttributesExtX11, WindowType};
        let mut events = winit::event_loop::EventLoop::with_user_event();
        events.with_x11();
        // Not given the keyboard when it opens, and can be moved.
        let utility = || vec![WindowType::Utility];
        system
            .with_winit_window_attributes_hook(move |a| a.with_x11_window_type(utility()))
            .with_winit_event_loop_builder(events)
    } else {
        system
    };
    system.select()?;
    let w = BluetoothWindow::new()?;
    // The name of its .desktop file: whose icon the window has.
    #[cfg(target_os = "linux")]
    let _ = slint::set_xdg_app_id("org.gallium.wallet.bluetooth");
    let all = skins::builtin();
    let skin = all.iter().find(|s| s.name == skin).unwrap_or(&all[0]);
    w.set_skin(skin.to_skin());
    w.set_status("Starting".into());
    let close = {
        let w = w.as_weak();
        move || {
            if let Some(w) = w.upgrade() {
                let _ = w.hide();
            }
            kill.all();
        }
    };
    w.on_close_all(close.clone());
    w.window().on_close_requested(move || {
        close();
        slint::CloseRequestResponse::HideWindow
    });
    #[cfg(windows)]
    shape(&w);
    w.on_start_drag({
        let w = w.as_weak();
        move || {
            if let Some(w) = w.upgrade() {
                w.window().with_winit_window(|w| w.drag_window());
            }
        }
    });
    // In the screen's corner, below the menu bar, once the system made it.
    // (Wayland without X11 places windows itself.)
    let weak = w.as_weak();
    let _ = slint::spawn_local(async move {
        let Some(w) = weak.upgrade() else { return };
        let Ok(w) = w.window().winit_window().await else {
            return;
        };
        if let Some(m) = w.primary_monitor() {
            let at = m.position();
            let gap = |n: f64| (n * m.scale_factor()) as i32;
            let x = at.x + m.size().width as i32 - w.outer_size().width as i32 - gap(24.0);
            w.set_outer_position(winit::dpi::PhysicalPosition::new(x, at.y + gap(48.0)));
        }
    });
    w.show()?;
    // X11: a window is put above the others only once it is on the screen.
    #[cfg(target_os = "linux")]
    {
        let w = w.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(500), move || {
            if let Some(w) = w.upgrade() {
                let above = winit::window::WindowLevel::AlwaysOnTop;
                w.window().with_winit_window(|w| w.set_window_level(above));
            }
        });
    }
    Ok(w)
}
