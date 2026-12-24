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
        std::process::exit(0);
    });
    if let Err(e) = slint::run_event_loop_until_quit() {
        eprintln!("gallium-bluetooth: window: {e}");
    }
    // Without its window it still serves, until `work` ends.
    loop {
        std::thread::park();
    }
}

fn open(skin: &str, kill: Kill) -> Result<BluetoothWindow, slint::PlatformError> {
    use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
    // Seen, never in front: what is typed goes on going to the signer.
    let mut events = winit::event_loop::EventLoop::with_user_event();
    events
        .with_activation_policy(ActivationPolicy::Accessory)
        .with_activate_ignoring_other_apps(false);
    slint::BackendSelector::new()
        .with_winit_event_loop_builder(events)
        .with_winit_window_attributes_hook(|a| a.with_active(false))
        .select()?;
    let w = BluetoothWindow::new()?;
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
    w.on_start_drag({
        let w = w.as_weak();
        move || {
            if let Some(w) = w.upgrade() {
                w.window().with_winit_window(|w| w.drag_window());
            }
        }
    });
    // In the screen's corner, below the menu bar, once the system made it.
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
    Ok(w)
}
