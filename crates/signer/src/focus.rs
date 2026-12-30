//! The keyboard focus given back to the app the signer works for. On
//! macOS a program whose last window goes away stays the active one: the
//! keyboard (and a screen reader) would be nowhere until the user switches
//! programs. Elsewhere the window manager picks the next window itself.

/// The app's process, as the launcher says at the start (macOS).
static APP: std::sync::OnceLock<i32> = std::sync::OnceLock::new();

pub fn set_app(pid: Option<i32>) {
    if let Some(pid) = pid {
        let _ = APP.set(pid);
    }
}

/// To call when a window of the signer goes away: once it has, and if the
/// signer has the focus and no other window for it, the app gets it.
pub fn back_to_app() {
    // From the event loop: the window is still there during its callbacks.
    #[cfg(target_os = "macos")]
    slint::Timer::single_shot(std::time::Duration::ZERO, || {
        if let Some(mtm) = objc2::MainThreadMarker::new()
            && objc2_app_kit::NSApplication::sharedApplication(mtm)
                .keyWindow()
                .is_none()
        {
            give();
        }
    });
}

/// The same at once, for when the signer quits.
pub fn leave() {
    #[cfg(target_os = "macos")]
    give();
}

#[cfg(target_os = "macos")]
fn give() {
    use objc2_app_kit::{NSApplication, NSApplicationActivationOptions, NSRunningApplication};
    let Some(mtm) = objc2::MainThreadMarker::new() else {
        return;
    };
    let me = NSApplication::sharedApplication(mtm);
    // The user may have gone to another program meanwhile.
    if !me.isActive() {
        return;
    }
    let Some(app) = APP
        .get()
        .copied()
        .and_then(NSRunningApplication::runningApplicationWithProcessIdentifier)
    else {
        return;
    };
    let options = NSApplicationActivationOptions::empty();
    if objc2::available!(macos = 14.0) {
        me.yieldActivationToApplication(&app);
        app.activateFromApplication_options(&NSRunningApplication::currentApplication(), options);
    } else {
        app.activateWithOptions(options);
    }
}
