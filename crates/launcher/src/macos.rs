//! macOS: being the application the user opened, as little as it takes.
//! macOS tells a running application when it is opened again; without an
//! answer it reports an error. The launcher has no Dock icon (`LSUIElement`)
//! and brings the app to the front instead.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicI32, Ordering};

use gallium_harden::launch::App;
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationOptions, NSApplicationDelegate, NSRunningApplication,
};

/// The app's process, once it runs.
static APP: AtomicI32 = AtomicI32::new(0);

define_class!(
    // SAFETY: NSObject has no subclassing requirements; no Drop impl.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "GalliumLauncherDelegate"]
    struct Delegate;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: the method has the signature the protocol declares.
    unsafe impl NSApplicationDelegate for Delegate {
        #[unsafe(method(applicationShouldHandleReopen:hasVisibleWindows:))]
        fn opened_again(&self, me: &NSApplication, _visible: bool) -> bool {
            let pid = APP.load(Ordering::Relaxed);
            if pid != 0
                && let Some(app) =
                    NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
            {
                // Since macOS 14 the one in front has to let another in.
                if objc2::available!(macos = 14.0) {
                    me.yieldActivationToApplication(&app);
                }
                app.unhide();
                app.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows);
            }
            false
        }
    }
);

/// Runs `work` on a thread of its own, as macOS wants this one, and ends
/// with its exit code. `work` gets what is to be given the app.
pub fn serve(work: impl FnOnce(fn(&App)) -> Result<i32, String> + Send + 'static) -> ! {
    std::thread::spawn(move || {
        let started: fn(&App) =
            |app| APP.store(i32::try_from(app.pid()).unwrap_or(0), Ordering::Relaxed);
        match work(started) {
            Ok(code) => std::process::exit(code),
            Err(e) => super::fail(&e),
        }
    });
    let mtm = MainThreadMarker::new().expect("the main thread");
    let me = NSApplication::sharedApplication(mtm);
    // SAFETY: `init` of NSObject.
    let delegate: Retained<Delegate> = unsafe { msg_send![Delegate::alloc(mtm), init] };
    me.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    me.run();
    // Not reached while the app runs: `run` ends with the process.
    loop {
        std::thread::park();
    }
}
