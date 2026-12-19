//! Camera frames for reading QR codes: the signer shows the picture and
//! looks for codes in it. Frames are grayscale (the luma plane), which is
//! all a QR reader needs, and the newest one replaces any not yet taken.
//!
//! macOS: AVFoundation, every video device the system offers: built-in
//! and USB cameras and Continuity Camera (an iPhone near the Mac). Other
//! systems: not yet (no devices are listed and opening fails).
//!
//! With `gallium-harden`, the only crate allowed `unsafe` (here: calls
//! into AVFoundation, CoreMedia and CoreVideo).

use std::sync::{Arc, Mutex};

#[cfg(target_os = "macos")]
mod macos;

/// A camera the system offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Stable across restarts (for the saved choice).
    pub id: String,
    pub name: String,
}

/// One grayscale picture, row by row (`width` bytes each).
#[derive(Clone, Debug)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub luma: Vec<u8>,
    /// Counts up with every frame the camera delivers.
    pub seq: u64,
}

/// Whether this program may use the camera.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Allowed,
    /// Not asked yet: opening a camera asks.
    NotAsked,
    /// Refused in the system's privacy settings.
    Denied,
    /// Not possible here (policy, or no camera support on this system).
    Unavailable,
}

/// The newest frame, shared with the capture thread.
#[derive(Default)]
struct Latest {
    frame: Mutex<Option<Frame>>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    seq: std::sync::atomic::AtomicU64,
}

/// The cameras the system offers, the default one first.
pub fn devices() -> Vec<Device> {
    #[cfg(target_os = "macos")]
    {
        macos::devices()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Asks the user for camera access (the system's dialog), if not asked
/// yet; [`access`] changes once they answer.
pub fn ask() {
    #[cfg(target_os = "macos")]
    macos::ask();
}

/// Runs this thread's event loop for `secs` (for programs without a UI
/// loop: capture needs one turning).
pub fn pump(secs: f64) {
    #[cfg(target_os = "macos")]
    macos::pump(secs);
    #[cfg(not(target_os = "macos"))]
    std::thread::sleep(std::time::Duration::from_secs_f64(secs));
}

pub fn access() -> Access {
    #[cfg(target_os = "macos")]
    {
        macos::access()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Access::Unavailable
    }
}

/// A running camera; it stops when dropped. Not `Send`: open, use and
/// drop it on one thread (frames can be taken from any).
pub struct Camera {
    latest: Arc<Latest>,
    name: String,
    #[cfg(target_os = "macos")]
    _session: macos::Session,
}

impl Camera {
    /// Starts the camera with `id` (or the default one, or the first one
    /// if that id is gone). The first time, the system asks the user to
    /// allow camera access; until then no frames arrive.
    pub fn open(id: Option<&str>) -> Result<Camera, String> {
        let latest = Arc::new(Latest::default());
        #[cfg(target_os = "macos")]
        {
            let (session, name) = macos::Session::start(id, latest.clone())?;
            Ok(Camera {
                latest,
                name,
                _session: session,
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (id, latest);
            Err("cameras are not supported on this system yet".into())
        }
    }

    /// The camera's name, as the system shows it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Takes the newest frame, if one arrived since the last call.
    pub fn take(&self) -> Option<Frame> {
        self.latest.frame.lock().ok()?.take()
    }

    /// A handle for taking frames on another thread.
    pub fn frames(&self) -> Frames {
        Frames(self.latest.clone())
    }
}

/// Takes frames from a running camera, on any thread.
#[derive(Clone)]
pub struct Frames(Arc<Latest>);

impl Frames {
    pub fn take(&self) -> Option<Frame> {
        self.0.frame.lock().ok()?.take()
    }
}
