//! Camera frames for reading QR codes: the signer shows the picture and
//! looks for codes in it. Frames are grayscale (the luma plane), which is
//! all a QR reader needs, and the newest one replaces any not yet taken.
//!
//! macOS: AVFoundation, every video device the system offers: built-in
//! and USB cameras and Continuity Camera (an iPhone near the Mac). Linux:
//! Video4Linux2. Windows: Media Foundation. Other systems: none (no devices
//! are listed and opening fails).
//!
//! One of the few crates allowed `unsafe` (here: calls into AVFoundation,
//! CoreMedia, CoreVideo and Vision, the Linux kernel's camera interface, and
//! Media Foundation).

use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(target_os = "macos"))]
pub mod pixels;
pub mod reader;
#[cfg(target_os = "macos")]
mod vision;
#[cfg(windows)]
mod windows;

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
    /// Refused in the system's privacy settings (Windows: known once
    /// opening a camera was refused), or (Linux) the user may not open the
    /// device files.
    Denied,
    /// Not possible here (policy, or no camera support on this system).
    Unavailable,
}

/// The newest frame, shared with the capture thread.
#[derive(Default)]
struct Latest {
    frame: Mutex<Option<Frame>>,
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "linux", windows)),
        allow(dead_code)
    )]
    seq: std::sync::atomic::AtomicU64,
}

/// The cameras the system offers, the default one first.
pub fn devices() -> Vec<Device> {
    #[cfg(target_os = "macos")]
    {
        macos::devices()
    }
    #[cfg(target_os = "linux")]
    {
        linux::devices()
    }
    #[cfg(windows)]
    {
        windows::devices()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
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
    #[cfg(target_os = "linux")]
    {
        linux::access()
    }
    #[cfg(windows)]
    {
        windows::access()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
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
    #[cfg(target_os = "linux")]
    _session: linux::Session,
    #[cfg(windows)]
    _session: windows::Session,
}

impl Camera {
    /// Starts the camera with `id` (or the default one, or the first one
    /// if that id is gone). The first time, the system asks the user to
    /// allow camera access; until then no frames arrive.
    pub fn open(id: Option<&str>) -> Result<Camera, String> {
        let latest = Arc::new(Latest::default());
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        {
            #[cfg(target_os = "linux")]
            use linux::Session;
            #[cfg(target_os = "macos")]
            use macos::Session;
            #[cfg(windows)]
            use windows::Session;
            let (session, name) = Session::start(id, latest.clone())?;
            Ok(Camera {
                latest,
                name,
                _session: session,
            })
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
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

/// The texts of the QR codes in a frame, read by the system (macOS:
/// Vision). An error where the system has no reader or it failed; the
/// caller then reads the frame with [`reader::read`].
pub fn read_codes(frame: &Frame) -> Result<Vec<String>, String> {
    #[cfg(target_os = "macos")]
    {
        vision::read_codes(frame)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = frame;
        Err("no system QR reader here".into())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// A UR part the size Passport shows, drawn small and soft in a
    /// 1280×720 frame: Vision reads it, and quickly.
    #[test]
    fn vision_reads_a_ur_code() {
        let text = format!(
            "UR:BYTES/17-46/{}",
            "LPBSCSFGAEBYENFDDKAEMEPTAOLJLRVY".repeat(6)
        );
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L)
            .unwrap();
        let n = code.width();
        let colors = code.to_colors();
        let (w, h, scale, x0, y0) = (1280usize, 720usize, 5usize, 400usize, 150usize);
        // Gray paper, dark-gray ink: a screen seen through a camera.
        let mut luma = vec![170u8; w * h];
        for (i, c) in colors.iter().enumerate() {
            if *c == qrcode::Color::Dark {
                let (mx, my) = (i % n, i / n);
                for dy in 0..scale {
                    for dx in 0..scale {
                        luma[(y0 + my * scale + dy) * w + x0 + mx * scale + dx] = 40;
                    }
                }
            }
        }
        let frame = Frame {
            width: w as u32,
            height: h as u32,
            luma,
            seq: 1,
        };
        let t = std::time::Instant::now();
        let mut got = Vec::new();
        for _ in 0..10 {
            got = read_codes(&frame).unwrap();
        }
        eprintln!("Vision: {:?} per frame", t.elapsed() / 10);
        assert_eq!(got, vec![text]);
        let empty = Frame {
            luma: vec![128; w * h],
            ..frame
        };
        assert_eq!(read_codes(&empty).unwrap(), Vec::<String>::new());
    }
}
