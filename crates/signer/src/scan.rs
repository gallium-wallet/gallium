//! The camera on the device's screen, for air-gapped devices (Passport, Keycard Shell, Coldcard Q):
//! a live picture, and the QR codes read from it on a worker thread.
//!
//! The chosen camera (Settings…) is kept in `<config>/Gallium/signer/camera`
//! by its system id; none or a gone one means the system's default.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use gallium_camera::{Access, Camera, Frame, reader};
use gallium_hw_qr::{Codes, Profile, bbqr, ur};
use slint::{Image, Rgb8Pixel, SharedPixelBuffer};

/// Width of the picture on the device's screen (its height follows).
const PREVIEW_WIDTH: u32 = 264;
/// Frames looked at per second (the camera delivers more).
const TICK: Duration = Duration::from_millis(66);

fn path() -> Option<PathBuf> {
    gallium_store::config_dir().map(|d| d.join("signer").join("camera"))
}

/// The saved camera id, if one was chosen.
pub fn chosen() -> Option<String> {
    let s = std::fs::read_to_string(path()?).ok()?;
    let s = s.trim();
    (!s.is_empty() && s.len() <= 512).then(|| s.to_string())
}

/// Saves the camera choice (`None`: the system's default).
pub fn choose(id: Option<&str>) -> Result<(), String> {
    let p = path().ok_or("no config folder")?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&p, id.unwrap_or("")).map_err(|e| e.to_string())
}

/// A running camera with its reader thread; both stop when dropped.
pub struct Live {
    camera: Camera,
    name: String,
    to_reader: SyncSender<Frame>,
    found: Receiver<Vec<String>>,
    _timer: slint::Timer,
    started: Instant,
    frames: u64,
    /// Access was not given yet when it started: reopen once it is.
    asked: bool,
}

impl Live {
    /// Opens the chosen camera; `tick` runs on the UI thread a few times
    /// a second (it calls [`Live::poll`]).
    pub fn start(tick: impl Fn() + 'static) -> Result<Live, String> {
        crate::hw::check_on("camera")?;
        let asked = gallium_camera::access() == Access::NotAsked;
        if asked {
            gallium_camera::ask();
        }
        let camera = Camera::open(chosen().as_deref())?;
        let name = camera.name().to_string();
        let (to_reader, frames) = sync_channel::<Frame>(1);
        let (found_tx, found) = sync_channel::<Vec<String>>(4);
        std::thread::Builder::new()
            .name("qr-reader".into())
            .spawn(move || {
                // The system's reader (Vision) while it works, else ours.
                let mut system = cfg!(target_os = "macos");
                for f in frames {
                    let codes = match system.then(|| gallium_camera::read_codes(&f)) {
                        Some(Ok(c)) => c,
                        Some(Err(e)) => {
                            eprintln!("gallium-signer: system QR reader: {e}; reading frames here");
                            system = false;
                            reader::read(&f)
                        }
                        None => reader::read(&f),
                    };
                    if !codes.is_empty() && found_tx.send(codes).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        let timer = slint::Timer::default();
        timer.start(slint::TimerMode::Repeated, TICK, tick);
        Ok(Live {
            camera,
            name,
            to_reader,
            found,
            _timer: timer,
            started: Instant::now(),
            frames: 0,
            asked,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The newest picture for the screen (if a frame came in) and the
    /// codes read since the last call.
    pub fn poll(&mut self) -> (Option<Image>, Vec<String>) {
        let mut codes = Vec::new();
        while let Ok(c) = self.found.try_recv() {
            codes.extend(c);
        }
        let picture = self.camera.take().map(|f| {
            self.frames += 1;
            let img = preview(&f);
            // The reader takes the newest frame when it is free.
            let _ = self.to_reader.try_send(f);
            img
        });
        (picture, codes)
    }

    /// No picture yet: why, for the screen.
    pub fn waiting(&self) -> Option<&'static str> {
        if self.frames > 0 {
            return None;
        }
        Some(match gallium_camera::access() {
            Access::NotAsked => "Allow camera access\nin the system's dialog.",
            Access::Denied if cfg!(target_os = "linux") => "This user may not\nuse the camera.",
            Access::Denied if cfg!(windows) => {
                "Camera access is off:\nWindows' Settings → Privacy\n→ Camera."
            }
            Access::Denied => {
                "Camera access is off:\nSystem Settings → Privacy\n& Security → Camera."
            }
            _ if self.started.elapsed() > Duration::from_secs(15) => {
                "No picture from the camera.\nAnother one: ≡ → Settings…"
            }
            _ if cfg!(target_os = "macos") => {
                "Starting the camera…\n(an iPhone takes a few seconds)"
            }
            _ => "Starting the camera…",
        })
    }

    /// Access was just given (after the system's dialog): the camera
    /// needs opening again to deliver frames.
    /// Not too early: an iPhone (Continuity Camera) takes seconds to send
    /// its first frame, and reopening starts that over.
    pub fn needs_restart(&self) -> bool {
        self.asked
            && self.frames == 0
            && self.started.elapsed() > Duration::from_secs(8)
            && gallium_camera::access() == Access::Allowed
    }
}

/// The frame scaled down for the screen, gray, mirrored (it reads like a
/// mirror when the camera faces you).
fn preview(f: &Frame) -> Image {
    let (w, h) = (f.width.max(1), f.height.max(1));
    let pw = PREVIEW_WIDTH.min(w);
    let ph = (h * pw / w).max(1);
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(pw, ph);
    let px = buf.make_mut_slice();
    for y in 0..ph {
        let sy = (y * h / ph) as usize;
        for x in 0..pw {
            let sx = ((pw - 1 - x) * w / pw) as usize;
            let v = f.luma.get(sy * w as usize + sx).copied().unwrap_or(0);
            px[(y * pw + x) as usize] = Rgb8Pixel { r: v, g: v, b: v };
        }
    }
    Image::from_rgb8(buf)
}

/// The QR codes of a PSBT as images for device `p`, in the order to show
/// them (plain parts, then mixed ones: a camera that missed some finishes
/// from those). An error if it is too long for the device.
pub fn psbt_images(p: &Profile, psbt: &[u8]) -> Result<Vec<Image>, String> {
    let f = fragment(p, psbt.len())?;
    if p.codes == Codes::Bbqr {
        return bbqr_images(p, bbqr::File::Psbt, psbt, f);
    }
    Ok(images(ur::psbt_parts(psbt, f, extra(psbt.len(), f))))
}

/// The QR codes of `data` (a multisig setup file) as `bytes` images, in
/// the order to show them, like [`psbt_images`].
pub fn bytes_images(p: &Profile, data: &[u8]) -> Result<Vec<Image>, String> {
    let f = fragment(p, data.len())?;
    if p.codes == Codes::Bbqr {
        return bbqr_images(p, bbqr::File::Text, data, f);
    }
    Ok(images(ur::bytes_parts(data, f, extra(data.len(), f))))
}

/// The QR codes of a message to sign with the key at `path` of seed `fp`
/// as `btc-sign-request` images; the device's answer names `id`.
pub fn message_images(
    p: &Profile,
    id: &[u8; 16],
    message: &str,
    fp: bitcoin::bip32::Fingerprint,
    path: &bitcoin::bip32::DerivationPath,
) -> Result<Vec<Image>, String> {
    // The path, the id and their headers around the message.
    let len = message.len() + 100;
    let f = fragment(p, len)?;
    Ok(images(ur::message_parts(
        id,
        message.as_bytes(),
        fp,
        path,
        f,
        extra(len, f),
    )))
}

fn bbqr_images(p: &Profile, file: bbqr::File, data: &[u8], f: usize) -> Result<Vec<Image>, String> {
    bbqr::parts(file, data, f)
        .map(images)
        .ok_or_else(|| format!("too much data for {}", p.name))
}

fn images(parts: Vec<String>) -> Vec<Image> {
    parts.iter().map(|p| crate::qr::coarse(p)).collect()
}

fn fragment(p: &Profile, len: usize) -> Result<usize, String> {
    p.fragment(len)
        .ok_or_else(|| format!("too much data for {}", p.name))
}

/// How many mixed codes follow the plain ones.
fn extra(len: usize, fragment: usize) -> usize {
    (len + 5).div_ceil(fragment).max(4)
}

#[cfg(test)]
mod tests {
    #[test]
    fn psbt_codes_cover_the_message() {
        let psbt = vec![9u8; 950];
        let f = gallium_hw_qr::FRAGMENT;
        let parts = gallium_hw_qr::ur::psbt_parts(&psbt, f, super::extra(psbt.len(), f));
        let mut s = gallium_hw_qr::ur::Scanner::new();
        let mut done = false;
        for p in &parts {
            if s.receive(p).unwrap() == gallium_hw_qr::ur::Progress::Complete {
                done = true;
                break;
            }
        }
        assert!(done);
    }
}
