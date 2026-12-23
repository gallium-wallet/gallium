//! AVFoundation capture: a session with one camera input and a video data
//! output whose frames (bi-planar 4:2:0, full range) land in `Sink`, which
//! copies the luma plane into the shared `Latest`.
//!
//! Names that only newer systems have (the Continuity Camera device type,
//! for one) are looked up at run time, not linked: the build's SDK is
//! older than the systems it runs on.

use std::ffi::{CStr, c_char, c_void};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2::{AllocAnyThread, DefinedClass, define_class, msg_send};
use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSObject, NSString};

use crate::{Access, Device, Frame, Latest};

#[link(name = "AVFoundation", kind = "framework")]
unsafe extern "C" {
    static AVMediaTypeVideo: &'static NSString;
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMSampleBufferGetImageBuffer(sbuf: *mut c_void) -> *mut c_void;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferPixelFormatTypeKey: &'static NSString;
    fn CVPixelBufferLockBaseAddress(pb: *mut c_void, flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(pb: *mut c_void, flags: u64) -> i32;
    fn CVPixelBufferGetPlaneCount(pb: *mut c_void) -> usize;
    fn CVPixelBufferGetBaseAddressOfPlane(pb: *mut c_void, plane: usize) -> *mut c_void;
    fn CVPixelBufferGetBytesPerRowOfPlane(pb: *mut c_void, plane: usize) -> usize;
    fn CVPixelBufferGetWidthOfPlane(pb: *mut c_void, plane: usize) -> usize;
    fn CVPixelBufferGetHeightOfPlane(pb: *mut c_void, plane: usize) -> usize;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const c_void;
    fn CFRunLoopRunInMode(mode: *const c_void, seconds: f64, return_after: u8) -> i32;
}

pub fn pump(secs: f64) {
    // SAFETY: runs the current thread's run loop in the default mode.
    unsafe {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, secs, 0);
    }
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *mut c_void) -> *mut AnyObject;
    fn dispatch_release(object: *mut AnyObject);
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

/// `RTLD_DEFAULT` on macOS.
const RTLD_DEFAULT: *mut c_void = -2isize as *mut c_void;
const LOCK_READ_ONLY: u64 = 1;
/// `kCVPixelFormatType_420YpCbCr8BiPlanarFullRange` ('420f').
const FORMAT_420F: u32 = u32::from_be_bytes(*b"420f");

/// An `NSString` constant by its symbol name, if this system has it.
fn constant(name: &CStr) -> Option<&'static NSString> {
    // SAFETY: dlsym with RTLD_DEFAULT only looks the name up; a found
    // AVFoundation string constant is an `NSString *const` that lives as
    // long as the process.
    unsafe {
        let p = dlsym(RTLD_DEFAULT, name.as_ptr()) as *const *const NSString;
        if p.is_null() || (*p).is_null() {
            return None;
        }
        Some(&**p)
    }
}

pub(crate) fn class(name: &CStr) -> Result<&'static AnyClass, String> {
    AnyClass::get(name).ok_or_else(|| format!("{} is missing", name.to_string_lossy()))
}

fn video() -> &'static NSString {
    // SAFETY: a constant of the linked AVFoundation framework.
    unsafe { AVMediaTypeVideo }
}

/// Runs `f`, turning an Objective-C exception into an error.
pub(crate) fn catching<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match objc2::exception::catch(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(e) => Err(match e {
            Some(e) => format!("camera error: {e:?}"),
            None => "camera error".into(),
        }),
    }
}

/// Every video capture device, through a discovery session with all the
/// device types this system knows (Continuity Camera included).
fn all_devices() -> Result<Vec<Retained<AnyObject>>, String> {
    let names: [&CStr; 6] = [
        c"AVCaptureDeviceTypeBuiltInWideAngleCamera",
        c"AVCaptureDeviceTypeContinuityCamera",
        c"AVCaptureDeviceTypeExternal",
        c"AVCaptureDeviceTypeExternalUnknown",
        c"AVCaptureDeviceTypeDeskViewCamera",
        c"AVCaptureDeviceTypeBuiltInUltraWideCamera",
    ];
    let mut types: Vec<&NSString> = Vec::new();
    for n in names {
        if let Some(t) = constant(n)
            && !types.iter().any(|x| **x == *t)
        {
            // "External" replaces "ExternalUnknown" on newer systems;
            // asking for both makes AVFoundation complain.
            if n == c"AVCaptureDeviceTypeExternalUnknown"
                && constant(c"AVCaptureDeviceTypeExternal").is_some()
            {
                continue;
            }
            types.push(t);
        }
    }
    let dev = class(c"AVCaptureDevice")?;
    let mut out: Vec<Retained<AnyObject>> = Vec::new();
    if let (false, Some(disc)) = (
        types.is_empty(),
        AnyClass::get(c"AVCaptureDeviceDiscoverySession"),
    ) {
        let types = NSArray::from_slice(&types);
        // SAFETY: documented class method; position 0 is "unspecified".
        let session: Option<Retained<AnyObject>> = unsafe {
            msg_send![disc, discoverySessionWithDeviceTypes: &*types, mediaType: video(), position: 0isize]
        };
        if let Some(s) = session {
            // SAFETY: `devices` is an NSArray of AVCaptureDevice.
            let list: Retained<NSArray<AnyObject>> = unsafe { msg_send![&s, devices] };
            out.extend(list.iter());
        }
    }
    if out.is_empty() {
        // SAFETY: the older (deprecated) way, still answered.
        let list: Retained<NSArray<AnyObject>> =
            unsafe { msg_send![dev, devicesWithMediaType: video()] };
        out.extend(list.iter());
    }
    Ok(out)
}

fn text(obj: &AnyObject, what: &str) -> String {
    // SAFETY: `localizedName` and `uniqueID` are NSString properties of
    // AVCaptureDevice.
    let s: Option<Retained<NSString>> = unsafe {
        if what == "name" {
            msg_send![obj, localizedName]
        } else {
            msg_send![obj, uniqueID]
        }
    };
    s.map(|s| s.to_string()).unwrap_or_default()
}

fn default_id() -> Option<String> {
    let dev = AnyClass::get(c"AVCaptureDevice")?;
    // SAFETY: documented class method; nil when there is no camera.
    let d: Option<Retained<AnyObject>> =
        unsafe { msg_send![dev, defaultDeviceWithMediaType: video()] };
    d.map(|d| text(&d, "id"))
}

pub fn devices() -> Vec<Device> {
    catching(|| {
        let default = default_id();
        let mut v: Vec<Device> = all_devices()?
            .iter()
            .map(|d| Device {
                id: text(d, "id"),
                name: text(d, "name"),
            })
            .filter(|d| !d.id.is_empty())
            .collect();
        v.dedup_by(|a, b| a.id == b.id);
        if let Some(i) = default.and_then(|id| v.iter().position(|d| d.id == id)) {
            let d = v.remove(i);
            v.insert(0, d);
        }
        Ok(v)
    })
    .unwrap_or_default()
}

pub fn access() -> Access {
    let Some(dev) = AnyClass::get(c"AVCaptureDevice") else {
        return Access::Unavailable;
    };
    // SAFETY: documented class method returning AVAuthorizationStatus.
    let status: isize = unsafe { msg_send![dev, authorizationStatusForMediaType: video()] };
    match status {
        0 => Access::NotAsked,
        2 => Access::Denied,
        3 => Access::Allowed,
        _ => Access::Unavailable,
    }
}

pub fn ask() {
    let Some(dev) = AnyClass::get(c"AVCaptureDevice") else {
        return;
    };
    if access() != Access::NotAsked {
        return;
    }
    let done = block2::RcBlock::new(|_granted: Bool| {});
    // SAFETY: documented class method; the block is copied by AVFoundation
    // and called once, on some queue, with the answer.
    let _: () =
        unsafe { msg_send![dev, requestAccessForMediaType: video(), completionHandler: &*done] };
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements; `Sink` has no Drop.
    #[unsafe(super(NSObject))]
    #[name = "GalliumCameraSink"]
    #[ivars = Arc<Latest>]
    struct Sink;

    impl Sink {
        /// AVCaptureVideoDataOutputSampleBufferDelegate, on the capture
        /// queue.
        #[unsafe(method(captureOutput:didOutputSampleBuffer:fromConnection:))]
        fn did_output(&self, _output: *mut AnyObject, sample: *mut c_void, _conn: *mut AnyObject) {
            if let Some(f) = luma(sample) {
                let latest = self.ivars();
                let seq = latest.seq.fetch_add(1, Ordering::Relaxed) + 1;
                if let Ok(mut slot) = latest.frame.lock() {
                    *slot = Some(Frame { seq, ..f });
                }
            }
        }
    }
);

impl Sink {
    fn new(latest: Arc<Latest>) -> Retained<Sink> {
        let this = Sink::alloc().set_ivars(latest);
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

/// A pixel buffer locked for reading or writing its memory; unlocked when
/// dropped.
pub(crate) struct Locked {
    pb: *mut c_void,
    flags: u64,
}

impl Locked {
    /// Locks `pb`; `None` if it is null or CoreVideo refuses.
    ///
    /// # Safety
    /// `pb` is null or a valid `CVPixelBufferRef` that outlives the guard.
    pub(crate) unsafe fn new(pb: *mut c_void, flags: u64) -> Option<Locked> {
        // SAFETY: a valid pixel buffer, as the caller promises.
        let locked = !pb.is_null() && unsafe { CVPixelBufferLockBaseAddress(pb, flags) } == 0;
        locked.then(|| Locked { pb, flags })
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: still valid (see `new`) and locked once with these flags.
        unsafe { CVPixelBufferUnlockBaseAddress(self.pb, self.flags) };
    }
}

/// The luma plane of a sample buffer, row padding removed.
fn luma(sample: *mut c_void) -> Option<Frame> {
    if sample.is_null() {
        return None;
    }
    // SAFETY: `sample` is the CMSampleBuffer AVFoundation passed to the
    // delegate, valid for the call. The pixel buffer is locked while its
    // plane is read, and every read stays inside height × bytes-per-row.
    unsafe {
        let pb = CMSampleBufferGetImageBuffer(sample);
        let _locked = Locked::new(pb, LOCK_READ_ONLY)?;
        if CVPixelBufferGetPlaneCount(pb) < 1 {
            return None;
        }
        let base = CVPixelBufferGetBaseAddressOfPlane(pb, 0) as *const u8;
        let (w, h) = (
            CVPixelBufferGetWidthOfPlane(pb, 0),
            CVPixelBufferGetHeightOfPlane(pb, 0),
        );
        let stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
        if base.is_null() || w == 0 || h == 0 || stride < w || w > 8192 || h > 8192 {
            return None;
        }
        let mut out = Vec::with_capacity(w * h);
        for y in 0..h {
            let row = base.add(y.checked_mul(stride)?);
            out.extend_from_slice(std::slice::from_raw_parts(row, w));
        }
        Some(Frame {
            width: w as u32,
            height: h as u32,
            luma: out,
            seq: 0,
        })
    }
}

/// A running capture session; stopped when dropped.
pub struct Session {
    session: Retained<AnyObject>,
    output: Retained<AnyObject>,
    _sink: Retained<Sink>,
    queue: *mut AnyObject,
}

impl Session {
    pub fn start(id: Option<&str>, latest: Arc<Latest>) -> Result<(Session, String), String> {
        catching(move || Session::start_inner(id, latest))
    }

    fn start_inner(id: Option<&str>, latest: Arc<Latest>) -> Result<(Session, String), String> {
        if access() == Access::Denied {
            return Err("camera access is off for Gallium Signer (System Settings → Privacy & Security → Camera)".into());
        }
        let all = all_devices()?;
        let device = id
            .and_then(|id| all.iter().find(|d| text(d, "id") == id))
            .cloned()
            .or_else(|| {
                let def = default_id()?;
                all.iter().find(|d| text(d, "id") == def).cloned()
            })
            .or_else(|| all.first().cloned())
            .ok_or("no camera found")?;
        let name = text(&device, "name");

        let mut error: *mut AnyObject = std::ptr::null_mut();
        // SAFETY: documented class method; `error` is a valid out-pointer.
        let input: Option<Retained<AnyObject>> = unsafe {
            msg_send![class(c"AVCaptureDeviceInput")?, deviceInputWithDevice: &*device, error: &mut error]
        };
        let input = input.ok_or_else(|| format!("{name} cannot be opened"))?;
        // SAFETY: plain object creation and documented configuration
        // calls on objects created here.
        unsafe {
            let session: Retained<AnyObject> = msg_send![class(c"AVCaptureSession")?, new];
            let _: () = msg_send![&session, beginConfiguration];
            for preset in [
                c"AVCaptureSessionPreset1280x720",
                c"AVCaptureSessionPreset640x480",
            ] {
                if let Some(p) = constant(preset) {
                    let ok: bool = msg_send![&session, canSetSessionPreset: p];
                    if ok {
                        let _: () = msg_send![&session, setSessionPreset: p];
                        break;
                    }
                }
            }
            let ok: bool = msg_send![&session, canAddInput: &*input];
            if !ok {
                return Err(format!("{name} is in use"));
            }
            let _: () = msg_send![&session, addInput: &*input];

            let output: Retained<AnyObject> = msg_send![class(c"AVCaptureVideoDataOutput")?, new];
            let format = NSNumber::new_u32(FORMAT_420F);
            let settings = NSDictionary::<NSString, AnyObject>::from_slices(
                &[kCVPixelBufferPixelFormatTypeKey],
                &[&*format as &AnyObject],
            );
            let _: () = msg_send![&output, setVideoSettings: &*settings];
            let _: () = msg_send![&output, setAlwaysDiscardsLateVideoFrames: true];
            let sink = Sink::new(latest);
            let queue = dispatch_queue_create(c"org.gallium.camera".as_ptr(), std::ptr::null_mut());
            let _: () = msg_send![&output, setSampleBufferDelegate: &*sink, queue: queue];
            let ok: bool = msg_send![&session, canAddOutput: &*output];
            if !ok {
                dispatch_release(queue);
                return Err(format!("{name} gives no frames"));
            }
            let _: () = msg_send![&session, addOutput: &*output];
            let _: () = msg_send![&session, commitConfiguration];
            let _: () = msg_send![&session, startRunning];
            Ok((
                Session {
                    session,
                    output,
                    _sink: sink,
                    queue,
                },
                name,
            ))
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: documented calls on the objects this session owns; the
        // delegate is removed before the queue is released.
        let _ = objc2::exception::catch(AssertUnwindSafe(|| unsafe {
            let _: () = msg_send![&self.session, stopRunning];
            let nil: *mut AnyObject = std::ptr::null_mut();
            let _: () = msg_send![&self.output, setSampleBufferDelegate: nil, queue: nil];
        }));
        // SAFETY: created with dispatch_queue_create in `start`, released once.
        unsafe { dispatch_release(self.queue) };
    }
}
