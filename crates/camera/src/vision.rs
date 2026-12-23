//! QR codes in a frame through the system's Vision framework
//! (`VNDetectBarcodesRequest`): on the device, much faster than a reader
//! in plain Rust and better with codes on screens (moiré, glare, blur),
//! which is what an animated QR code from a hardware wallet needs.

use std::ffi::c_void;
use std::ptr::NonNull;

use objc2::encode::{Encoding, RefEncode};
use objc2::msg_send;
use objc2::rc::{Allocated, Retained, autoreleasepool};
use objc2::runtime::{AnyObject, Bool};
use objc2_foundation::{NSArray, NSDictionary, NSString};

use crate::Frame;
use crate::macos::{catching, class};

/// `CVPixelBufferRef`'s target, so messages are encoded as Vision declares
/// them.
#[repr(C)]
struct CVBuffer {
    _private: [u8; 0],
}

// SAFETY: CVPixelBufferRef is `struct __CVBuffer *`.
unsafe impl RefEncode for CVBuffer {
    const ENCODING_REF: Encoding = Encoding::Pointer(&Encoding::Struct("__CVBuffer", &[]));
}

#[link(name = "Vision", kind = "framework")]
unsafe extern "C" {
    static VNBarcodeSymbologyQR: &'static NSString;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    fn CVPixelBufferCreate(
        allocator: *const c_void,
        width: usize,
        height: usize,
        format: u32,
        attributes: *const c_void,
        out: *mut *mut c_void,
    ) -> i32;
    fn CVPixelBufferLockBaseAddress(pb: *mut c_void, flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(pb: *mut c_void, flags: u64) -> i32;
    fn CVPixelBufferGetBaseAddress(pb: *mut c_void) -> *mut c_void;
    fn CVPixelBufferGetBytesPerRow(pb: *mut c_void) -> usize;
    fn CVPixelBufferGetWidth(pb: *mut c_void) -> usize;
    fn CVPixelBufferGetHeight(pb: *mut c_void) -> usize;
    fn CVPixelBufferRelease(pb: *mut c_void);
}

/// `kCVPixelFormatType_OneComponent8` ('L008'): one gray byte per pixel.
const FORMAT_L008: u32 = u32::from_be_bytes(*b"L008");

/// A pixel buffer holding a copy of the frame; released when dropped.
struct Pixels(NonNull<c_void>);

impl Pixels {
    fn of(f: &Frame) -> Option<Pixels> {
        let (w, h) = (f.width as usize, f.height as usize);
        if w == 0 || h == 0 || w > 8192 || h > 8192 || f.luma.len() < w * h {
            return None;
        }
        let mut pb: *mut c_void = std::ptr::null_mut();
        // SAFETY: a new buffer of the given size and format; `pb` is a
        // valid out-pointer. Owned by `Pixels` from here on.
        let rc = unsafe {
            CVPixelBufferCreate(
                std::ptr::null(),
                w,
                h,
                FORMAT_L008,
                std::ptr::null(),
                &mut pb,
            )
        };
        let px = Pixels(NonNull::new(pb).filter(|_| rc == 0)?);
        let pb = px.0.as_ptr();
        // SAFETY: the buffer is locked while written; every write stays
        // inside its height × bytes-per-row, checked against the frame.
        unsafe {
            if CVPixelBufferLockBaseAddress(pb, 0) != 0 {
                return None;
            }
            let base = CVPixelBufferGetBaseAddress(pb) as *mut u8;
            let stride = CVPixelBufferGetBytesPerRow(pb);
            // The last row's offset fits, so every row's does.
            let ok = !base.is_null()
                && stride >= w
                && (h - 1).checked_mul(stride).is_some()
                && CVPixelBufferGetWidth(pb) == w
                && CVPixelBufferGetHeight(pb) == h;
            if ok {
                for (y, row) in f.luma.chunks_exact(w).take(h).enumerate() {
                    std::ptr::copy_nonoverlapping(row.as_ptr(), base.add(y * stride), w);
                }
            }
            CVPixelBufferUnlockBaseAddress(pb, 0);
            ok.then_some(px)
        }
    }
}

impl Drop for Pixels {
    fn drop(&mut self) {
        // SAFETY: created by CVPixelBufferCreate, released once.
        unsafe { CVPixelBufferRelease(self.0.as_ptr()) };
    }
}

/// The texts of the QR codes Vision finds in `f`; an error if Vision
/// cannot be used here.
pub fn read_codes(f: &Frame) -> Result<Vec<String>, String> {
    let Some(px) = Pixels::of(f) else {
        return Ok(Vec::new());
    };
    autoreleasepool(|_| {
        catching(|| {
            // SAFETY: documented Vision classes and methods, on objects
            // created here; the pixel buffer outlives the handler (both
            // end with this call, the handler first).
            unsafe {
                let request: Retained<AnyObject> =
                    msg_send![class(c"VNDetectBarcodesRequest")?, new];
                let qr = NSArray::from_slice(&[VNBarcodeSymbologyQR]);
                let _: () = msg_send![&request, setSymbologies: &*qr];
                let options = NSDictionary::<NSString, AnyObject>::new();
                let blank: Allocated<AnyObject> =
                    msg_send![class(c"VNImageRequestHandler")?, alloc];
                let handler: Option<Retained<AnyObject>> = msg_send![
                    blank,
                    initWithCVPixelBuffer: px.0.as_ptr().cast::<CVBuffer>(),
                    options: &*options
                ];
                let handler = handler.ok_or("Vision is not available")?;
                let requests = NSArray::from_slice(&[&*request]);
                let mut error: *mut AnyObject = std::ptr::null_mut();
                let ok: Bool = msg_send![&handler, performRequests: &*requests, error: &mut error];
                if !ok.as_bool() {
                    return Err("Vision could not read the frame".into());
                }
                let results: Option<Retained<NSArray<AnyObject>>> = msg_send![&request, results];
                let mut out = Vec::new();
                for r in results.iter().flat_map(|a| a.iter()) {
                    let text: Option<Retained<NSString>> = msg_send![&r, payloadStringValue];
                    if let Some(t) = text {
                        out.push(t.to_string());
                    }
                    if out.len() >= 4 {
                        break;
                    }
                }
                drop(handler);
                Ok(out)
            }
        })
    })
}
