//! QR codes as Slint images (one pixel per module; the UI scales them up
//! with pixelated rendering).

use qrcode::QrCode;
use slint::{Image, Rgb8Pixel, SharedPixelBuffer};

/// Bech32 addresses are upper-cased: QR encodes them in the denser
/// alphanumeric mode and wallets accept either case.
pub fn image(data: &str) -> Image {
    let data = if data.starts_with("bc1") || data.starts_with("tb1") || data.starts_with("bcrt1") {
        data.to_uppercase()
    } else {
        data.to_string()
    };
    let Ok(code) = QrCode::new(data.as_bytes()) else {
        return Image::default();
    };
    let n = code.width();
    let colors = code.to_colors();
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(n as u32, n as u32);
    for (px, c) in buf.make_mut_slice().iter_mut().zip(colors) {
        let v = if c == qrcode::Color::Dark { 0 } else { 255 };
        *px = Rgb8Pixel { r: v, g: v, b: v };
    }
    Image::from_rgb8(buf)
}

/// A code for another device's camera (UR parts): low error correction,
/// so it stays coarse enough to read off a screen at a small size.
pub fn coarse(data: &str) -> Image {
    let Ok(code) = QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::L) else {
        return Image::default();
    };
    let n = code.width();
    let colors = code.to_colors();
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(n as u32, n as u32);
    for (px, c) in buf.make_mut_slice().iter_mut().zip(colors) {
        let v = if c == qrcode::Color::Dark { 0 } else { 255 };
        *px = Rgb8Pixel { r: v, g: v, b: v };
    }
    Image::from_rgb8(buf)
}
