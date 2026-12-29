//! Reads QR codes in a picture, where the system has no reader of its own
//! (macOS has: Vision): ZXing's reader in Rust (`rxing`), on the picture as
//! it is, then sharpened. A webcam rarely gets a small screen held close
//! in focus.

use std::panic::{AssertUnwindSafe, catch_unwind};

use rxing::common::HybridBinarizer;
use rxing::multi::MultipleBarcodeReader;
use rxing::qrcode::cpp_port::QrReader;
use rxing::{BarcodeFormat, BinaryBitmap, DecodeHints, Luma8Source};

use crate::Frame;

/// Most codes taken from one picture.
const MAX_CODES: usize = 4;
/// Sharpened by the difference to the mean of a square this many pixels to
/// each side: for codes of middle, large and small size in the picture.
const SHARPEN: [usize; 3] = [4, 8, 2];
/// How strongly.
const GAIN: i32 = 4;

/// The texts of the QR codes in `f`; none if it is not a whole picture.
pub fn read(f: &Frame) -> Vec<String> {
    let (w, h) = (f.width as usize, f.height as usize);
    let Some(luma) = w.checked_mul(h).and_then(|n| f.luma.get(..n)) else {
        return Vec::new();
    };
    // Smaller than any code, or more than the sums below can hold.
    if w.min(h) < 21 || w.max(h) > 4096 {
        return Vec::new();
    }
    let codes = find(luma, w, h);
    if !codes.is_empty() {
        return codes;
    }
    let sums = Sums::new(luma, w, h);
    SHARPEN
        .iter()
        .map(|&r| find(&sums.sharpened(luma, r), w, h))
        .find(|c| !c.is_empty())
        .unwrap_or_default()
}

fn find(luma: &[u8], w: usize, h: usize) -> Vec<String> {
    // A picture that trips the reader is one without a code.
    catch_unwind(AssertUnwindSafe(|| {
        let source = Luma8Source::new(luma.to_vec(), w as u32, h as u32).ok()?;
        let mut picture = BinaryBitmap::new(HybridBinarizer::new(source));
        let hints = DecodeHints {
            TryHarder: Some(true),
            PossibleFormats: Some([BarcodeFormat::QR_CODE].into_iter().collect()),
            ..DecodeHints::default()
        };
        let found = QrReader
            .decode_multiple_with_hints(&mut picture, &hints)
            .ok()?;
        let texts = found.iter().take(MAX_CODES);
        Some(texts.map(|r| r.getText().to_string()).collect())
    }))
    .ok()
    .flatten()
    .unwrap_or_default()
}

/// For each point, the sum of everything above and left of it: the mean of
/// any rectangle in four steps.
struct Sums {
    sums: Vec<u32>,
    w: usize,
    h: usize,
}

impl Sums {
    fn new(luma: &[u8], w: usize, h: usize) -> Sums {
        let across = w + 1;
        let mut sums = vec![0u32; across * (h + 1)];
        for (y, line) in luma.chunks_exact(w).enumerate() {
            let mut row = 0;
            for (x, &v) in line.iter().enumerate() {
                row += u32::from(v);
                sums[(y + 1) * across + x + 1] = sums[y * across + x + 1] + row;
            }
        }
        Sums { sums, w, h }
    }

    fn sharpened(&self, luma: &[u8], r: usize) -> Vec<u8> {
        let across = self.w + 1;
        let mut out = Vec::with_capacity(luma.len());
        for (y, line) in luma.chunks_exact(self.w).enumerate() {
            let (top, bottom) = (y.saturating_sub(r), (y + r + 1).min(self.h));
            let above = &self.sums[top * across..][..across];
            let below = &self.sums[bottom * across..][..across];
            for (x, &v) in line.iter().enumerate() {
                let (left, right) = (x.saturating_sub(r), (x + r + 1).min(self.w));
                let sum = (below[right] - below[left]) - (above[right] - above[left]);
                let mean = sum / ((bottom - top) * (right - left)) as u32;
                let v = i32::from(v);
                out.push((v + GAIN * (v - mean as i32)).clamp(0, 255) as u8);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part() -> String {
        format!(
            "UR:CRYPTO-ACCOUNT/17-46/{}",
            "LPBSCSFGAEBYENFDDKAEMEPTAOLJLRVY".repeat(5)
        )
    }

    /// `text` as on Passport's screen (dark frame, narrow light border),
    /// turned a little, `scale` pixels per module, softened three times by
    /// the mean of `soft` pixels to each side.
    fn picture(text: &str, scale: f32, soft: usize) -> Frame {
        let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L).unwrap();
        let (n, dark) = (code.width(), code.to_colors());
        let size = n as f32;
        let (w, h) = (1280usize, 720usize);
        let (sin, cos) = 0.1f32.sin_cos();
        let mut luma: Vec<u8> = (0..w * h)
            .map(|i| {
                let (dx, dy) = ((i % w) as f32 - 600.0, (i / w) as f32 - 350.0);
                let u = (dx * cos + dy * sin) / scale + size / 2.0;
                let v = (dy * cos - dx * sin) / scale + size / 2.0;
                let inside =
                    |edge: f32| u >= -edge && v >= -edge && u < size + edge && v < size + edge;
                if inside(0.0) {
                    let at = v as usize * n + u as usize;
                    if dark[at] == qrcode::Color::Dark {
                        60
                    } else {
                        190
                    }
                } else if inside(2.0) {
                    190
                } else if inside(10.0) {
                    35
                } else {
                    110
                }
            })
            .collect();
        for _ in 0..3 * usize::from(soft > 0) {
            let s = Sums::new(&luma, w, h);
            let mean = |x: usize, y: usize| {
                let (l, r) = (x.saturating_sub(soft), (x + soft + 1).min(w));
                let (t, b) = (y.saturating_sub(soft), (y + soft + 1).min(h));
                let at = |x: usize, y: usize| s.sums[y * (w + 1) + x];
                let sum = (at(r, b) - at(l, b)) - (at(r, t) - at(l, t));
                (sum / ((b - t) * (r - l)) as u32) as u8
            };
            luma = (0..w * h).map(|i| mean(i % w, i / w)).collect();
        }
        Frame {
            width: w as u32,
            height: h as u32,
            luma,
            seq: 1,
        }
    }

    #[test]
    fn reads_sharp_and_soft_codes() {
        let text = part();
        for (scale, soft) in [(3.0, 0), (4.0, 0), (10.0, 0), (6.0, 1), (6.0, 2), (9.0, 3)] {
            let got = read(&picture(&text, scale, soft));
            assert_eq!(got, vec![text.clone()], "{scale} {soft}");
        }
    }

    #[test]
    fn what_is_no_picture_has_no_code() {
        let mut f = picture(&part(), 6.0, 0);
        f.luma.truncate(9);
        assert!(read(&f).is_empty());
        for (width, height) in [(0, 0), (1, 9), (u32::MAX, u32::MAX)] {
            let luma = vec![0; 9];
            #[rustfmt::skip]
            let f = Frame { width, height, luma, seq: 1 };
            assert!(read(&f).is_empty());
        }
        let blank = Frame {
            width: 640,
            height: 480,
            luma: vec![128; 640 * 480],
            seq: 1,
        };
        assert!(read(&blank).is_empty());
    }
}
