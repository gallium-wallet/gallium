//! What a camera sends, turned into the grayscale picture a QR reader
//! needs, and which of its picture modes to ask for. No system calls: the
//! bytes and numbers come from the device and are not trusted.

use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

/// Largest side of a picture taken.
pub const MAX_SIDE: u32 = 4096;
/// The size asked for: enough for an animated code on a small screen, and
/// quickly read.
const WANTED: (u32, u32) = (1280, 720);
/// Pictures per second below which another mode is better: the codes change
/// four times a second.
const MIN_FPS: u32 = 15;

/// How a picture's bytes are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// The gray plane comes first, a byte per pixel (GREY, NV12, YU12, I420…).
    Plane,
    /// Two bytes per pixel, gray first (YUYV, YVYU, YUY2).
    GrayFirst,
    /// Two bytes per pixel, gray second (UYVY, VYUY).
    GraySecond,
    /// Each picture a JPEG (MJPG, JPEG).
    Jpeg,
}

impl Format {
    /// By the four-letter code, as Linux's kernel or Windows gives it.
    pub fn from_code(code: u32) -> Option<Format> {
        Some(match &code.to_le_bytes() {
            b"GREY" | b"NV12" | b"NV21" | b"YU12" | b"YV12" | b"422P" | b"I420" | b"IYUV" => {
                Format::Plane
            }
            b"YUYV" | b"YVYU" | b"YUY2" => Format::GrayFirst,
            b"UYVY" | b"VYUY" => Format::GraySecond,
            b"MJPG" | b"JPEG" => Format::Jpeg,
            _ => return None,
        })
    }

    /// Bytes per pixel in a row, for the raw ones.
    fn step(self) -> usize {
        match self {
            Format::Plane | Format::Jpeg => 1,
            Format::GrayFirst | Format::GraySecond => 2,
        }
    }
}

/// A picture mode a camera offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// The four-letter code of its format.
    pub code: u32,
    pub width: u32,
    pub height: u32,
    /// The most pictures per second (0: not said).
    pub fps: u32,
}

/// Puts the modes in the order [`pick`] should prefer them where they are
/// alike but for the speed (Windows lists each speed as a mode): the
/// fastest up to 30 pictures per second first, then the faster ones.
pub fn by_speed(modes: &mut [Mode]) {
    modes.sort_by_key(|m| {
        if m.fps <= 30 {
            (false, 30 - m.fps)
        } else {
            (true, m.fps)
        }
    });
}

/// The mode to read QR codes with: fast enough, near the wanted size
/// (rather larger than smaller), raw rather than JPEG.
pub fn pick(modes: &[Mode]) -> Option<Mode> {
    let wanted = u64::from(WANTED.0) * u64::from(WANTED.1);
    modes
        .iter()
        .filter(|m| m.width > 0 && m.height > 0 && m.width.max(m.height) <= MAX_SIDE)
        .filter_map(|m| {
            let format = Format::from_code(m.code)?;
            let pixels = u64::from(m.width) * u64::from(m.height);
            let far = if pixels < wanted {
                (wanted - pixels) * 3
            } else {
                pixels - wanted
            };
            let slow = m.fps != 0 && m.fps < MIN_FPS;
            Some(((slow, far, format == Format::Jpeg), *m))
        })
        .min_by_key(|(cost, _)| *cost)
        .map(|(_, m)| m)
}

/// The gray picture in `data`: its width, height and pixels row by row.
/// `stride`: bytes from one row to the next. None for what is cut short,
/// too large or not a picture.
pub fn luma(
    format: Format,
    width: u32,
    height: u32,
    stride: u32,
    data: &[u8],
) -> Option<(u32, u32, Vec<u8>)> {
    if format == Format::Jpeg {
        return jpeg(data);
    }
    if width == 0 || height == 0 || width.max(height) > MAX_SIDE {
        return None;
    }
    let (w, h, stride) = (width as usize, height as usize, stride as usize);
    let row = w.checked_mul(format.step())?;
    // Some drivers say nothing here for a picture without padding.
    let stride = if stride == 0 { row } else { stride };
    let used = stride.checked_mul(h - 1)?.checked_add(row)?;
    if stride < row || data.len() < used {
        return None;
    }
    let mut out = Vec::with_capacity(w * h);
    for line in data.chunks(stride).take(h) {
        let line = line.get(..row)?;
        match format {
            Format::GrayFirst => out.extend(line.iter().step_by(2)),
            Format::GraySecond => out.extend(line.iter().skip(1).step_by(2)),
            _ => out.extend_from_slice(line),
        }
    }
    Some((width, height, out))
}

fn jpeg(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let options = DecoderOptions::default()
        .set_max_width(MAX_SIDE as usize)
        .set_max_height(MAX_SIDE as usize)
        .jpeg_set_out_colorspace(ColorSpace::Luma);
    let mut d = JpegDecoder::new_with_options(ZCursor::new(data), options);
    let out = d.decode().ok()?;
    let (w, h) = d.output_dimensions()?;
    // Exactly one byte per pixel, or it is not gray.
    if w == 0 || h == 0 || w.checked_mul(h)? != out.len() {
        return None;
    }
    Some((u32::try_from(w).ok()?, u32::try_from(h).ok()?, out))
}

/// A name from the system for the screen: one line, "X: X" (as the kernel
/// names many USB cameras) said once.
pub fn name(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(64).collect();
    let clean = clean.trim();
    let name = match clean.split_once(": ") {
        // The kernel cuts the second one short.
        Some((a, b)) if !b.trim().is_empty() && a.starts_with(b.trim()) => a,
        _ => clean,
    };
    if name.is_empty() {
        "Camera".into()
    } else {
        name.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(code: &[u8; 4], width: u32, height: u32, fps: u32) -> Mode {
        Mode {
            code: u32::from_le_bytes(*code),
            width,
            height,
            fps,
        }
    }

    #[test]
    fn picks_a_mode_for_codes() {
        // A usual webcam: raw is slow at this size, JPEG is not.
        let webcam = [
            mode(b"YUYV", 640, 480, 30),
            mode(b"YUYV", 1280, 720, 10),
            mode(b"MJPG", 640, 480, 30),
            mode(b"MJPG", 1280, 720, 30),
            mode(b"MJPG", 1920, 1080, 30),
        ];
        assert_eq!(pick(&webcam), Some(webcam[3]));
        // As fast raw: no JPEG to unpack.
        let raw = [mode(b"MJPG", 1280, 720, 30), mode(b"NV12", 1280, 720, 30)];
        assert_eq!(pick(&raw), Some(raw[1]));
        // Rather larger than much smaller.
        let sizes = [mode(b"MJPG", 640, 480, 30), mode(b"MJPG", 1920, 1080, 30)];
        assert_eq!(pick(&sizes), Some(sizes[1]));
        // Slow is better than nothing; a speed not said is taken.
        assert!(pick(&[mode(b"YUYV", 1280, 720, 5)]).is_some());
        let unsaid = [mode(b"YUYV", 1280, 720, 5), mode(b"YUYV", 640, 480, 0)];
        assert_eq!(pick(&unsaid), Some(unsaid[1]));
        // Formats not known here, empty and huge pictures are not.
        assert_eq!(pick(&[mode(b"H264", 1280, 720, 30)]), None);
        assert_eq!(pick(&[mode(b"GREY", 0, 720, 30)]), None);
        assert_eq!(pick(&[mode(b"GREY", 9000, 720, 30)]), None);
        assert_eq!(pick(&[]), None);
    }

    /// As Windows lists them: each speed a mode of its own.
    #[test]
    fn picks_the_speed() {
        let mut modes = [
            mode(b"YUY2", 1280, 720, 15),
            mode(b"YUY2", 1280, 720, 60),
            mode(b"YUY2", 1280, 720, 30),
            mode(b"YUY2", 640, 480, 30),
            mode(b"MJPG", 1280, 720, 30),
        ];
        by_speed(&mut modes);
        assert_eq!(pick(&modes), Some(mode(b"YUY2", 1280, 720, 30)));
        let mut fast = [mode(b"NV12", 1280, 720, 120), mode(b"NV12", 1280, 720, 60)];
        by_speed(&mut fast);
        assert_eq!(pick(&fast), Some(mode(b"NV12", 1280, 720, 60)));
    }

    #[test]
    fn takes_the_gray_out() {
        // 2×2, rows padded to 6 bytes; the last row without its padding.
        let data = [1, 90, 2, 91, 0, 0, 3, 92, 4, 93];
        let gray = |f| luma(f, 2, 2, 6, &data).map(|(_, _, l)| l);
        assert_eq!(gray(Format::GrayFirst), Some(vec![1, 2, 3, 4]));
        assert_eq!(gray(Format::GraySecond), Some(vec![90, 91, 92, 93]));
        assert_eq!(gray(Format::Plane), Some(vec![1, 90, 3, 92]));
        // No row length said; what follows the gray plane is left alone.
        assert_eq!(
            luma(Format::Plane, 2, 2, 0, &[1, 2, 3, 4, 9, 9]),
            Some((2, 2, vec![1, 2, 3, 4]))
        );
        // Cut short, rows shorter than the picture, sizes out of range.
        assert_eq!(luma(Format::GrayFirst, 2, 2, 6, &data[..9]), None);
        assert_eq!(luma(Format::GrayFirst, 2, 2, 3, &data), None);
        assert_eq!(luma(Format::Plane, 0, 2, 2, &data), None);
        assert_eq!(luma(Format::Plane, 2, 0, 2, &data), None);
        assert_eq!(luma(Format::Plane, MAX_SIDE + 1, 1, 0, &[0; 5000]), None);
        assert_eq!(luma(Format::Plane, 2, 4096, u32::MAX, &data), None);
    }

    /// 16×16, light on the left and dark on the right, in color (4:2:0):
    /// as webcams send, also without the Huffman tables.
    const JPEG: &[u8] = include_bytes!("test.jpg");

    #[test]
    fn unpacks_a_jpeg() {
        let check = |data: &[u8]| {
            let (w, h, l) = luma(Format::Jpeg, 0, 0, 0, data).expect("jpeg");
            assert_eq!((w, h, l.len()), (16, 16, 256));
            for row in l.chunks(16) {
                assert!(row[1] > 180 && row[14] < 80, "{row:?}");
            }
        };
        check(JPEG);
        // Without the tables (DHT, all in segments of their own).
        let mut bare = JPEG[..2].to_vec();
        let mut at = 2;
        while JPEG[at + 1] != 0xda {
            let len = 2 + usize::from(u16::from_be_bytes([JPEG[at + 2], JPEG[at + 3]]));
            if JPEG[at + 1] != 0xc4 {
                bare.extend_from_slice(&JPEG[at..at + len]);
            }
            at += len;
        }
        bare.extend_from_slice(&JPEG[at..]);
        assert!(bare.len() < JPEG.len());
        check(&bare);
        assert_eq!(luma(Format::Jpeg, 16, 16, 0, &[]), None);
        assert_eq!(luma(Format::Jpeg, 16, 16, 0, &JPEG[..40]), None);
    }

    #[test]
    fn names_for_the_screen() {
        assert_eq!(name("USB2.0 camera: USB2.0 camera"), "USB2.0 camera");
        assert_eq!(name("Integrated Camera: Integrated C"), "Integrated Camera");
        assert_eq!(name("HD Webcam: rear"), "HD Webcam: rear");
        assert_eq!(name("Cam\n\u{1b}[1m"), "Cam[1m");
        assert_eq!(name("  "), "Camera");
    }
}
