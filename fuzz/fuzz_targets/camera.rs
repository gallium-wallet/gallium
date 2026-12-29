//! A camera's pictures: raw ones of any layout and size, and JPEGs. What
//! comes out has a byte for each pixel; its modes, and its name. The codes
//! in a small picture.
#![no_main]
use gallium_camera::pixels::{self, Format, MAX_SIDE, Mode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<7>() else {
        return;
    };
    let two = |i: usize| u32::from(u16::from_le_bytes([head[i], head[i + 1]]));
    let format = match head[0] % 5 {
        0 => Format::Plane,
        1 => Format::GrayFirst,
        2 => Format::GraySecond,
        _ => Format::Jpeg,
    };
    if let Some((w, h, l)) = pixels::luma(format, two(1), two(3), two(5), rest) {
        assert!((1..=MAX_SIDE).contains(&w) && (1..=MAX_SIDE).contains(&h));
        assert_eq!(l.len(), w as usize * h as usize);
        if w.max(h) <= 256 {
            let f = gallium_camera::Frame { width: w, height: h, luma: l, seq: 0 };
            assert!(gallium_camera::reader::read(&f).len() <= 4);
        }
    }
    let mut modes: Vec<Mode> = rest
        .chunks_exact(10)
        .take(64)
        .map(|c| Mode {
            code: u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
            width: u32::from_le_bytes([c[4], c[5], c[6] & 1, 0]),
            height: u32::from_le_bytes([c[7], c[8], c[6] >> 7, 0]),
            fps: c[9].into(),
        })
        .collect();
    if head[0] & 0x80 != 0 {
        pixels::by_speed(&mut modes);
    }
    if let Some(m) = pixels::pick(&modes) {
        assert!(modes.contains(&m) && Format::from_code(m.code).is_some());
        assert!(m.width.max(m.height) <= MAX_SIDE);
    }
    let name = pixels::name(&String::from_utf8_lossy(rest));
    assert!(!name.is_empty() && name.chars().count() <= 64);
    assert!(!name.chars().any(char::is_control));
});
