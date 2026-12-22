//! A Tangem card's replies, made up: TLV read strictly, what is shown of
//! the card printable and short.
#![no_main]
use gallium_hw_tangem::card::{Read, identify, read};
use gallium_hw_tangem::tlv::Items;
use gallium_nfc::{Error, Link, Reply};
use libfuzzer_sys::fuzz_target;

/// Answers with the input: status word from its first two bytes, the
/// rest as data.
struct Once<'a>(&'a [u8]);

impl Link for Once<'_> {
    fn transmit(&mut self, _apdu: &[u8]) -> Result<Reply, Error> {
        let [a, b, data @ ..] = self.0 else {
            return Err(Error::Removed);
        };
        Ok(Reply {
            data: data.to_vec(),
            // Mostly success, so the TLV gets read.
            sw: if *a < 0xC0 { 0x9000 } else { u16::from_be_bytes([*a, *b]) },
        })
    }
}

fn shown(s: &str, max: usize) {
    assert!(s.chars().count() <= max, "too long: {s:?}");
    assert!(!s.chars().any(char::is_control), "control character: {s:?}");
}

fuzz_target!(|data: &[u8]| {
    if let Ok(i) = Items::read(data) {
        for t in 0..=255u8 {
            if let Some(s) = i.text(t, 16) {
                shown(&s, 16);
            }
        }
    }
    if let Ok(Read::Card(c)) = read(&mut Once(data)) {
        shown(&c.firmware, 16);
        assert!(c.id.len() <= 32);
        for s in [&c.manufacturer, &c.issuer].into_iter().flatten() {
            shown(s, 32);
        }
        let _ = c.version();
    }
    if let Some(s) = identify(&mut Once(data)) {
        shown(&s, 200);
    }
});
