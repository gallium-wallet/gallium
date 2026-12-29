//! A Coinkite card's replies (SATSCARD, TAPSIGNER), made up: whatever the
//! card on the reader answers goes through the session's checks without
//! a panic, and what is shown of it is printable and short.
#![no_main]
use gallium_hw_cktap::card::{Product, Session, Slot};
use gallium_nfc::{Error, Link, Reply};
use libfuzzer_sys::fuzz_target;

/// Answers each APDU with the next reply in the input: a length byte,
/// that many bytes, then the status word's low byte (0: 9000).
struct Script<'a>(&'a [u8]);

impl Link for Script<'_> {
    fn transmit(&mut self, _apdu: &[u8]) -> Result<Reply, Error> {
        let (&n, rest) = self.0.split_first().ok_or(Error::Removed)?;
        let (data, rest) = rest.split_at((n as usize).min(rest.len()));
        let (sw, rest) = match rest.split_first() {
            None | Some((0, _)) => (0x9000, rest.get(1..).unwrap_or_default()),
            Some((&b, r)) => (0x6A00 | b as u16, r),
        };
        self.0 = rest;
        Ok(Reply {
            data: data.to_vec(),
            sw,
        })
    }
}

fn shown(s: &str, max: usize) {
    assert!(s.chars().count() <= max, "too long: {s:?}");
    assert!(!s.chars().any(char::is_control), "control character: {s:?}");
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let Ok(Some(mut s)) = Session::open(Script(rest)) else {
        return;
    };
    let st = s.status().clone();
    shown(&st.version, 16);
    if let Some(a) = &st.addr {
        shown(a, 90);
    }
    assert_eq!(st.ident().len(), 23);
    let code = b"123456";
    let root = Session::<Script>::factory_root();
    match (st.product, pick % 6) {
        (Product::Satscard, 0) => {
            if let Ok(k) = s.read_slot() {
                let _ = s.check_derivation(&k);
                let _ = s.check_certs(Some(&k), &[root]);
                let _ = s.unseal(code, &k);
            }
        }
        (Product::Satscard, 1) => {
            for slot in 0..3 {
                match s.dump(slot, if slot == 1 { Some(code) } else { None }) {
                    Ok(Slot::Sealed { addr: Some(a) }) | Ok(Slot::Unsealed { addr: a, .. }) => {
                        shown(&a, 90)
                    }
                    _ => {}
                }
            }
        }
        (_, 2) => {
            let _ = s.check_certs(None, &[root]);
        }
        (_, 3) => {
            let _ = s.derive(code, &[0x8000_0054, 0x8000_0000, 0x8000_0000]);
            let _ = s.xpub(code, pick & 0x80 != 0);
        }
        (_, 4) => {
            let _ = s.sign(code, &[0, 1], &[7; 32]);
        }
        _ => {
            let _ = s.wait();
            let _ = s.refresh();
        }
    }
    if let Err(e) = s.refresh() {
        shown(&e.to_string(), 200);
    }
});
