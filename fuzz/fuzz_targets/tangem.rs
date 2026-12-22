//! A Tangem card's replies, made up: whatever the card on the reader
//! answers goes through the session's checks without a panic (TLV read
//! strictly, wallets, derivation, signatures, the card's key, a session's
//! replies decrypted, Tangem's server's answer), and what is shown of it
//! is printable and short.
#![no_main]
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use gallium_hw_tangem::card::{DEFAULT_ACCESS_CODE, Session, identify, inspect};
use gallium_hw_tangem::{crypto, tlv::Items};
use gallium_nfc::{Error, Link, Reply};
use libfuzzer_sys::fuzz_target;

/// Answers each APDU with the next reply in the input: a length byte,
/// that many bytes, then a byte naming the status word.
struct Script<'a>(&'a [u8]);

impl Link for Script<'_> {
    fn transmit(&mut self, _apdu: &[u8]) -> Result<Reply, Error> {
        let (&n, rest) = self.0.split_first().ok_or(Error::Removed)?;
        let (data, rest) = rest.split_at((n as usize).min(rest.len()));
        let (sw, rest) = match rest.split_first() {
            None => (0x9000, rest),
            Some((&b, r)) => (
                match b {
                    0 => 0x9000,
                    1 => 0x9789,
                    2 => 0x6982,
                    3 => 0x6AF1,
                    4 => 0x6AF2,
                    5 => 0x6A88,
                    b => 0x6A00 | b as u16,
                },
                r,
            ),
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
    if let Ok(i) = Items::read(rest) {
        for t in 0..=255u8 {
            if let Some(s) = i.text(t, 16) {
                shown(&s, 16);
            }
        }
    }
    let _ = crypto::open(&[7; 32], rest);
    // Tangem's answer about a card: whatever the server sends is read as
    // JSON and checked without a panic, and never passes for made-up
    // signatures of a made-up card.
    if let Ok(body) = std::str::from_utf8(rest) {
        let card = gallium_hw_tangem::card::CardInfo {
            raw_id: vec![0xCB, 0, 0, 0, 0, 0, 0, 1],
            id: "CB00000000000001".into(),
            firmware: "6.33r".into(),
            manufacturer: Some("TANGEM".into()),
            issuer: None,
            status: None,
            wallets: None,
            settings: None,
            public_key: None,
            raw_public_key: vec![4; 65],
            issuer_key: Some(PublicKey::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[2; 32]).unwrap(),
            )),
            access_code_set: None,
            passcode_set: None,
        };
        let held = gallium_hw_tangem::genuine::Held::of(&card);
        let status = [200, 404, 403, 500][(pick % 4) as usize];
        assert!(gallium_hw_tangem::genuine::check(&held, status, body).is_err());
    }
    if let Some(s) = identify(&mut Script(rest)) {
        shown(&s, 200);
    }
    if let Some(lines) = inspect(&mut Script(rest), &mut || Some(zeroize::Zeroizing::new("123456".into()))) {
        for l in lines {
            shown(&l, 200);
        }
    }
    let Ok(Some(mut s)) = Session::open(Script(rest)) else {
        return;
    };
    let Ok(c) = s.read(DEFAULT_ACCESS_CODE) else {
        return;
    };
    shown(&c.firmware, 16);
    assert!(c.id.len() <= 32);
    for t in [&c.manufacturer, &c.issuer].into_iter().flatten() {
        shown(t, 32);
    }
    let key = PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[1; 32]).unwrap());
    match pick % 4 {
        0 => {
            if let Ok(w) = s.wallets() {
                assert!(w.len() <= 255);
                for w in w {
                    shown(&w.curve, 16);
                }
            }
        }
        1 => {
            let _ = s.derive(0, &[0x8000_0054, 0x8000_0000, 0x8000_0000]);
        }
        2 => {
            // Two `Sign` commands' worth: only signatures that verify
            // come back.
            if let Ok(sigs) = s.sign(0, &[], &key, &[[1; 32]; 11]) {
                let secp = Secp256k1::verification_only();
                let m = bitcoin::secp256k1::Message::from_digest([1; 32]);
                assert!(sigs.iter().all(|g| secp.verify_ecdsa(&m, g, &key).is_ok()));
            }
        }
        _ => {
            let _ = s.attest();
        }
    }
});
