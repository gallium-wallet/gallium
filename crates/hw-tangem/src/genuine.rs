//! Is a Tangem card genuine? Its own key is certified by its issuer's
//! key, and the issuer's key by Tangem's manufacturer key; Tangem's
//! server hands out both signatures (the app fetches them: see
//! `gallium_pipe::TANGEM_HOST`), as in Tangem's SDK
//! (`tangem-sdk-android`: `OnlineAttestationVerifier`,
//! `ManufacturerPublicKey`, `ManufacturerPublicKeyProvider`,
//! `CardVerificationInfoResponse`, the demo's `DemoTangemApiService`).
//!
//! The app fetches the reply; the signer reads it here and checks both
//! signatures against the key below, so the server (or anyone between)
//! cannot vouch for a card on its own. Together with `AttestCardKey` (the
//! card signs a fresh challenge with that key) it shows the card was made
//! by Tangem and holds its key.

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, ecdsa::Signature};

use crate::card::CardInfo;

/// Tangem's manufacturer key ("TANGEM"), as in Tangem's SDK
/// (`ManufacturerPublicKey.Tangem`).
pub const TANGEM_KEY: &str = "02630EC6371DA464986F51346B64E6A9711C530B1DD5FC3A145414373C231F7862";

/// Longest reply read (two signatures in JSON take about 300 bytes).
pub const MAX_REPLY: usize = 4096;

/// What the check needs of a card, as read (and its key proven) on the
/// reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// As Tangem prints it (hex, upper case).
    pub card_id: String,
    /// The card's key, exactly as the card sent it.
    pub public_key: Vec<u8>,
    pub issuer_key: Option<PublicKey>,
    pub manufacturer: Option<String>,
    pub firmware: String,
    version: (u32, u32),
}

impl Held {
    pub fn of(c: &CardInfo) -> Held {
        Held {
            card_id: c.id.clone(),
            public_key: c.raw_public_key.clone(),
            issuer_key: c.issuer_key,
            manufacturer: c.manufacturer.clone(),
            firmware: c.firmware.clone(),
            version: c.version(),
        }
    }

    /// The card's key as the server takes it (hex, upper case).
    pub fn public_key_hex(&self) -> String {
        self.public_key.iter().map(|b| format!("{b:02X}")).collect()
    }
}

#[derive(serde::Deserialize)]
struct Reply {
    manufacturer_signature: Option<String>,
    issuer_signature: Option<String>,
}

fn signature(hex: Option<&str>, what: &str) -> Result<Signature, String> {
    let bytes = hex
        .and_then(|h| Vec::<u8>::from_hex(h).ok())
        .ok_or(format!("Tangem's server sent no {what}"))?;
    let mut s = Signature::from_compact(&bytes)
        .map_err(|_| format!("Tangem's server sent a malformed {what}"))?;
    s.normalize_s();
    Ok(s)
}

/// Checks Tangem's reply (HTTP status and body) for card `h`.
pub fn check(h: &Held, status: u16, body: &str) -> Result<(), String> {
    let key = PublicKey::from_slice(&Vec::<u8>::from_hex(TANGEM_KEY).expect("hex"))
        .expect("Tangem's key");
    check_with(h, status, body, &key)
}

fn check_with(h: &Held, status: u16, body: &str, tangem: &PublicKey) -> Result<(), String> {
    match status {
        403 | 404 => return Err("Tangem's server does not know this card".into()),
        200..=299 if body.trim().is_empty() => {
            return Err("Tangem's server does not know this card".into());
        }
        200..=299 => {}
        s => return Err(format!("Tangem's server answered {s}: try again later")),
    }
    if body.len() > MAX_REPLY {
        return Err("Tangem's server sent too much".into());
    }
    let r: Reply = serde_json::from_str(body)
        .map_err(|_| "Tangem's server sent something else than its signatures".to_string())?;
    let by_tangem = signature(
        r.manufacturer_signature.as_deref(),
        "manufacturer signature",
    )?;
    let by_issuer = signature(r.issuer_signature.as_deref(), "issuer signature")?;
    // From firmware 6.21 the card names its maker (`ManufacturerPublicKeyProvider`).
    if h.version >= (6, 21) && h.manufacturer.as_deref() != Some("TANGEM") {
        return Err(format!(
            "the card names its maker {:?}: Gallium knows only Tangem's key",
            h.manufacturer.as_deref().unwrap_or("")
        ));
    }
    let issuer = h
        .issuer_key
        .ok_or("the card did not name its issuer's key")?;
    let secp = Secp256k1::verification_only();
    let digest = |m: &[u8]| Message::from_digest(sha256::Hash::hash(m).to_byte_array());
    secp.verify_ecdsa(&digest(&issuer.serialize()), &by_tangem, tangem)
        .map_err(|_| "Tangem's key did not sign this card's issuer: not genuine".to_string())?;
    secp.verify_ecdsa(&digest(&h.public_key), &by_issuer, &issuer)
        .map_err(|_| "the issuer did not sign this card's key: not genuine".to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sign(sk: &SecretKey, m: &[u8]) -> String {
        let d = Message::from_digest(sha256::Hash::hash(m).to_byte_array());
        hex(&Secp256k1::new().sign_ecdsa(&d, sk).serialize_compact())
    }

    #[test]
    fn tangem_key_parses() {
        let key = Vec::<u8>::from_hex(TANGEM_KEY).unwrap();
        assert!(PublicKey::from_slice(&key).is_ok());
    }

    #[test]
    fn chain_of_signatures() {
        let secp = Secp256k1::new();
        let maker = SecretKey::from_slice(&[1; 32]).unwrap();
        let issuer = SecretKey::from_slice(&[2; 32]).unwrap();
        let card = SecretKey::from_slice(&[3; 32]).unwrap();
        let card_key = PublicKey::from_secret_key(&secp, &card).serialize_uncompressed();
        let issuer_key = PublicKey::from_secret_key(&secp, &issuer);
        let held = Held {
            card_id: "CB00000000000001".into(),
            public_key: card_key.to_vec(),
            issuer_key: Some(issuer_key),
            manufacturer: Some("TANGEM".into()),
            firmware: "6.33r".into(),
            version: (6, 33),
        };
        let tangem = PublicKey::from_secret_key(&secp, &maker);
        let body = |m: &str, i: &str| {
            format!(r#"{{"manufacturer_signature":"{m}","issuer_signature":"{i}","other":1}}"#)
        };
        let ms = sign(&maker, &issuer_key.serialize());
        let is = sign(&issuer, &card_key);
        assert_eq!(check_with(&held, 200, &body(&ms, &is), &tangem), Ok(()));
        // Upper-case hex is fine too.
        assert_eq!(
            check_with(&held, 200, &body(&ms.to_uppercase(), &is), &tangem),
            Ok(())
        );
        // Another maker, issuer or card; signatures swapped; Tangem's real
        // key for made-up signatures.
        let other = SecretKey::from_slice(&[4; 32]).unwrap();
        for (m, i) in [
            (sign(&other, &issuer_key.serialize()), is.clone()),
            (ms.clone(), sign(&other, &card_key)),
            (is.clone(), ms.clone()),
        ] {
            assert!(check_with(&held, 200, &body(&m, &i), &tangem).is_err());
        }
        assert!(check(&held, 200, &body(&ms, &is)).is_err());
        // The card's key sent compressed is another message.
        let mut compressed = held.clone();
        compressed.public_key = PublicKey::from_secret_key(&secp, &card)
            .serialize()
            .to_vec();
        assert!(check_with(&compressed, 200, &body(&ms, &is), &tangem).is_err());
        // What the server may answer instead.
        for (status, b) in [
            (
                404,
                r#"{"statusCode":404,"message":"Card not found"}"#.to_string(),
            ),
            (403, String::new()),
            (200, " ".into()),
            (500, body(&ms, &is)),
            (200, "not json".into()),
            (200, r#"{"issuer_signature":"00"}"#.into()),
            (200, body("zz", &is)),
            (200, body(&ms[..126], &is)),
            (200, format!("{}{}", body(&ms, &is), " ".repeat(MAX_REPLY))),
        ] {
            assert!(
                check_with(&held, status, &b, &tangem).is_err(),
                "{status} {b}"
            );
        }
        // A maker other than Tangem, from 6.21; before, always Tangem's key.
        let mut smart = held.clone();
        smart.manufacturer = Some("SMART CASH".into());
        assert!(check_with(&smart, 200, &body(&ms, &is), &tangem).is_err());
        smart.version = (4, 52);
        assert_eq!(check_with(&smart, 200, &body(&ms, &is), &tangem), Ok(()));
        let mut no_issuer = held;
        no_issuer.issuer_key = None;
        assert!(check_with(&no_issuer, 200, &body(&ms, &is), &tangem).is_err());
    }
}
