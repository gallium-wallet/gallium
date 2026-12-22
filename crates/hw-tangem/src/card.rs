//! Tangem cards: selecting the applet and reading what the card is
//! (`READ`, INS `F2`), from Tangem's open-source SDK
//! (`tangem-sdk-android`: `Apdu`, `CommandApdu`, `ReadCommand`,
//! `TlvTag`, `StatusWord`). Commands carry TLV in an extended-length
//! APDU, as the SDK sends them.

use bitcoin::hashes::{Hash, sha256};
use gallium_nfc::Link;

use crate::tlv::{Items, Malformed, put};

/// The Tangem Wallet applet.
pub const AID: [u8; 8] = [0xA0, 0x00, 0x00, 0x08, 0x12, 0x01, 0x02, 0x08];

/// The access code a card has until its owner sets one.
pub const DEFAULT_ACCESS_CODE: &str = "000000";

const INS_READ: u8 = 0xF2;

// Tags (`TlvTag`).
const CARD_ID: u8 = 0x01;
const STATUS: u8 = 0x02;
const PIN: u8 = 0x10;
const MANUFACTURER_NAME: u8 = 0x20;
const INTERACTION_MODE: u8 = 0x23;
const FIRMWARE: u8 = 0x80;
const ISSUER_NAME: u8 = 0x83;
const WALLETS_COUNT: u8 = 0x66;

/// `ReadMode.Card`.
const READ_CARD: u8 = 0x01;

// Status words (`StatusWord`).
pub const SW_OK: u16 = 0x9000;
pub const SW_INVALID_PARAMS: u16 = 0x6A86;
pub const SW_NEED_ENCRYPTION: u16 = 0x6982;
pub const SW_INVALID_ACCESS_CODE: u16 = 0x6AF1;
pub const SW_NEED_PAUSE: u16 = 0x9789;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Link(#[from] gallium_nfc::Error),
    #[error("{0}")]
    Malformed(#[from] Malformed),
    #[error("the card answered {0:04X}")]
    Status(u16),
}

/// A command APDU as the SDK builds it: data with an extended length.
pub fn command(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![0x00, ins, p1, p2];
    if !data.is_empty() {
        assert!(data.len() <= 0xFFFF, "APDU data too long");
        a.push(0);
        a.extend_from_slice(&(data.len() as u16).to_be_bytes());
        a.extend_from_slice(data);
    }
    a
}

/// An access code as the card takes it: SHA-256 of the text.
pub fn access_code_hash(code: &str) -> [u8; 32] {
    sha256::Hash::hash(code.as_bytes()).to_byte_array()
}

/// What a card says about itself without its access code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// Read with the default access code.
    Card(CardInfo),
    /// Its owner set an access code (the card refused the default one).
    AccessCodeSet,
    /// The card wants an encrypted session even for this.
    NeedsEncryption,
    /// Another answer.
    Other(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardInfo {
    /// The card id, in hex as Tangem prints it.
    pub id: String,
    /// Firmware, as the card names it (`6.33`, `4.52r`).
    pub firmware: String,
    pub manufacturer: Option<String>,
    pub issuer: Option<String>,
    /// `Card.Status`: 0 not personalized, 1 empty, 2 loaded, 3 purged.
    pub status: Option<u32>,
    pub wallets: Option<u32>,
}

impl CardInfo {
    /// Major and minor of the firmware (the digits before any letter).
    pub fn version(&self) -> (u32, u32) {
        let digits: String = self
            .firmware
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let mut p = digits.split('.').map(|n| n.parse::<u32>().unwrap_or(0));
        (p.next().unwrap_or(0), p.next().unwrap_or(0))
    }
}

/// Selects the Tangem applet: false if this is not a Tangem card.
pub fn select(link: &mut dyn Link) -> Result<bool, Error> {
    let mut a = vec![0x00, 0xA4, 0x04, 0x00, AID.len() as u8];
    a.extend_from_slice(&AID);
    Ok(link.transmit(&a)?.ok())
}

/// `READ` (card) with the default access code: what the card is, or why
/// it will not say.
pub fn read(link: &mut dyn Link) -> Result<Read, Error> {
    let mut data = Vec::new();
    put(&mut data, PIN, &access_code_hash(DEFAULT_ACCESS_CODE));
    put(&mut data, INTERACTION_MODE, &[READ_CARD]);
    let r = link.transmit(&command(INS_READ, 0, 0, &data))?;
    match r.sw {
        SW_OK => {}
        SW_INVALID_ACCESS_CODE | SW_INVALID_PARAMS => return Ok(Read::AccessCodeSet),
        SW_NEED_ENCRYPTION => return Ok(Read::NeedsEncryption),
        sw => return Ok(Read::Other(sw)),
    }
    let items = Items::read(&r.data)?;
    let id: String = items
        .need(CARD_ID, "card id")?
        .iter()
        .take(16)
        .map(|b| format!("{b:02X}"))
        .collect();
    Ok(Read::Card(CardInfo {
        id,
        firmware: items.text(FIRMWARE, 16).ok_or(Malformed("firmware"))?,
        manufacturer: items.text(MANUFACTURER_NAME, 32),
        issuer: items.text(ISSUER_NAME, 32),
        status: items.uint(STATUS),
        wallets: items.uint(WALLETS_COUNT),
    }))
}

/// What a card is, if it is a Tangem card (diagnostics).
pub fn identify(link: &mut dyn Link) -> Option<String> {
    if !select(link).ok()? {
        return None;
    }
    Some(match read(link) {
        Ok(Read::Card(c)) => format!(
            "Tangem card {} (firmware {}{}{}), no access code set",
            c.id,
            c.firmware,
            c.issuer
                .map(|i| format!(", issuer {i}"))
                .unwrap_or_default(),
            c.wallets
                .map(|n| format!(", room for {n} wallet{}", if n == 1 { "" } else { "s" }))
                .unwrap_or_default(),
        ),
        Ok(Read::AccessCodeSet) => {
            "Tangem card with an access code (firmware not shown without it)".into()
        }
        Ok(Read::NeedsEncryption) => "Tangem card that asks for an encrypted session first".into(),
        Ok(Read::Other(sw)) => format!("Tangem card; READ answered {sw:04X}"),
        Err(e) => format!("Tangem card; READ failed: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apdus_as_the_sdk_sends_them() {
        assert_eq!(command(0xF2, 0, 0, &[1, 2]), [0, 0xF2, 0, 0, 0, 0, 2, 1, 2]);
        assert_eq!(command(0xFF, 0, 0, &[]), [0, 0xFF, 0, 0]);
        // SHA-256("000000").
        assert_eq!(access_code_hash("000000")[..4], [0x91, 0xb4, 0xd1, 0x42]);
    }

    #[test]
    fn versions() {
        let c = |f: &str| CardInfo {
            id: String::new(),
            firmware: f.into(),
            manufacturer: None,
            issuer: None,
            status: None,
            wallets: None,
        };
        assert_eq!(c("6.33").version(), (6, 33));
        assert_eq!(c("4.52r").version(), (4, 52));
        assert_eq!(c("8.59d SDK").version(), (8, 59));
        assert_eq!(c("x").version(), (0, 0));
    }
}
