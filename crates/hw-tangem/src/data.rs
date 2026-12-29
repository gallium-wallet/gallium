//! What a card says of itself and of its wallets.

use bitcoin::NetworkKind;
use bitcoin::bip32::{ChainCode, ChildNumber, Xpub};
use bitcoin::secp256k1::PublicKey;

use crate::session::Error;
use crate::tlv::{self, Fields};

/// The longest piece of a card's own text that is shown.
const TEXT: usize = 40;

/// Text as it may be shown: plain ASCII, at most `max` characters.
pub fn printable(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| match c {
            ' '..='~' => c,
            _ => '?',
        })
        .collect()
}

/// Text on the card, which may end in a zero byte.
fn text(bytes: &[u8]) -> Result<&str, Error> {
    let s = std::str::from_utf8(bytes).map_err(|_| Error::BadReply("text that is not UTF-8"))?;
    Ok(s.strip_suffix('\0').unwrap_or(s))
}

/// A firmware version, as "6.33r": the letters say what kind of card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firmware {
    /// Major, minor, patch.
    pub version: (u32, u32, u32),
    pub text: String,
}

impl Firmware {
    /// From here on a card says whether its passcode is the default one.
    const TELLS_PASSCODE: (u32, u32, u32) = (4, 1, 0);
    /// The same for the access code.
    const TELLS_ACCESS_CODE: (u32, u32, u32) = (4, 33, 0);
    /// The first that derives keys.
    const DERIVES: (u32, u32, u32) = (4, 39, 0);
    /// The first with several wallets, read as a list.
    pub const HAS_WALLET_LIST: (u32, u32, u32) = (4, 0, 0);

    fn parse(s: &str) -> Result<Firmware, Error> {
        const BAD: Error = Error::BadReply("its firmware version makes no sense");
        let end = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        let mut numbers = [0; 3];
        for (i, part) in s[..end].split('.').enumerate() {
            *numbers.get_mut(i).ok_or(BAD)? = part.parse().map_err(|_| BAD)?;
        }
        Ok(Firmware {
            version: numbers.into(),
            text: printable(s, TEXT),
        })
    }
}

/// The bits of a card's settings that are used or shown.
pub mod setting {
    pub const ACCESS_CODE_CAN_CHANGE: u32 = 0x10;
    pub const PASSCODE_CAN_CHANGE: u32 = 0x20;
    pub const NO_DEFAULT_ACCESS_CODE: u32 = 0x80;
    pub const UNENCRYPTED: u32 = 0x1000;
    pub const FAST_ENCRYPTION: u32 = 0x2000;
    pub const DERIVES: u32 = 0x20_0000;
    pub const BACKUP: u32 = 0x40_0000;
    pub const IMPORT: u32 = 0x80_0000;
    pub const NO_FILES: u32 = 0x400_0000;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backup {
    None,
    /// Other cards are linked, the backup is not finished.
    Linked,
    Active,
}

/// The card, as READ gives it.
#[derive(Debug, Clone)]
pub struct Card {
    pub id: Vec<u8>,
    pub firmware: Firmware,
    pub issuer: Option<String>,
    /// How many wallets there is room for.
    pub room: u8,
    settings: u32,
    /// The security delay, in hundredths of a second.
    pub delay: u32,
    /// Whether the owner set codes of their own; `None`: it does not say.
    pub access_code_set: Option<bool>,
    pub passcode_set: Option<bool>,
    /// Whether it signs a hash alone, not only with its issuer's consent.
    signs_hashes: bool,
    /// And with how many other cards.
    pub backup: Option<(Backup, u32)>,
}

impl Card {
    pub fn parse(data: &[u8]) -> Result<Card, Error> {
        let f = Fields::parse(data)?;
        // 0: not personalized. 3: its (only) wallet was deleted for good.
        match f.number(tlv::STATUS)? {
            Some(1 | 2) => {}
            Some(0) => return Err(Error::Unusable("the card was never set up by its maker")),
            Some(3) => return Err(Error::Unusable("the card's wallet was deleted for good")),
            _ => return Err(Error::BadReply("no known status")),
        }
        if f.flag(tlv::NEEDS_ACTIVATION) {
            return Err(Error::Unusable("the card is not activated yet"));
        }
        let id = f.need(tlv::CARD_ID, "no card id")?;
        if !(1..=32).contains(&id.len()) {
            return Err(Error::BadReply("a card id of an odd size"));
        }
        let firmware = Firmware::parse(text(f.need(tlv::FIRMWARE, "no firmware version")?)?)?;
        let issuer = match f.get(tlv::CARD_DATA) {
            Some(d) if !d.is_empty() => Fields::parse(d)?
                .get(tlv::ISSUER_NAME)
                .map(|i| Ok::<_, Error>(printable(text(i)?, TEXT)))
                .transpose()?,
            _ => None,
        };
        let room = f.number(tlv::WALLETS_COUNT)?.unwrap_or(1);
        // One method by its number, or (high bit set) a bit for each.
        // Signing a bare hash is number 0.
        let signs_hashes = f
            .number(tlv::SIGNING_METHOD)?
            .is_none_or(|m| if m & 0x80 == 0 { m == 0 } else { m & 1 != 0 });
        let backup = f.number(tlv::BACKUP_STATUS)?.and_then(|s| {
            Some(match s {
                0 => Backup::None,
                1 => Backup::Linked,
                2 => Backup::Active,
                _ => return None,
            })
        });
        let since = |v, default| (firmware.version >= v).then(|| !f.flag(default));
        Ok(Card {
            id: id.to_vec(),
            issuer,
            room: u8::try_from(room).map_err(|_| Error::BadReply("room for too many wallets"))?,
            settings: f
                .number(tlv::SETTINGS)?
                .ok_or(Error::BadReply("no settings"))?,
            delay: f.number(tlv::SECURITY_DELAY)?.unwrap_or(0),
            access_code_set: since(Firmware::TELLS_ACCESS_CODE, tlv::ACCESS_CODE_IS_DEFAULT),
            passcode_set: since(Firmware::TELLS_PASSCODE, tlv::PASSCODE_IS_DEFAULT),
            signs_hashes,
            backup: match backup {
                Some(b) => Some((b, f.number(tlv::BACKUP_COUNT)?.unwrap_or(0))),
                None => None,
            },
            firmware,
        })
    }

    pub fn has(&self, setting: u32) -> bool {
        self.settings & setting != 0
    }

    /// Whether it can be a wallet here: derive keys and sign hashes.
    pub fn usable(&self) -> Result<(), Error> {
        if self.firmware.version < Firmware::DERIVES {
            return Err(Error::OldFirmware(self.firmware.text.clone()));
        }
        if !self.has(setting::DERIVES) {
            return Err(Error::Unusable(
                "this Tangem card was made without deriving keys (BIP32): it cannot be used here",
            ));
        }
        if !self.signs_hashes {
            return Err(Error::Unusable(
                "this Tangem card signs only what its issuer agrees to: it cannot be used here",
            ));
        }
        Ok(())
    }
}

/// A key the card gave, with its chain code: what BIP32 derives from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    pub key: PublicKey,
    pub chain_code: ChainCode,
}

impl Node {
    /// As the master key.
    pub fn master(&self) -> Xpub {
        Xpub {
            network: NetworkKind::Main,
            depth: 0,
            parent_fingerprint: Default::default(),
            child_number: ChildNumber::Normal { index: 0 },
            public_key: self.key,
            chain_code: self.chain_code,
        }
    }
}

/// A wallet on the card: one key and what is derived from it.
#[derive(Debug, Clone)]
pub struct Wallet {
    pub index: u8,
    /// Its curve's name, as shown.
    pub curve: String,
    pub imported: bool,
    pub backed_up: bool,
    /// On secp256k1 with a chain code: its master key.
    pub master: Option<Node>,
}

/// The curve Bitcoin uses, by the card's name for it.
const SECP256K1: &str = "secp256k1";

impl Wallet {
    /// `None`: an empty place, or one whose wallet was deleted.
    pub fn parse(f: &Fields) -> Result<Option<Wallet>, Error> {
        let status = f
            .number(tlv::STATUS)?
            .ok_or(Error::BadReply("a wallet without a status"))?;
        let (imported, backed_up) = match status {
            0x02 => (false, false),
            0x82 => (false, true),
            0x42 => (true, false),
            0xC2 => (true, true),
            _ => return Ok(None),
        };
        let index = f
            .number(tlv::WALLET_INDEX)?
            .and_then(|i| u8::try_from(i).ok())
            .ok_or(Error::BadReply("a wallet without its place"))?;
        let curve = text(f.need(tlv::CURVE, "a wallet without its curve")?)?;
        let key = f.need(tlv::WALLET_KEY, "a wallet without its key")?;
        let master = match f.get(tlv::CHAIN_CODE) {
            Some(chain_code) if curve == SECP256K1 => Some(Node {
                // Compressed or not.
                key: PublicKey::from_slice(key)
                    .map_err(|_| Error::BadReply("a key that is not on its curve"))?,
                chain_code: <[u8; 32]>::try_from(chain_code)
                    .map_err(|_| Error::BadReply("a chain code of an odd size"))?
                    .into(),
            }),
            _ => None,
        };
        Ok(Some(Wallet {
            index,
            curve: printable(curve, TEXT),
            imported,
            backed_up,
            master,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::Body;

    #[test]
    fn versions() {
        let v = |s| Firmware::parse(s).map(|f| f.version);
        assert_eq!(v("6.33r").unwrap(), (6, 33, 0));
        assert_eq!(v("4.39.2d SDK").unwrap(), (4, 39, 2));
        assert_eq!(v("7").unwrap(), (7, 0, 0));
        assert!((4, 52, 0) >= Firmware::DERIVES && (4, 9, 0) < Firmware::DERIVES);
        for bad in ["", "r", ".", "6.", "1.2.3.4", "99999999999.1"] {
            assert!(v(bad).is_err(), "{bad}");
        }
        assert_eq!(text(b"6.33r\0").unwrap(), "6.33r");
        assert!(text(&[0xFF]).is_err());
    }

    fn card() -> Body {
        Body::new()
            .with(tlv::CARD_ID, &[0xAA; 8])
            .with(tlv::FIRMWARE, b"6.33r\0")
            .with(tlv::SETTINGS, &[0, 0x20, 0, 0])
    }

    #[test]
    fn cards() {
        let read = |more: Body| Card::parse(card().and(&more).bytes());
        let loaded = || Body::new().with(tlv::STATUS, &[2]);
        let c = read(loaded()).unwrap();
        c.usable().unwrap();
        assert_eq!((c.room, c.delay), (1, 0));
        assert_eq!(
            (c.access_code_set, c.passcode_set),
            (Some(true), Some(true))
        );
        // Being there is what counts, not the value.
        let c = read(loaded().with(tlv::ACCESS_CODE_IS_DEFAULT, &[0])).unwrap();
        assert_eq!(c.access_code_set, Some(false));
        for (status, ok) in [(0, false), (1, true), (2, true), (3, false), (9, false)] {
            assert_eq!(read(Body::new().with(tlv::STATUS, &[status])).is_ok(), ok);
        }
        assert!(read(loaded().with(tlv::NEEDS_ACTIVATION, &[1])).is_err());
        assert!(read(loaded().with(tlv::WALLETS_COUNT, &[1, 0])).is_err());
        assert!(read(loaded().with(tlv::CARD_DATA, &[1, 9])).is_err());
        for (method, ok) in [(0, true), (1, false), (0x81, true), (0x82, false)] {
            let c = read(loaded().with(tlv::SIGNING_METHOD, &[method])).unwrap();
            assert_eq!(c.usable().is_ok(), ok, "{method}");
        }
    }

    /// A settings field of two bytes is a plain number: its high bit does
    /// not turn on the settings above.
    #[test]
    fn short_settings() {
        let c = Body::new()
            .with(tlv::STATUS, &[1])
            .with(tlv::CARD_ID, &[1])
            .with(tlv::FIRMWARE, b"4.39r")
            .with(tlv::SETTINGS, &[0x80, 0]);
        assert!(!Card::parse(c.bytes()).unwrap().has(setting::DERIVES));
    }

    #[test]
    fn shown_text() {
        assert_eq!(printable("Tangem\u{202e}\n\u{1b}[31m", 40), "Tangem???[31m");
        assert_eq!(printable(&"x".repeat(500), 40).len(), 40);
    }
}
