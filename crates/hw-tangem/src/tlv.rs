//! The tag-length-value fields commands and replies are made of: a tag of
//! one byte, a length of one (`FF` and two more from 255 on), the value.

use zeroize::Zeroizing;

use crate::session::Error;

pub const CARD_ID: u8 = 0x01;
pub const STATUS: u8 = 0x02;
pub const CURVE: u8 = 0x05;
pub const SIGNING_METHOD: u8 = 0x07;
/// The security delay, in hundredths of a second.
pub const SECURITY_DELAY: u8 = 0x09;
pub const SETTINGS: u8 = 0x0A;
pub const UID: u8 = 0x0B;
/// Holds fields of its own: [`ISSUER_NAME`] among them.
pub const CARD_DATA: u8 = 0x0C;
/// SHA-256 of the access code.
pub const ACCESS_CODE: u8 = 0x10;
/// SHA-256 of the passcode.
pub const PASSCODE: u8 = 0x11;
pub const SESSION_KEY_A: u8 = 0x1A;
pub const SESSION_KEY_B: u8 = 0x1B;
/// What is left of a security delay, in hundredths of a second.
pub const PAUSE: u8 = 0x1C;
/// What a READ is to read.
pub const MODE: u8 = 0x23;
/// There if the card is not activated yet.
pub const NEEDS_ACTIVATION: u8 = 0x3A;
pub const HASHES: u8 = 0x50;
pub const HASH_SIZE: u8 = 0x51;
/// There if the passcode is the default one.
pub const PASSCODE_IS_DEFAULT: u8 = 0x59;
/// There if the access code is the default one.
pub const ACCESS_CODE_IS_DEFAULT: u8 = 0x5A;
pub const WALLET_KEY: u8 = 0x60;
pub const SIGNATURES: u8 = 0x61;
pub const WALLET_INDEX: u8 = 0x65;
pub const WALLETS_COUNT: u8 = 0x66;
/// One wallet of the list, with fields of its own.
pub const WALLET: u8 = 0x68;
pub const PATH: u8 = 0x6A;
pub const CHAIN_CODE: u8 = 0x6B;
pub const FIRMWARE: u8 = 0x80;
pub const ISSUER_NAME: u8 = 0x83;
pub const BACKUP_STATUS: u8 = 0xD0;
pub const BACKUP_COUNT: u8 = 0xD1;

/// A command's fields. They may hold a code's hash: wiped when dropped.
pub struct Body(Zeroizing<Vec<u8>>);

impl Body {
    /// Room for the longest command (ten hashes and both codes), so that
    /// growing leaves no copy of a code's hash behind.
    const ROOM: usize = 1024;

    pub fn new() -> Body {
        Body(Zeroizing::new(Vec::with_capacity(Self::ROOM)))
    }

    pub fn with(mut self, tag: u8, value: &[u8]) -> Body {
        let len = u16::try_from(value.len()).expect("our own fields are short");
        self.0.push(tag);
        if len < 0xFF {
            self.0.push(len as u8);
        } else {
            self.0.push(0xFF);
            self.0.extend_from_slice(&len.to_be_bytes());
        }
        self.0.extend_from_slice(value);
        self
    }

    /// The fields of `more` after these.
    pub fn and(mut self, more: &Body) -> Body {
        self.0.extend_from_slice(&more.0);
        self
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A reply's fields, in its order.
pub struct Fields<'a>(Vec<(u8, &'a [u8])>);

impl<'a> Fields<'a> {
    /// All of `data`: a field cut short, or none at all, is an error.
    pub fn parse(mut data: &'a [u8]) -> Result<Fields<'a>, Error> {
        const SHORT: Error = Error::BadReply("a field is cut short");
        if data.is_empty() {
            return Err(Error::BadReply("it is empty"));
        }
        let mut fields = Vec::new();
        while let Some((&tag, rest)) = data.split_first() {
            let (len, rest) = match rest {
                [0xFF, hi, lo, rest @ ..] => (u16::from_be_bytes([*hi, *lo]) as usize, rest),
                [0xFF, ..] | [] => return Err(SHORT),
                [len, rest @ ..] => (*len as usize, rest),
            };
            let (value, rest) = rest.split_at_checked(len).ok_or(SHORT)?;
            fields.push((tag, value));
            data = rest;
        }
        Ok(Fields(fields))
    }

    /// The first field with this tag, as the SDK takes it.
    pub fn get(&self, tag: u8) -> Option<&'a [u8]> {
        self.all(tag).next()
    }

    pub fn all(&self, tag: u8) -> impl Iterator<Item = &'a [u8]> {
        self.0.iter().filter(move |f| f.0 == tag).map(|f| f.1)
    }

    pub fn need(&self, tag: u8, missing: &'static str) -> Result<&'a [u8], Error> {
        self.get(tag).ok_or(Error::BadReply(missing))
    }

    /// Whether the field is there: its value says nothing.
    pub fn flag(&self, tag: u8) -> bool {
        self.get(tag).is_some()
    }

    /// A number of one, two or four bytes.
    pub fn number(&self, tag: u8) -> Result<Option<u32>, Error> {
        self.get(tag)
            .map(|v| match *v {
                [a] => Ok(a.into()),
                [a, b] => Ok(u16::from_be_bytes([a, b]).into()),
                [a, b, c, d] => Ok(u32::from_be_bytes([a, b, c, d])),
                _ => Err(Error::BadReply("a number of an odd size")),
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        let long = [7u8; 255];
        let b = Body::new()
            .with(MODE, &[1])
            .with(HASHES, &long)
            .with(CURVE, &long[..254])
            .and(&Body::new().with(MODE, &[2, 0]));
        assert_eq!(&b.bytes()[..7], &[0x23, 1, 1, 0x50, 0xFF, 0, 255]);
        let f = Fields::parse(b.bytes()).unwrap();
        assert_eq!(f.get(HASHES), Some(&long[..]));
        assert_eq!(f.get(CURVE).unwrap().len(), 254);
        assert_eq!(f.number(MODE).unwrap(), Some(1), "the first counts");
        assert_eq!(f.all(MODE).count(), 2);
        assert!(!f.flag(STATUS));
        assert!(f.need(STATUS, "no status").is_err());
    }

    #[test]
    fn malformed() {
        for bad in [
            &[][..],
            &[1],
            &[1, 2, 0],
            &[1, 0xFF],
            &[1, 0xFF, 0],
            &[1, 0xFF, 0, 1],
            &[1, 1, 0, 2],
        ] {
            assert!(Fields::parse(bad).is_err(), "{bad:?}");
        }
        let f = Fields::parse(&[1, 0, 2, 3, 0, 0, 0, 3, 4, 0x80, 0, 0, 1]).unwrap();
        assert_eq!(f.get(1), Some(&[][..]));
        assert!(f.number(1).is_err());
        assert!(f.number(2).is_err());
        assert_eq!(f.number(3).unwrap(), Some(0x8000_0001));
        assert_eq!(f.number(4).unwrap(), None);
    }
}
