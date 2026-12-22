//! Tangem's TLV: a one-byte tag, a length (one byte, or `FF` and two
//! bytes big-endian), the value. Read whole and strictly: every item must
//! fit and the reply is bounded. A tag may repeat (one `CardWallet` per
//! wallet): [`Items::get`] takes its first item, [`Items::all`] each.

use zeroize::Zeroize;

/// Longest reply read (an extended APDU).
pub const MAX_REPLY: usize = 65_536;
/// Most items in one reply.
const MAX_ITEMS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the card's reply is malformed ({0})")]
pub struct Malformed(pub &'static str);

/// Writes `tag`, `value` (an empty value as length 0).
pub fn put(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    match value.len() {
        n @ 0..=0xFE => out.push(n as u8),
        n => {
            assert!(n <= 0xFFFF, "TLV value too long");
            out.push(0xFF);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(value);
}

/// A reply's items, by tag. Values may hold keys: wiped when dropped.
pub struct Items(Vec<(u8, Vec<u8>)>);

impl Drop for Items {
    fn drop(&mut self) {
        for (_, v) in &mut self.0 {
            v.zeroize();
        }
    }
}

impl std::fmt::Debug for Items {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(t, v)| (t, v.len())))
            .finish()
    }
}

impl Items {
    pub fn read(data: &[u8]) -> Result<Items, Malformed> {
        if data.len() > MAX_REPLY {
            return Err(Malformed("too long"));
        }
        let mut items: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut rest = data;
        while let [tag, len, after @ ..] = rest {
            let (n, after) = if *len == 0xFF {
                match after {
                    [h, l, a @ ..] => (u16::from_be_bytes([*h, *l]) as usize, a),
                    _ => return Err(Malformed("a cut length")),
                }
            } else {
                (*len as usize, after)
            };
            if after.len() < n {
                return Err(Malformed("a cut value"));
            }
            if items.len() == MAX_ITEMS {
                return Err(Malformed("too many items"));
            }
            items.push((*tag, after[..n].to_vec()));
            rest = &after[n..];
        }
        if !rest.is_empty() {
            return Err(Malformed("a cut item"));
        }
        Ok(Items(items))
    }

    pub fn get(&self, tag: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| v.as_slice())
    }

    /// Every item with `tag`, in order.
    pub fn all(&self, tag: u8) -> impl Iterator<Item = &[u8]> {
        self.0
            .iter()
            .filter(move |(t, _)| *t == tag)
            .map(|(_, v)| v.as_slice())
    }

    pub fn need(&self, tag: u8, what: &'static str) -> Result<&[u8], Malformed> {
        self.get(tag).ok_or(Malformed(what))
    }

    /// Text as shown: printable ASCII, at most `max` characters, a
    /// trailing NUL dropped.
    pub fn text(&self, tag: u8, max: usize) -> Option<String> {
        let v = self.get(tag)?;
        Some(
            String::from_utf8_lossy(v)
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(max)
                .collect(),
        )
    }

    /// An unsigned big-endian number of 1 to 4 bytes.
    pub fn uint(&self, tag: u8) -> Option<u32> {
        let v = self.get(tag)?;
        if v.is_empty() || v.len() > 4 {
            return None;
        }
        Some(v.iter().fold(0u32, |a, b| (a << 8) | *b as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_lengths() {
        let mut b = Vec::new();
        put(&mut b, 0x01, &[0xAB; 8]);
        put(&mut b, 0x10, &[]);
        put(&mut b, 0x71, &[7; 300]);
        assert_eq!(&b[..2], &[0x01, 8]);
        assert_eq!(&b[10..12], &[0x10, 0]);
        assert_eq!(&b[12..16], &[0x71, 0xFF, 0x01, 0x2C]);
        let i = Items::read(&b).unwrap();
        assert_eq!(i.get(0x01).unwrap(), [0xAB; 8]);
        assert_eq!(i.get(0x10).unwrap(), [0u8; 0]);
        assert_eq!(i.get(0x71).unwrap().len(), 300);
        assert!(i.get(0x02).is_none());
    }

    #[test]
    fn strict() {
        assert!(Items::read(&[0x01, 3, 1, 2]).is_err());
        assert!(Items::read(&[0x01, 0xFF, 0x00]).is_err());
        // A tag twice: both kept, the first is `get`'s.
        let twice = Items::read(&[0x68, 1, 1, 0x68, 1, 2]).unwrap();
        assert_eq!(twice.get(0x68).unwrap(), [1]);
        assert_eq!(twice.all(0x68).collect::<Vec<_>>(), [[1], [2]]);
        assert!(Items::read(&[0x01]).is_err());
        assert!(Items::read(&[]).unwrap().get(1).is_none());
        let i = Items::read(&[0x80, 5, b'6', b'.', b'3', b'3', 0, 0x02, 1, 2]).unwrap();
        assert_eq!(i.text(0x80, 16).unwrap(), "6.33");
        assert_eq!(i.uint(0x02), Some(2));
    }
}
