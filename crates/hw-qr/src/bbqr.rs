//! BBQr: how a Coldcard Q puts files in its (animated) QR codes. Written
//! from the published format (bbqr.org): every code starts with `B$`, how
//! the data is written (`H` hex, `2` Base32, `Z` Base32 of raw deflate),
//! what it is (`P` a PSBT, `T` a transaction, `J` JSON, `U` text), then the
//! number of codes and this one's place, each as two base-36 digits.
//!
//! A code read off a screen is hostile input, as in [`crate::ur`].

use std::collections::BTreeMap;

use crate::ur::{MAX_MESSAGE, Progress, UrError};

/// Most codes the header can count.
pub const MAX_CODES: usize = 36 * 36 - 1;
/// Characters before the data.
const HEADER: usize = 8;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE36: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// What the codes carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    Psbt,
    Transaction,
    Json,
    Text,
}

impl File {
    fn letter(self) -> char {
        match self {
            File::Psbt => 'P',
            File::Transaction => 'T',
            File::Json => 'J',
            File::Text => 'U',
        }
    }

    /// The name the reader gives such a message, next to the UR types.
    pub fn kind(self) -> &'static str {
        match self {
            File::Psbt => "bbqr-psbt",
            File::Transaction => "bbqr-transaction",
            File::Json => "bbqr-json",
            File::Text => "bbqr-text",
        }
    }
}

/// Whether the text of a QR code is a BBQr part.
pub fn is(text: &str) -> bool {
    text.starts_with("B$")
}

/// The codes of `data`, `fragment` bytes in each but the last. None: more
/// codes than can be counted.
pub fn parts(file: File, data: &[u8], fragment: usize) -> Option<Vec<String>> {
    // Whole groups of Base32: 5 bytes are 8 characters.
    let each = (fragment / 5).max(1) * 5;
    let total = data.len().div_ceil(each);
    if total == 0 || total > MAX_CODES {
        return None;
    }
    let part = |(i, bytes): (usize, &[u8])| {
        format!(
            "B$2{}{}{}{}",
            file.letter(),
            two_digits(total),
            two_digits(i),
            to_base32(bytes)
        )
    };
    Some(data.chunks(each).enumerate().map(part).collect())
}

/// What the codes made up: what it is, and its bytes.
pub type Whole = (File, Vec<u8>);

/// Collects the codes of one file, in any order.
#[derive(Default)]
pub struct Joiner {
    /// The four characters after `B$`, the same in every code, and
    /// the number of codes.
    header: Option<(String, usize)>,
    got: BTreeMap<usize, Vec<u8>>,
}

impl Joiner {
    /// Takes the text of one code; the file once all are in.
    pub fn receive(&mut self, text: &str) -> Result<(Progress, Option<Whole>), UrError> {
        let bad = |m: &str| UrError::Bad(m.into());
        if !is(text) || !text.is_ascii() || text.len() <= HEADER {
            return Err(bad("not a BBQr code"));
        }
        let (common, body) = (&text[2..6], &text[HEADER..]);
        let total = number(&text[4..6]).ok_or_else(|| bad("number of codes"))?;
        let at = number(&text[6..8]).ok_or_else(|| bad("place"))?;
        if at >= total {
            return Err(bad("place"));
        }
        if self.header.as_ref().is_some_and(|(h, _)| h != common) {
            return Err(UrError::OtherType("BBQr".into()));
        }
        let encoding = text.as_bytes()[2];
        let file = match text.as_bytes()[3] {
            b'P' => File::Psbt,
            b'T' => File::Transaction,
            b'J' => File::Json,
            b'U' => File::Text,
            other => return Err(UrError::Unsupported(format!("BBQr {}", other as char))),
        };
        let data = match encoding {
            b'H' => from_hex(body),
            b'2' | b'Z' => from_base32(body),
            _ => return Err(bad("unknown BBQr encoding")),
        }
        .ok_or_else(|| bad("damaged BBQr code"))?;
        self.header = Some((common.into(), total));
        match self.got.get(&at) {
            // The same place with something else in it: another file.
            Some(old) if *old != data => return Err(UrError::OtherType("BBQr".into())),
            Some(_) => {}
            None => {
                let size: usize = self.got.values().map(Vec::len).sum();
                if size + data.len() > MAX_MESSAGE {
                    return Err(UrError::TooLarge);
                }
                self.got.insert(at, data);
            }
        }
        let done = self.got.len();
        if done < total {
            let part = Progress::Part {
                done,
                seen: done,
                total,
            };
            return Ok((part, None));
        }
        // All are of one length but the last, which may be shorter.
        let each = self.got[&0].len();
        if self
            .got
            .iter()
            .any(|(i, d)| d.len() > each || (d.len() < each && i + 1 != total))
        {
            return Err(bad("codes of different lengths"));
        }
        let whole = self.got.values().flatten().copied().collect::<Vec<u8>>();
        let whole = match encoding {
            b'Z' => miniz_oxide::inflate::decompress_to_vec_with_limit(&whole, MAX_MESSAGE)
                .map_err(|_| bad("damaged compressed data"))?,
            _ => whole,
        };
        Ok((Progress::Complete, Some((file, whole))))
    }
}

fn two_digits(n: usize) -> String {
    [n / 36, n % 36].map(|d| BASE36[d] as char).iter().collect()
}

fn number(two: &str) -> Option<usize> {
    two.bytes().try_fold(0, |n, c| {
        Some(n * 36 + BASE36.iter().position(|d| *d == c)?)
    })
}

fn to_base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0);
    for b in data {
        acc = (acc << 8 | u32::from(*b)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[(acc >> bits & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

/// Without padding, and only as [`to_base32`] writes it.
fn from_base32(text: &str) -> Option<Vec<u8>> {
    if matches!(text.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5 | u32::from(v)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (acc & ((1 << bits) - 1) == 0).then_some(out)
}

pub(crate) fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join(codes: &[String]) -> Result<Option<Whole>, UrError> {
        let mut j = Joiner::default();
        let mut last = None;
        for c in codes {
            last = j.receive(c)?.1;
        }
        Ok(last)
    }

    #[test]
    fn files_there_and_back() {
        for len in [1usize, 2, 3, 4, 5, 99, 100, 101, 104, 105, 1_000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
            let mut codes = parts(File::Psbt, &data, 100).unwrap();
            assert_eq!(codes.len(), len.div_ceil(100));
            assert!(codes.iter().all(|c| c.len() <= HEADER + 160));
            // In any order, some more than once.
            codes.reverse();
            codes.insert(0, codes[codes.len() / 2].clone());
            assert_eq!(join(&codes), Ok(Some((File::Psbt, data))));
        }
        assert!(parts(File::Text, &[], 100).is_none());
        assert!(parts(File::Text, &vec![0; 5 * MAX_CODES], 5).is_some());
        assert!(parts(File::Text, &vec![0; 5 * MAX_CODES + 1], 5).is_none());
    }

    #[test]
    fn every_encoding() {
        // RFC 4648's example, without its padding.
        assert_eq!(
            parts(File::Text, b"foobar", 100).unwrap(),
            ["B$2U0100MZXW6YTBOI"]
        );
        let text = Some((File::Text, b"foobar".to_vec()));
        assert_eq!(join(&["B$HU0100666F6F626172".into()]).unwrap(), text);
        let small = miniz_oxide::deflate::compress_to_vec(b"foobar", 9);
        let z = format!("B$ZU0100{}", to_base32(&small));
        assert_eq!(join(&[z]).unwrap(), text);
        assert_eq!(number("ZZ"), Some(MAX_CODES));
        assert_eq!(two_digits(MAX_CODES), "ZZ");
        assert_eq!(two_digits(36), "10");
    }

    #[test]
    fn hostile_codes() {
        for t in [
            "",
            "B$",
            "B$2P0100",         // nothing in it
            "B$2P0000AA",       // of no codes
            "B$2P0101AA",       // second of one
            "B$2P01-0AA",       // no number
            "B$2X0100AA",       // a program
            "B$9P0100AA",       // unknown encoding
            "B$2P0100A",        // no whole byte
            "B$2P0100AB",       // bits left over
            "B$2P0100aa",       // small letters
            "B$HP0100A",        // half a byte
            "B$HP0100+1",       // no digit
            "B$2P0100é",        // not ASCII
            "B$ZP0100AAAAAAAA", // not deflate
        ] {
            assert!(join(&[t.into()]).is_err(), "{t}");
        }
        // Codes of two files, and of different lengths.
        for two in [
            ["B$HP030000", "B$HP040100"],
            ["B$HP030000", "B$HP030001"],
            ["B$HP030000", "B$HT030100"],
            ["B$HP020000", "B$HP02010000"],
        ] {
            assert!(join(&two.map(String::from)).is_err(), "{two:?}");
        }
        // Compressed data that grows without end.
        let bomb = miniz_oxide::deflate::compress_to_vec(&vec![0; MAX_MESSAGE + 1], 9);
        let codes: Vec<String> = parts(File::Psbt, &bomb, 1_000)
            .unwrap()
            .iter()
            .map(|c| c.replacen("B$2", "B$Z", 1))
            .collect();
        assert!(join(&codes).is_err());
    }
}
