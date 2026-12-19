//! Trezor's original wire protocol (every model but the Safe 7): a message
//! is its id (2 bytes), length (4 bytes) and protobuf, cut into 64-byte
//! packets; the first starts `?##`, the others `?`.

use std::time::Duration;

use gallium_hw::Error;

use crate::link::{Link, PACKET};

/// Longest message accepted from a device (Trezor's own are a few kB).
pub const MAX_MESSAGE: usize = 1 << 20;

/// The packets of one message.
pub fn packets(ty: u16, data: &[u8]) -> Vec<[u8; PACKET]> {
    let mut stream = Vec::with_capacity(8 + data.len());
    stream.extend_from_slice(b"##");
    stream.extend_from_slice(&ty.to_be_bytes());
    stream.extend_from_slice(&(data.len() as u32).to_be_bytes());
    stream.extend_from_slice(data);
    stream
        .chunks(PACKET - 1)
        .map(|c| {
            let mut p = [0u8; PACKET];
            p[0] = b'?';
            p[1..=c.len()].copy_from_slice(c);
            p
        })
        .collect()
}

pub fn write(link: &mut dyn Link, ty: u16, data: &[u8]) -> Result<(), Error> {
    for p in packets(ty, data) {
        link.write(&p)?;
    }
    Ok(())
}

/// A message being put back together from packets.
#[derive(Default)]
pub struct Reader {
    head: Option<(u16, usize)>,
    data: Vec<u8>,
}

impl Reader {
    /// Takes one packet; the whole message once it is complete. Packets
    /// that are not v1 (or a stray continuation) are skipped.
    pub fn push(&mut self, p: &[u8]) -> Result<Option<(u16, Vec<u8>)>, Error> {
        if p.first() != Some(&b'?') {
            return Ok(None);
        }
        match self.head {
            None => {
                if p.len() < 9 || &p[1..3] != b"##" {
                    return Ok(None);
                }
                let ty = u16::from_be_bytes([p[3], p[4]]);
                let len = u32::from_be_bytes([p[5], p[6], p[7], p[8]]) as usize;
                if len > MAX_MESSAGE {
                    return Err(Error::Device("Trezor: message too long".into()));
                }
                self.head = Some((ty, len));
                self.data.clear();
                self.data.extend_from_slice(&p[9..]);
            }
            Some(_) => self.data.extend_from_slice(&p[1..]),
        }
        let (ty, len) = self.head.expect("set above");
        if self.data.len() >= len {
            self.head = None;
            let mut d = std::mem::take(&mut self.data);
            d.truncate(len);
            return Ok(Some((ty, d)));
        }
        Ok(None)
    }
}

/// The next whole message, waiting `wait` at most per packet; `None` if
/// nothing (more) came in that time (a message already started is kept
/// in `reader`).
pub fn read(
    link: &mut dyn Link,
    reader: &mut Reader,
    wait: Duration,
) -> Result<Option<(u16, Vec<u8>)>, Error> {
    loop {
        let Some(p) = link.read(wait)? else {
            return Ok(None);
        };
        if let Some(m) = reader.push(&p)? {
            return Ok(Some(m));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for len in [0, 1, 55, 56, 63, 200, 1000] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ps = packets(22, &data);
            assert_eq!(&ps[0][..3], b"?##");
            let mut r = Reader::default();
            let mut out = None;
            for p in &ps {
                assert!(out.is_none());
                out = r.push(p).unwrap();
            }
            assert_eq!(out, Some((22, data)));
        }
    }

    #[test]
    fn initialize_is_one_packet() {
        let ps = packets(0, &[]);
        assert_eq!(ps.len(), 1);
        assert_eq!(&ps[0][..9], b"?##\0\0\0\0\0\0");
    }

    #[test]
    fn skips_other_packets() {
        let mut r = Reader::default();
        assert_eq!(r.push(&[0x41, 0xff, 0xff]).unwrap(), None);
        assert_eq!(r.push(b"?").unwrap(), None);
        let p = packets(2, b"ok");
        assert_eq!(r.push(&p[0]).unwrap(), Some((2, b"ok".to_vec())));
    }

    #[test]
    fn refuses_huge_lengths() {
        let mut p = [0u8; PACKET];
        p[..9].copy_from_slice(b"?##\0\x03\xff\xff\xff\xff");
        assert!(Reader::default().push(&p).is_err());
    }
}
