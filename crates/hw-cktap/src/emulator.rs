//! Coinkite's card emulator (`emulator/ecard.py`) as a [`Link`]: it takes
//! the CBOR request alone over a Unix socket and answers with CBOR, so the
//! APDUs are unwrapped here. Tests only (feature `emulator`); the signer
//! never has it.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use gallium_nfc::{Error, Link, Reply};

use crate::card;

#[derive(Debug)]
pub struct Emulator {
    sock: UnixStream,
}

impl Emulator {
    pub fn connect(path: &Path) -> Result<Emulator, card::Error> {
        let sock = UnixStream::connect(path)
            .map_err(|e| card::Error::Link(Error::Reader(format!("emulator: {e}"))))?;
        sock.set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| card::Error::Link(Error::Reader(e.to_string())))?;
        Ok(Emulator { sock })
    }

    fn round_trip(&mut self, cbor: &[u8]) -> Result<Reply, Error> {
        let io = |e: std::io::Error| Error::Reader(format!("emulator: {e}"));
        self.sock.write_all(cbor).map_err(io)?;
        // One reply per request, sent in one piece; it ends where a whole
        // CBOR item does.
        let mut buf = vec![0u8; 4096];
        let mut len = 0;
        loop {
            let n = self.sock.read(&mut buf[len..]).map_err(io)?;
            if n == 0 {
                return Err(Error::Reader("the emulator closed the connection".into()));
            }
            len += n;
            let mut d = minicbor::Decoder::new(&buf[..len]);
            if d.skip().is_ok() || len == buf.len() {
                break;
            }
        }
        buf.truncate(len);
        Ok(Reply {
            data: buf,
            sw: 0x9000,
        })
    }
}

impl Link for Emulator {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        match apdu {
            // Select: the emulator is always selected; it answers status.
            [0x00, 0xA4, 0x04, 0x00, n, rest @ ..]
                if rest == card::APP_ID && *n as usize == rest.len() =>
            {
                self.round_trip(&crate::cbor::request("status", &[]))
            }
            [0x00, 0xA4, ..] => Ok(Reply {
                data: Vec::new(),
                sw: 0x6A82,
            }),
            [0x00, 0xCB, 0x00, 0x00, n, rest @ ..] if *n as usize == rest.len() => {
                self.round_trip(rest)
            }
            _ => Err(Error::Reader(
                "the emulator takes only the card's APDUs".into(),
            )),
        }
    }
}
