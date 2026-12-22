//! APDUs to and from a Ledger: USB HID (64-byte reports: channel 0x0101,
//! tag 0x05, sequence number; the first carries the length) or the
//! Speculos emulator's TCP port (length, APDU; length, answer, status).

#[cfg(feature = "emulator")]
use std::io::{Read, Write};
#[cfg(feature = "emulator")]
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::Duration;

use gallium_hw::{Error, Ui};
use ledger_bitcoin_client::apdu::{APDUCommand, StatusWord};

/// Ledger's USB vendor id (every model).
pub const VENDOR: u16 = 0x2c97;
const CHANNEL: [u8; 2] = [0x01, 0x01];
const TAG: u8 = 0x05;
const REPORT: usize = 64;
/// Longest wait for one report before checking for ✕.
const SLICE: Duration = Duration::from_millis(200);
/// Longest answer accepted.
const MAX_ANSWER: usize = 1 << 16;

fn gone() -> Error {
    Error::Device(
        "the Ledger was unplugged or is in use by another program (close Ledger Live)".into(),
    )
}

/// The reports of one APDU.
pub fn frames(apdu: &[u8]) -> Vec<[u8; REPORT]> {
    let mut data = Vec::with_capacity(apdu.len() + 2);
    data.extend_from_slice(&(apdu.len() as u16).to_be_bytes());
    data.extend_from_slice(apdu);
    data.chunks(REPORT - 5)
        .enumerate()
        .map(|(seq, c)| {
            let mut r = [0u8; REPORT];
            r[..2].copy_from_slice(&CHANNEL);
            r[2] = TAG;
            r[3..5].copy_from_slice(&(seq as u16).to_be_bytes());
            r[5..5 + c.len()].copy_from_slice(c);
            r
        })
        .collect()
}

/// An answer being put back together from reports.
#[derive(Default)]
pub struct Reassembly {
    want: Option<usize>,
    data: Vec<u8>,
    seq: u16,
}

impl Reassembly {
    /// Takes one report; the whole answer (data and status) once complete.
    pub fn push(&mut self, r: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if r.len() < 5 || r[..2] != CHANNEL || r[2] != TAG {
            return Ok(None);
        }
        let seq = u16::from_be_bytes([r[3], r[4]]);
        if seq != self.seq {
            return Err(Error::Device("Ledger: reports out of order".into()));
        }
        self.seq += 1;
        let mut body = &r[5..];
        if self.want.is_none() {
            if body.len() < 2 {
                return Err(Error::Device("Ledger: short report".into()));
            }
            let n = u16::from_be_bytes([body[0], body[1]]) as usize;
            if n > MAX_ANSWER {
                return Err(Error::Device("Ledger: answer too long".into()));
            }
            self.want = Some(n);
            body = &body[2..];
        }
        let want = self.want.expect("set above");
        let take = (want - self.data.len()).min(body.len());
        self.data.extend_from_slice(&body[..take]);
        Ok((self.data.len() == want).then(|| std::mem::take(&mut self.data)))
    }
}

fn split(answer: Vec<u8>) -> Result<(StatusWord, Vec<u8>), Error> {
    if answer.len() < 2 {
        return Err(Error::Device("Ledger: answer without status".into()));
    }
    let (data, sw) = answer.split_at(answer.len() - 2);
    Ok((
        StatusWord::from(u16::from_be_bytes([sw[0], sw[1]])),
        data.to_vec(),
    ))
}

enum Wire {
    Hid(gallium_usb::Hid),
    #[cfg(feature = "emulator")]
    Tcp(TcpStream),
}

/// One open Ledger (or emulator), with the user's ✕ to give up a wait.
pub struct Link<'a> {
    wire: Mutex<Wire>,
    ui: &'a dyn Ui,
}

impl<'a> Link<'a> {
    pub fn hid(h: gallium_usb::Hid, ui: &'a dyn Ui) -> Link<'a> {
        Link {
            wire: Mutex::new(Wire::Hid(h)),
            ui,
        }
    }

    /// The emulator on this computer's TCP `port`.
    #[cfg(feature = "emulator")]
    pub fn emulator(port: u16, ui: &'a dyn Ui) -> Result<Link<'a>, Error> {
        let s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| {
            Error::Device(format!(
                "the Ledger emulator (port {port}) is not running: {e}"
            ))
        })?;
        let _ = s.set_read_timeout(Some(SLICE));
        Ok(Link {
            wire: Mutex::new(Wire::Tcp(s)),
            ui,
        })
    }

    /// Sends an APDU (raw bytes) and waits for the answer.
    pub fn exchange_raw(&self, apdu: &[u8]) -> Result<(StatusWord, Vec<u8>), Error> {
        let mut w = self.wire.lock().unwrap_or_else(|p| p.into_inner());
        match &mut *w {
            Wire::Hid(h) => {
                for f in frames(apdu) {
                    h.write(&f).map_err(|_| gone())?;
                }
                let mut r = Reassembly::default();
                loop {
                    if self.ui.cancelled() {
                        return Err(Error::Cancelled);
                    }
                    let report = h.read(SLICE).map_err(|_| gone())?;
                    if report.is_empty() {
                        continue;
                    }
                    if let Some(a) = r.push(&report)? {
                        return split(a);
                    }
                }
            }
            #[cfg(feature = "emulator")]
            Wire::Tcp(s) => {
                let io = |e: std::io::Error| Error::Device(format!("Ledger emulator: {e}"));
                let mut msg = (apdu.len() as u32).to_be_bytes().to_vec();
                msg.extend_from_slice(apdu);
                s.write_all(&msg).map_err(io)?;
                // Length of the data, the data, then the 2-byte status.
                let mut buf = Vec::new();
                loop {
                    if self.ui.cancelled() {
                        return Err(Error::Cancelled);
                    }
                    if buf.len() >= 4 {
                        let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                        if n > MAX_ANSWER {
                            return Err(Error::Device("Ledger emulator: answer too long".into()));
                        }
                        if buf.len() >= 4 + n + 2 {
                            buf.truncate(4 + n + 2);
                            return split(buf.split_off(4));
                        }
                    }
                    let mut chunk = [0u8; 4096];
                    match s.read(&mut chunk) {
                        Ok(0) => return Err(Error::Device("the Ledger emulator closed".into())),
                        Ok(k) => buf.extend_from_slice(&chunk[..k]),
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(e) => return Err(io(e)),
                    }
                }
            }
        }
    }
}

impl ledger_bitcoin_client::Transport for Link<'_> {
    type Error = Error;

    fn exchange(&self, command: &APDUCommand) -> Result<(StatusWord, Vec<u8>), Error> {
        self.exchange_raw(&command.encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        for len in [0usize, 5, 57, 58, 59, 120, 300] {
            let apdu: Vec<u8> = (0..len).map(|i| i as u8).collect();
            // The device answers in the same framing.
            let mut r = Reassembly::default();
            let mut out = None;
            for f in frames(&apdu) {
                assert_eq!(&f[..3], &[1, 1, 5]);
                assert!(out.is_none());
                out = r.push(&f).unwrap();
            }
            assert_eq!(out, Some(apdu));
        }
    }

    #[test]
    fn status_split() {
        let (sw, d) = split(vec![1, 2, 0x90, 0x00]).unwrap();
        assert_eq!(sw, StatusWord::OK);
        assert_eq!(d, [1, 2]);
        assert!(split(vec![0x90]).is_err());
    }

    #[test]
    fn refuses_reports_out_of_order() {
        let f = frames(&[0u8; 100]);
        let mut r = Reassembly::default();
        assert!(r.push(&f[1]).is_err());
    }
}
