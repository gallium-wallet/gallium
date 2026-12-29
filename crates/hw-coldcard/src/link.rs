//! Coldcard's messages over USB: 64-byte reports that carry a command or
//! its reply in parts, encrypted once a key is agreed on.
//!
//! The encryption is the first of the three kinds Coldcard has: AES-256 in
//! counter mode, without authentication, the same key both ways, and a
//! signature by the wallet's master key over the session's key
//! ([`Link::open`] checks it). The later kinds bind the Coldcard to one
//! session until it is unplugged, so the next call, or another program,
//! could not talk to it.

use std::time::{Duration, Instant};

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::ecdh::shared_secret_point;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use gallium_hw::{Error, Ui};
use zeroize::Zeroizing;

/// One report, both ways.
pub const REPORT: usize = 64;
/// What of it carries a message; its first byte says how much and whether
/// it is the last ([`LAST`]) and encrypted ([`SEALED`]).
const PART: usize = REPORT - 1;
const LAST: u8 = 0x80;
const SEALED: u8 = 0x40;
/// Most bytes of a file in one message.
pub const BLOCK: usize = 2048;
/// Longest reply taken: a block, its kind, and room to spare.
const MAX_REPLY: usize = 4096;
/// How long a reply may take; the Coldcard answers nothing else while it
/// reads a large transaction.
const PATIENCE: Duration = Duration::from_secs(120);
/// How often to see whether the user gave up.
const TICK: Duration = Duration::from_millis(250);

/// What carries the reports: USB, or something made up in tests and the
/// fuzz target.
pub trait Wire: Send {
    fn send(&mut self, report: &[u8; REPORT]) -> Result<(), Error>;
    /// The next report, waiting at most this long for one; empty if none
    /// came.
    fn receive(&mut self, wait: Duration) -> Result<Vec<u8>, Error>;
}

/// What a Coldcard answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Done; or, asked for a result, still waiting for the user.
    Okay,
    Bytes(Vec<u8>),
    Text(String),
    Number(u32),
    /// Its half of the key agreement, and the wallet's fingerprint; no
    /// `wallet` while it has none.
    Key {
        key: [u8; 64],
        fingerprint: [u8; 4],
        wallet: bool,
    },
    /// A signed message: the signature, with its header byte.
    Message([u8; 65]),
    /// A file to fetch.
    File {
        len: u32,
        sha: [u8; 32],
    },
    /// The user said no.
    Refused,
    /// Something else on its screen waits for the user.
    Busy,
    /// Why it did not do it.
    Failed(String),
    /// The same, about the reports themselves: the session is over.
    Broken(String),
}

/// Text from the device, fit to be shown.
fn shown(text: &[u8]) -> String {
    let line: String = text
        .iter()
        .map(|&b| if b.is_ascii_graphic() { b as char } else { ' ' })
        .take(200)
        .collect();
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Reply {
    /// What these bytes say; `None`: nothing a Coldcard sends.
    pub fn parse(bytes: &[u8]) -> Option<Reply> {
        let (kind, rest) = bytes.split_first_chunk::<4>()?;
        let number = |at: usize| Some(u32::from_le_bytes(*rest.get(at..)?.first_chunk()?));
        Some(match kind {
            b"okay" if rest.is_empty() => Reply::Okay,
            b"biny" => Reply::Bytes(rest.to_vec()),
            b"asci" if rest.is_ascii() => Reply::Text(String::from_utf8(rest.to_vec()).ok()?),
            b"int1" if rest.len() == 4 => Reply::Number(number(0)?),
            b"mypb" => {
                let (key, more) = rest.split_first_chunk::<64>()?;
                let (fingerprint, more) = more.split_first_chunk::<4>()?;
                let (len, xpub) = more.split_first_chunk::<4>()?;
                if usize::try_from(u32::from_le_bytes(*len)).ok()? != xpub.len() {
                    return None;
                }
                Reply::Key {
                    key: *key,
                    fingerprint: *fingerprint,
                    wallet: !xpub.is_empty(),
                }
            }
            b"smrx" => {
                let address = usize::try_from(number(0)?).ok()?;
                let signature = rest.get(4..)?.get(address..)?;
                Reply::Message(signature.try_into().ok()?)
            }
            b"strx" if rest.len() == 36 => Reply::File {
                len: number(0)?,
                sha: *rest[4..].first_chunk()?,
            },
            b"refu" => Reply::Refused,
            b"busy" => Reply::Busy,
            b"err_" => Reply::Failed(shown(rest)),
            b"fram" => Reply::Broken(shown(rest)),
            _ => return None,
        })
    }
}

/// AES-256 in counter mode, on from one message to the next.
pub struct Stream {
    cipher: Aes256,
    counter: u128,
    block: Zeroizing<[u8; 16]>,
    used: usize,
}

impl Stream {
    pub fn new(key: &[u8; 32]) -> Stream {
        Stream {
            cipher: Aes256::new(key.into()),
            counter: 0,
            block: Zeroizing::new([0; 16]),
            used: 16,
        }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data {
            if self.used == 16 {
                *self.block = self.counter.to_be_bytes();
                self.cipher.encrypt_block((&mut *self.block).into());
                self.counter = self.counter.wrapping_add(1);
                self.used = 0;
            }
            *b ^= self.block[self.used];
            self.used += 1;
        }
    }
}

pub type SessionKey = Zeroizing<[u8; 32]>;

/// The key of a session: both halves of the agreement, hashed.
pub fn session_key(ours: &SecretKey, theirs: &PublicKey) -> SessionKey {
    let point = Zeroizing::new(shared_secret_point(theirs, ours));
    Zeroizing::new(sha256::Hash::hash(&*point).to_byte_array())
}

struct Keys {
    out: Stream,
    back: Stream,
}

/// A Coldcard that answers, for one session.
pub struct Link<'a> {
    wire: Box<dyn Wire>,
    ui: &'a dyn Ui,
    keys: Option<Keys>,
}

fn device(text: impl Into<String>) -> Error {
    Error::Device(text.into())
}

/// A session's own key pair.
fn ephemeral() -> Result<SecretKey, Error> {
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes)
            .map_err(|_| device("this computer gives no random numbers"))?;
        // All but about one in 2^128 are keys.
        if let Ok(k) = SecretKey::from_slice(&*bytes) {
            return Ok(k);
        }
    }
}

impl<'a> Link<'a> {
    pub fn new(wire: Box<dyn Wire>, ui: &'a dyn Ui) -> Link<'a> {
        Link {
            wire,
            ui,
            keys: None,
        }
    }

    /// Drops the replies that are there, waiting this long for each.
    fn drain(&mut self, wait: Duration) -> Result<(), Error> {
        for _ in 0..=MAX_REPLY.div_ceil(PART) {
            if self.wire.receive(wait)?.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Drops what a session before this one left: replies not read, a
    /// message half sent.
    fn clear(&mut self) -> Result<(), Error> {
        self.drain(Duration::from_millis(1))?;
        let mut reset = [0xff; REPORT];
        reset[0] = LAST;
        self.wire.send(&reset)?;
        self.drain(Duration::from_millis(20))
    }

    /// Agrees on a key: its hash, which the wallet's master key is to
    /// sign, and the wallet's fingerprint (`None`: it has no wallet).
    pub fn agree(&mut self) -> Result<(SessionKey, Option<[u8; 4]>), Error> {
        self.clear()?;
        let mut ours = ephemeral()?;
        let public = PublicKey::from_secret_key(&Secp256k1::signing_only(), &ours);
        let public = public.serialize_uncompressed();
        let r = self.call(b"ncry", &[&1u32.to_le_bytes(), &public[1..]]);
        let (key, fingerprint, wallet) = match r {
            Ok(Reply::Key {
                key,
                fingerprint,
                wallet,
            }) => (key, fingerprint, wallet),
            other => {
                ours.non_secure_erase();
                return Err(match other {
                    Ok(Reply::Broken(_)) => device(
                        "another program has this Coldcard to itself until it restarts: unplug it, plug it in again and enter its PIN",
                    ),
                    Ok(r) => unexpected(r),
                    Err(e) => e,
                });
            }
        };
        let theirs = PublicKey::from_slice(&[&[4], &key[..]].concat());
        let session = theirs.map(|t| session_key(&ours, &t));
        ours.non_secure_erase();
        let session = session.map_err(|_| device("Coldcard: a bad session key"))?;
        self.keys = Some(Keys {
            out: Stream::new(&session),
            back: Stream::new(&session),
        });
        Ok((session, wallet.then_some(fingerprint)))
    }

    /// Sends a command and waits for its reply.
    pub fn call(&mut self, command: &[u8; 4], args: &[&[u8]]) -> Result<Reply, Error> {
        let mut message = Zeroizing::new([&command[..], &args.concat()].concat());
        if let Some(k) = &mut self.keys {
            k.out.apply(&mut message);
        }
        let seal = if self.keys.is_some() { SEALED } else { 0 };
        let mut parts = message.chunks(PART).peekable();
        while let Some(part) = parts.next() {
            let mut report = [0u8; REPORT];
            report[0] = part.len() as u8;
            if parts.peek().is_none() {
                report[0] |= LAST | seal;
            }
            report[1..=part.len()].copy_from_slice(part);
            self.wire.send(&report)?;
        }
        let (mut reply, sealed) = self.receive()?;
        if sealed {
            match &mut self.keys {
                Some(k) => k.back.apply(&mut reply),
                None => return Err(garbled()),
            }
        }
        match Reply::parse(&reply).ok_or_else(garbled)? {
            // Only a complaint may come in the clear once there is a key.
            r @ Reply::Broken(_) => Ok(r),
            _ if !sealed && self.keys.is_some() => Err(garbled()),
            r => Ok(r),
        }
    }

    /// A whole reply, and whether it is encrypted.
    fn receive(&mut self) -> Result<(Vec<u8>, bool), Error> {
        let until = Instant::now() + PATIENCE;
        let mut reply = Vec::new();
        // One more part than the longest reply has: empty ones count too.
        for _ in 0..=MAX_REPLY.div_ceil(PART) {
            let report = loop {
                if self.ui.cancelled() {
                    return Err(Error::Cancelled);
                }
                let r = self.wire.receive(TICK)?;
                if !r.is_empty() {
                    break r;
                }
                if Instant::now() > until {
                    return Err(device(
                        "the Coldcard does not answer: unplug it and try again",
                    ));
                }
            };
            let (flags, rest) = report.split_first().ok_or_else(garbled)?;
            let len = usize::from(flags & 0x3f);
            reply.extend_from_slice(rest.get(..len).ok_or_else(garbled)?);
            if flags & LAST != 0 {
                return Ok((reply, flags & SEALED != 0));
            }
        }
        Err(garbled())
    }
}

fn garbled() -> Error {
    device("the Coldcard's reply makes no sense: unplug it and try again")
}

/// The error a reply is that was not asked for.
pub fn unexpected(r: Reply) -> Error {
    match r {
        Reply::Refused => Error::Declined,
        Reply::Busy => device(
            "the Coldcard waits for an answer on its screen: finish that first, then try again",
        ),
        Reply::Failed(why) | Reply::Broken(why) => device(format!("Coldcard: {why}")),
        _ => garbled(),
    }
}
