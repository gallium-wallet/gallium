//! A Keycard in memory, written from the applet's source, for what the
//! real applet in its simulator (`make keycard-sim`) does not do: answers
//! changed on their way, a card that lies, one taken off the reader.

use std::sync::{Arc, Mutex, MutexGuard};

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::hashes::{Hash, HashEngine, sha256};
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::secp256k1::{Message, PublicKey, Scalar, Secp256k1, SecretKey};
use gallium_hw::Ui;
use gallium_nfc::{Error, Link, Reply};

use crate::card::{APP_ID, PAIRING_SECRET};
use crate::channel::{Channel, Ephemeral, LABEL, random};
use crate::{Cards, Pick};

/// Changes a reply before the channel seals it: (instruction, data,
/// status word).
type Tamper = Box<dyn FnMut(u8, &mut Vec<u8>, &mut u16) + Send>;

type OnAir = Box<dyn FnMut(u8, &mut Reply) + Send>;

pub struct Mock {
    pub version: (u8, u8),
    pub master: Option<Xpriv>,
    /// `None`: not set up.
    pub pin: Option<String>,
    pub tries: u8,
    pub lee: bool,
    pub pairing_secret: [u8; 32],
    /// The pairings kept (applets before 3.2).
    pub pairings: Vec<Option<[u8; 32]>>,
    pub maker: SecretKey,
    pub tamper: Option<Tamper>,
    /// Changes a reply as it is on the air: (instruction, reply).
    pub air: Option<OnAir>,
    /// Taken off the reader after so many more commands.
    pub leaves_after: Option<usize>,
    /// The commands understood, by instruction.
    pub taken: Vec<u8>,
    own: SecretKey,
    static_key: Ephemeral,
    channel: Option<Channel>,
    challenge: [u8; 32],
    ephemeral: Option<[u8; 32]>,
    validated: bool,
}

const NOT_ALLOWED: u16 = 0x6985;

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    parts.iter().for_each(|p| e.input(p));
    sha256::Hash::from_engine(e).to_byte_array()
}

fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() > 127 {
        out.push(0x81);
    }
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

fn path(data: &[u8]) -> DerivationPath {
    data.chunks(4)
        .map(|c| ChildNumber::from(u32::from_be_bytes(c.try_into().unwrap())))
        .collect()
}

impl Mock {
    pub fn new(version: (u8, u8), words: &str, maker: SecretKey) -> Mock {
        Mock {
            version,
            master: Some(gallium_hw::testing::master(
                words,
                bitcoin::Network::Bitcoin,
            )),
            pin: Some("123456".into()),
            tries: 3,
            lee: false,
            pairing_secret: PAIRING_SECRET,
            pairings: vec![None; 100],
            maker,
            tamper: None,
            air: None,
            leaves_after: None,
            taken: Vec::new(),
            own: SecretKey::from_slice(&[0x44; 32]).unwrap(),
            static_key: Ephemeral::new().unwrap(),
            channel: None,
            challenge: [0; 32],
            ephemeral: None,
            validated: false,
        }
    }

    pub fn count(&self, ins: u8) -> usize {
        self.taken.iter().filter(|i| **i == ins).count()
    }

    fn certificate(&self) -> Vec<u8> {
        let secp = Secp256k1::new();
        let public = PublicKey::from_secret_key(&secp, &self.own).serialize();
        let digest = Message::from_digest(sha(&[&public]));
        let (id, s) = secp
            .sign_ecdsa_recoverable(&digest, &self.maker)
            .serialize_compact();
        [&public[..], &s, &[id.to_i32() as u8]].concat()
    }

    fn certified(&self, digest: [u8; 32]) -> Vec<u8> {
        Secp256k1::new()
            .sign_ecdsa(&Message::from_digest(digest), &self.own)
            .serialize_der()
            .to_vec()
    }

    fn select(&mut self) -> Vec<u8> {
        (self.channel, self.ephemeral, self.validated) = (None, None, false);
        let first = self.version.0 < 4;
        if first && self.pin.is_none() {
            return field(0x80, &self.static_key.public());
        }
        let mut of = Vec::new();
        if first {
            of.extend(field(0x8F, &[0xEE; 16]));
            of.extend(field(0x80, &self.static_key.public()));
        }
        of.extend(field(0x02, &[self.version.0, self.version.1]));
        if first {
            of.extend(field(0x02, &[100]));
        } else {
            let set_up = if self.pin.is_some() { 0x10 } else { 0 };
            let lee = if self.lee { 0x20 } else { 0 };
            of.extend(field(0x8C, &[set_up | lee | self.tries]));
        }
        let uid = if self.master.is_some() {
            &[7; 32][..]
        } else {
            &[]
        };
        of.extend(field(0x8E, uid));
        of.extend(field(0x8D, &[0x1F]));
        if !first {
            of.extend(field(0x8A, &self.certificate()));
        }
        field(0xA4, &of)
    }

    /// The commands outside the channel.
    fn plain(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Option<(Vec<u8>, u16)> {
        let ok = |d| Some((d, 0x9000));
        match ins {
            0x14 => {
                let signed = self.certified(data.try_into().ok()?);
                ok(field(
                    0xA0,
                    &[field(0x8A, &self.certificate()), signed].concat(),
                ))
            }
            0x12 if p1 == 0 => {
                // Its version may have been changed on the air.
                let session = p2 == 1 && self.version >= (3, 2);
                self.ephemeral = session.then_some([0; 32]);
                if !session && self.pairings.iter().all(Option::is_some) {
                    return Some((vec![], 0x6A84));
                }
                self.challenge = *random().unwrap();
                let proof = sha(&[&self.pairing_secret, data]);
                ok([proof, self.challenge].concat())
            }
            0x12 => {
                if data != sha(&[&self.pairing_secret, &self.challenge]) {
                    return Some((vec![], 0x6982));
                }
                let salt = [5; 32];
                let key = sha(&[&self.pairing_secret, &salt]);
                let place = if self.ephemeral.is_some() {
                    self.ephemeral = Some(key);
                    0xFF
                } else {
                    let at = self.pairings.iter().position(Option::is_none)?;
                    self.pairings[at] = Some(key);
                    at as u8
                };
                ok([&[place][..], &salt].concat())
            }
            0x10 if self.version.0 < 4 => {
                let key = match p1 {
                    0xFF => self.ephemeral,
                    n => self.pairings.get(usize::from(n)).copied().flatten(),
                };
                let Some(key) = key else {
                    return Some((vec![], 0x6A86));
                };
                let theirs = PublicKey::from_slice(data).ok()?;
                let secret = self.static_key.agree(&theirs);
                self.channel = Some(Channel::first(&secret, &key, &[6; 32], &[7; 16]));
                ok([&[6; 32][..], &[7; 16]].concat())
            }
            0x10 => {
                let (salt, theirs) = data.split_first_chunk()?;
                let ours = Ephemeral::new().unwrap();
                let secret = ours.agree(&PublicKey::from_slice(theirs).ok()?);
                self.channel = Some(Channel::second(&secret, salt).turned());
                let signed = self.certified(sha(&[LABEL, data, &ours.public()]));
                ok([&ours.public()[..], &signed].concat())
            }
            _ => None,
        }
    }

    /// The commands inside it.
    fn secured(&mut self, [ins, p1, p2]: [u8; 3], data: &[u8]) -> (Vec<u8>, u16) {
        let secp = Secp256k1::new();
        let public = |k: &SecretKey| {
            let k = PublicKey::from_secret_key(&secp, k);
            field(0x80, &k.serialize_uncompressed())
        };
        match ins {
            0x11 => (vec![8; 32], 0x9000),
            0x20 => {
                if self.pin.as_deref().map(str::as_bytes) == Some(data) && self.tries > 0 {
                    self.validated = true;
                    self.tries = 3;
                    return (vec![], 0x9000);
                }
                self.tries = self.tries.saturating_sub(1);
                (vec![], 0x63C0 | u16::from(self.tries))
            }
            _ if !self.validated => (vec![], NOT_ALLOWED),
            0x13 => {
                if let Some(p) = self.pairings.get_mut(usize::from(p1)) {
                    *p = None;
                }
                (vec![], 0x9000)
            }
            0xC2 => {
                assert_eq!(p1, 1);
                let at = path(data);
                if p2 == 2 && at.is_empty() {
                    return (vec![], NOT_ALLOWED);
                }
                let k = self.master.unwrap().derive_priv(&secp, &at).unwrap();
                let mut of = public(&k.private_key);
                if p2 == 2 {
                    of.extend(field(0x82, k.chain_code.as_bytes()));
                }
                (field(0xA1, &of), 0x9000)
            }
            0xC0 => {
                assert_eq!(p1, 1);
                let (digest, rest) = data.split_first_chunk().unwrap();
                let digest = Message::from_digest(*digest);
                let (tweak, rest) = match p2 {
                    3 => rest.split_at(32),
                    _ => (&[][..], rest),
                };
                let k = self.master.unwrap().derive_priv(&secp, &path(rest));
                let k = k.unwrap().private_key;
                let signature = if p2 == 3 {
                    let tweak = Scalar::from_be_bytes(tweak.try_into().unwrap()).unwrap();
                    let pair = Keypair::from_secret_key(&secp, &k);
                    // What the output's own arithmetic gives.
                    let ours = pair.tap_tweak(&secp, None).to_keypair();
                    let pair = pair.add_xonly_tweak(&secp, &tweak).unwrap();
                    assert_eq!(pair, ours);
                    field(0x88, &secp.sign_schnorr(&digest, &pair).serialize())
                } else {
                    secp.sign_ecdsa(&digest, &k).serialize_der().to_vec()
                };
                (field(0xA0, &[public(&k), signature].concat()), 0x9000)
            }
            _ => (vec![], 0x6D00),
        }
    }

    fn answer(&mut self, apdu: &[u8]) -> (u8, Reply) {
        let (ins, p1, p2) = (apdu[1], apdu[2], apdu[3]);
        let data = &apdu[5..5 + usize::from(apdu[4])];
        if ins == 0xA4 {
            assert_eq!(data, APP_ID);
            let data = self.select();
            return (ins, Reply { data, sw: 0x9000 });
        }
        if let Some((data, sw)) = self.plain(ins, p1, p2, data) {
            return (ins, Reply { data, sw });
        }
        let refused = Reply {
            data: vec![],
            sw: 0x6982,
        };
        let Some(mut channel) = self.channel.take() else {
            return (ins, refused);
        };
        let Some((command, data)) = channel.unseal(apdu) else {
            return (ins, refused);
        };
        let (mut reply, mut sw) = self.secured(command, &data);
        if let Some(t) = &mut self.tamper {
            t(command[0], &mut reply, &mut sw);
        }
        let reply = channel.answer(&reply, sw);
        self.channel = Some(channel);
        (command[0], reply)
    }
}

/// The mock on a reader, shared with the test.
#[derive(Clone)]
pub struct Reader(pub Arc<Mutex<Mock>>);

impl Reader {
    pub fn new(m: Mock) -> Reader {
        Reader(Arc::new(Mutex::new(m)))
    }

    pub fn card(&self) -> MutexGuard<'_, Mock> {
        self.0.lock().unwrap()
    }
}

impl Link for Reader {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        let mut m = self.card();
        if let Some(n) = &mut m.leaves_after {
            *n = n.checked_sub(1).ok_or(Error::Removed)?;
        }
        let (ins, mut reply) = m.answer(apdu);
        m.taken.push(ins);
        if let Some(f) = &mut m.air {
            f(ins, &mut reply);
        }
        Ok(reply)
    }
}

impl Cards for Reader {
    /// One card, once: it is not put back.
    fn find(&self, _: &dyn Ui, pick: Pick) -> Result<(), Error> {
        match pick(Box::new(self.clone()))? {
            true => Ok(()),
            false => Err(Error::Cancelled),
        }
    }

    fn each(&self, f: &mut dyn FnMut(Box<dyn Link>)) {
        f(Box::new(self.clone()));
    }
}
