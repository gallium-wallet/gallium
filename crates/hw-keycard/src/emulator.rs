//! Keycard's own applet in a simulator, behind a Unix socket (`make
//! keycard-sim`), and what sets a new card up as its maker and its owner
//! would. Tests only (feature `emulator`); the signer never has it.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use gallium_hw::Ui;
use gallium_nfc::{Error, Link, Reply, apdu};

use crate::card::{self, Card, PAIRING_SECRET, Pin, Selected};
use crate::channel::{CLA, Ephemeral, seal_once};
use crate::{Cards, Pick};

/// The simulated card, each connection anew on the reader.
#[derive(Debug, Clone)]
pub struct Emulator(pub PathBuf);

struct Socket(UnixStream);

impl Emulator {
    pub fn connect(&self) -> Result<Box<dyn Link>, Error> {
        let io = |e: std::io::Error| Error::Reader(format!("emulator: {e}"));
        let s = UnixStream::connect(&self.0).map_err(io)?;
        s.set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(io)?;
        Ok(Box::new(Socket(s)))
    }
}

impl Link for Socket {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        let io = |e: std::io::Error| Error::Reader(format!("emulator: {e}"));
        let len = u16::try_from(apdu.len()).map_err(|_| Error::Reader("too long".into()))?;
        self.0
            .write_all(&[&len.to_be_bytes(), apdu].concat())
            .map_err(io)?;
        let mut len = [0u8; 2];
        self.0.read_exact(&mut len).map_err(io)?;
        let mut data = vec![0u8; u16::from_be_bytes(len).into()];
        self.0.read_exact(&mut data).map_err(io)?;
        let sw = data
            .split_last_chunk::<2>()
            .map(|(_, sw)| u16::from_be_bytes(*sw))
            .ok_or(Error::Reader("a reply without a status word".into()))?;
        data.truncate(data.len() - 2);
        Ok(Reply { data, sw })
    }
}

impl Cards for Emulator {
    fn find(&self, _: &dyn Ui, pick: Pick) -> Result<(), Error> {
        match pick(self.connect()?)? {
            true => Ok(()),
            false => Err(Error::Cancelled),
        }
    }

    fn each(&self, f: &mut dyn FnMut(Box<dyn Link>)) {
        if let Ok(l) = self.connect() {
            f(l);
        }
    }
}

fn plain(link: &mut dyn Link, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let r = link
        .transmit(&apdu(CLA, ins, p1, p2, data, Some(256)))
        .expect("the emulator");
    assert_eq!(r.sw, 0x9000, "instruction {ins:02x}");
    r.data
}

/// Puts a certificate signed by `maker` on the card, as its maker does.
pub fn certify(e: &Emulator, maker: &SecretKey) {
    let secp = Secp256k1::new();
    let own = SecretKey::from_slice(&[0x33; 32]).expect("a key");
    let public = PublicKey::from_secret_key(&secp, &own).serialize();
    let digest = Message::from_digest(sha256::Hash::hash(&public).to_byte_array());
    let (id, signature) = secp
        .sign_ecdsa_recoverable(&digest, maker)
        .serialize_compact();
    let mut data = [&public[..], &signature, &[id.to_i32() as u8]].concat();
    data.extend_from_slice(&own.secret_bytes());
    let mut link = e.connect().expect("the emulator");
    let ident = [0xA0, 0x00, 0x00, 0x08, 0x04, 0x00, 0x01, 0x04, 0x01];
    let r = link
        .transmit(&apdu(0x00, 0xA4, 0x04, 0x00, &ident, Some(256)))
        .expect("the emulator");
    assert_eq!(r.sw, 0x9000, "select");
    plain(&mut *link, 0xE2, 0, 0, &data);
}

/// The card on the reader, its channel not open yet; an applet 3 without
/// a PIN has none, only a key.
fn fresh(e: &Emulator, maker: &PublicKey) -> Result<Card, (Box<dyn Link>, PublicKey)> {
    let mut link = e.connect().expect("the emulator");
    let reply = card::select(&mut *link)
        .expect("the emulator")
        .expect("a Keycard");
    match Selected::parse(&reply).expect("a Keycard's answer") {
        Selected::Fresh => {
            let key = PublicKey::from_slice(&reply[2..]).expect("the card's key");
            Err((link, key))
        }
        Selected::Known(info) => Ok(Card::genuine(link, info, &[*maker]).expect("genuine")),
    }
}

/// Gives the card its PINs, as a wallet that sets it up does: `second`
/// opens a wallet of its own. Three wrong ones block it.
pub fn set_up(e: &Emulator, maker: &PublicKey, pin: &str, second: &str) {
    let puk = "012345678901";
    match fresh(e, maker) {
        // Applet 3: sealed once, with a key agreed on with the card's.
        Err((mut link, key)) => {
            let data = [
                pin.as_bytes(),
                puk.as_bytes(),
                &PAIRING_SECRET,
                &[3, 5],
                second.as_bytes(),
            ]
            .concat();
            let ours = Ephemeral::new().expect("random numbers");
            let sealed = seal_once(&ours.agree(&key), data);
            plain(
                &mut *link,
                0xFE,
                0,
                0,
                &[&[65], &ours.public()[..], &sealed].concat(),
            );
        }
        Ok(mut card) => {
            let data = [pin.as_bytes(), puk.as_bytes(), &[3, 5], second.as_bytes()].concat();
            card.command(0xFE, 0, &data).expect("the PINs");
        }
    }
}

/// Loads a BIP39 seed.
pub fn load(e: &Emulator, maker: &PublicKey, pin: &str, seed: &[u8]) {
    let mut card = fresh(e, maker).ok().expect("a card with a PIN");
    assert_eq!(card.pin(pin), Ok(Pin::Right));
    card.command(0xD0, 3, seed).expect("the seed");
}
