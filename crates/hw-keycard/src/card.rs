//! One session with a Keycard: selecting its applet, its certificate, the
//! secure channel, the PIN, its keys and signatures.
//!
//! The protocol is from Keycard's own applet (`SOURCES.md`). A path is
//! always given in full, from the master: the card keeps no current key.

use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::{Hash, HashEngine, sha256};
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId, Signature};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, schnorr};
use bitcoin::{NetworkKind, TapTweakHash};
use gallium_nfc::{Link, Reply, apdu};
use zeroize::Zeroizing;

use crate::channel::{CLA, Channel, Ephemeral, LABEL, random};

/// The first Keycard applet on a card.
pub const APP_ID: &[u8] = &[0xA0, 0x00, 0x00, 0x08, 0x04, 0x00, 0x01, 0x01, 0x01];

/// The key that signs the certificates of the cards Keycard makes.
pub const MAKER: [u8; 33] = [
    0x02, 0x9a, 0xb9, 0x9e, 0xe1, 0xe7, 0xa7, 0x1b, 0xdf, 0x45, 0xb3, 0xf9, 0xc5, 0x8c, 0x99, 0x86,
    0x6f, 0xf1, 0x29, 0x4d, 0x2c, 0x1e, 0x30, 0x4e, 0x22, 0x8a, 0x86, 0xe1, 0x0c, 0x33, 0x43, 0x50,
    0x1c,
];

/// The pairing secret nearly every wallet sets the first channel up with:
/// PBKDF2-HMAC-SHA-256 of "KeycardDefaultPairing", salted with "Keycard
/// Pairing Password Salt", 50 000 rounds. It is public: the pairing keeps
/// nobody out, the PIN does.
pub const PAIRING_SECRET: [u8; 32] = [
    0x67, 0x5d, 0xea, 0xbb, 0x0d, 0x7c, 0x72, 0x4b, 0x4a, 0x36, 0xca, 0xad, 0x0e, 0x28, 0x08, 0x26,
    0x15, 0x9e, 0x89, 0x88, 0x6f, 0x70, 0x82, 0x53, 0x5d, 0x43, 0x1e, 0x92, 0x48, 0x48, 0xbc, 0xf1,
];

/// The longest path the applet derives.
pub const MAX_STEPS: usize = 10;
pub const PIN_LENGTH: usize = 6;

const INS_OPEN: u8 = 0x10;
const INS_AUTHENTICATE: u8 = 0x11;
const INS_PAIR: u8 = 0x12;
const INS_UNPAIR: u8 = 0x13;
const INS_IDENTIFY: u8 = 0x14;
const INS_VERIFY_PIN: u8 = 0x20;
const INS_SIGN: u8 = 0xC0;
const INS_EXPORT: u8 = 0xC2;

/// P1 of SIGN and EXPORT: the path is in the command.
const DERIVE: u8 = 0x01;
const PUBLIC: u8 = 0x01;
const PUBLIC_WITH_CHAIN: u8 = 0x02;
const ECDSA: u8 = 0x00;
const SCHNORR: u8 = 0x03;

/// The pairing place for this session only.
const EPHEMERAL: u8 = 0x01;
const EPHEMERAL_PLACE: u8 = 0xFF;

const OK: u16 = 0x9000;
const CERTIFICATE: usize = 98;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("cancelled")]
    Cancelled,
    #[error(
        "the card was taken off the reader too soon: hold it there until the signer is done, and try again"
    )]
    Removed,
    #[error("{0}")]
    Reader(String),
    #[error("the system gives no random numbers")]
    NoRandomness,
    #[error("the card's reply is not as it should be: {0}")]
    BadReply(&'static str),
    #[error("the card refused to {0} (status {1:04X})")]
    Refused(&'static str, u16),
    #[error("this card is not a genuine Keycard: its certificate is not one of its maker's")]
    NotGenuine,
    #[error("{0}")]
    Unusable(String),
}

impl From<gallium_nfc::Error> for Error {
    fn from(e: gallium_nfc::Error) -> Error {
        match e {
            gallium_nfc::Error::Cancelled => Error::Cancelled,
            gallium_nfc::Error::Removed => Error::Removed,
            e => Error::Reader(e.to_string()),
        }
    }
}

fn unusable(why: &str) -> Error {
    Error::Unusable(why.into())
}

fn blocked() -> Error {
    unusable(
        "this Keycard is blocked after too many wrong PINs: unblock it with its PUK in the wallet or Keycard Shell that set it up",
    )
}

fn not_set_up() -> Error {
    unusable(
        "this Keycard is not set up yet: give it a PIN and a key with a Keycard Shell or a wallet that sets Keycards up",
    )
}

/// BER fields as the applet writes them: a tag of one byte, a length of
/// one (after `81` from 128 on), the value.
struct Fields<'a>(&'a [u8]);

impl<'a> Iterator for Fields<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (tag, len, rest) = match self.0 {
            [tag, 0x81, len, rest @ ..] => (*tag, *len, rest),
            [tag, len @ 0..=0x7F, rest @ ..] => (*tag, *len, rest),
            _ => return None,
        };
        let (value, rest) = rest.split_at_checked(len.into())?;
        self.0 = rest;
        Some((tag, value))
    }
}

/// The value of the one field `data` is.
fn whole(data: &[u8], tag: u8) -> Option<&[u8]> {
    let mut f = Fields(data);
    f.next()
        .filter(|(t, _)| *t == tag && f.0.is_empty())
        .map(|(_, v)| v)
}

/// What tells the two generations apart.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Generation {
    /// Applets 3.x: a pairing, then the first channel with this key.
    First { key: PublicKey },
    /// Applets 4.x: the second channel, with a certificate.
    Second {
        certificate: [u8; CERTIFICATE],
        tries: u8,
        /// The key is of a scheme that hardens every step its own way.
        lee: bool,
    },
}

/// What the card says of itself when its applet is selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub version: (u8, u8),
    /// It has a PIN.
    pub set_up: bool,
    /// It holds a key.
    pub has_key: bool,
    generation: Generation,
}

/// A card's answer to SELECT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selected {
    /// An applet 3.x without a PIN: it says no more than that.
    Fresh,
    Known(Info),
}

impl Selected {
    pub fn parse(data: &[u8]) -> Result<Selected, Error> {
        let bad = Error::BadReply("what it says of itself");
        if whole(data, 0x80).is_some() {
            return Ok(Selected::Fresh);
        }
        let mut version = None;
        let (mut key, mut key_uid, mut certificate, mut status) = (None, None, None, None);
        for (tag, value) in Fields(whole(data, 0xA4).ok_or(bad.clone())?) {
            match tag {
                0x80 => key = Some(value),
                // The first number is the version, a second the places
                // left for pairings.
                0x02 if version.is_none() => version = Some(value),
                0x8E => key_uid = Some(value),
                0x8A => certificate = Some(value),
                0x8C => status = Some(value),
                _ => {}
            }
        }
        let &[major, minor] = version.ok_or(bad.clone())? else {
            return Err(bad);
        };
        let mut set_up = true;
        let generation = if major < 4 {
            Generation::First {
                key: key
                    .and_then(|k| PublicKey::from_slice(k).ok())
                    .ok_or(bad.clone())?,
            }
        } else {
            let &[status] = status.ok_or(bad.clone())? else {
                return Err(bad);
            };
            set_up = status & 0x10 != 0;
            Generation::Second {
                certificate: certificate
                    .and_then(|c| c.try_into().ok())
                    .ok_or(bad.clone())?,
                tries: status & 0x0F,
                lee: status & 0x20 != 0,
            }
        };
        Ok(Selected::Known(Info {
            version: (major, minor),
            set_up,
            has_key: !key_uid.ok_or(bad)?.is_empty(),
            generation,
        }))
    }
}

impl Info {
    /// An error if Gallium cannot work with the card as it is.
    fn usable(&self) -> Result<(), Error> {
        let (major, minor) = self.version;
        if self.version < (3, 1) {
            return Err(Error::Unusable(format!(
                "this Keycard's applet is {major}.{minor}: Gallium needs 3.1 or later"
            )));
        }
        if !self.set_up {
            return Err(not_set_up());
        }
        if !self.has_key {
            return Err(unusable(
                "this Keycard has no key yet: put one on it with a Keycard Shell or a wallet that sets Keycards up",
            ));
        }
        match self.generation {
            Generation::Second { lee: true, .. } => Err(unusable(
                "this Keycard's key was made for another network's scheme: it gives no Bitcoin wallet",
            )),
            Generation::Second { tries: 0, .. } => Err(blocked()),
            _ => Ok(()),
        }
    }

    /// Whether it signs for taproot.
    pub fn taproot(&self) -> bool {
        self.version >= (4, 0)
    }
}

/// The key a certificate is of, if `makers` signed it.
fn certified(certificate: &[u8; CERTIFICATE], makers: &[PublicKey]) -> Result<PublicKey, Error> {
    let (key, signature) = certificate.split_at(33);
    let secp = Secp256k1::verification_only();
    let digest = Message::from_digest(sha256::Hash::hash(key).to_byte_array());
    // The signature's last byte says which of the keys that fit it is the
    // maker's.
    let maker = RecoveryId::from_i32(signature[64].into())
        .and_then(|id| RecoverableSignature::from_compact(&signature[..64], id))
        .and_then(|s| secp.recover_ecdsa(&digest, &s))
        .map_err(|_| Error::NotGenuine)?;
    if !makers.contains(&maker) {
        return Err(Error::NotGenuine);
    }
    PublicKey::from_slice(key).map_err(|_| Error::NotGenuine)
}

/// Checks a signature the card made with its certified key, which unlike
/// those of [`Card::sign_ecdsa`] may have a high S.
fn check_certified(key: &PublicKey, digest: [u8; 32], der: &[u8]) -> Result<(), Error> {
    let mut signature = Signature::from_der(der)
        .map_err(|_| Error::BadReply("the signature of its certificate's key"))?;
    signature.normalize_s();
    Secp256k1::verification_only()
        .verify_ecdsa(&Message::from_digest(digest), &signature, key)
        .map_err(|_| Error::NotGenuine)
}

/// The key and chain code at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Node {
    key: PublicKey,
    chain: Option<[u8; 32]>,
}

/// The reply to EXPORT KEY.
fn parse_key(data: &[u8], with_chain: bool) -> Result<Node, Error> {
    let bad = Error::BadReply("a public key");
    let mut node = (None, None);
    for (tag, value) in Fields(whole(data, 0xA1).ok_or(bad.clone())?) {
        match tag {
            0x80 => node.0 = PublicKey::from_slice(value).ok(),
            0x82 => node.1 = value.try_into().ok(),
            // It must never answer with a private one.
            _ => return Err(bad),
        }
    }
    match node {
        (Some(key), chain) if chain.is_some() == with_chain => Ok(Node { key, chain }),
        _ => Err(bad),
    }
}

/// The reply to SIGN: the key it signed with, and what follows.
fn parse_signed(data: &[u8]) -> Result<(PublicKey, &[u8]), Error> {
    let mut f = Fields(whole(data, 0xA0).ok_or(Error::BadReply("a signature"))?);
    match f.next() {
        Some((0x80, key)) => Ok((
            PublicKey::from_slice(key).map_err(|_| Error::BadReply("the key it signed with"))?,
            f.0,
        )),
        _ => Err(Error::BadReply("a signature")),
    }
}

fn path_bytes(path: &DerivationPath) -> Result<Vec<u8>, Error> {
    if path.len() > MAX_STEPS {
        return Err(Error::Unusable(format!(
            "a Keycard derives at most {MAX_STEPS} steps: it has no key at {path}"
        )));
    }
    Ok(path
        .into_iter()
        .flat_map(|c| u32::from(*c).to_be_bytes())
        .collect())
}

/// What came of a PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    Right,
    /// Wrong, with so many tries left.
    Wrong(u8),
}

/// A Keycard on a reader, set up and genuine.
pub struct Card {
    link: Box<dyn Link>,
    info: Info,
    channel: Option<Channel>,
    /// The pairing's place on the card, to be given back.
    place: Option<u8>,
}

impl std::fmt::Debug for Card {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Card").field("info", &self.info).finish()
    }
}

/// Selects the applet: `None` if the card has none.
pub fn select(link: &mut dyn Link) -> Result<Option<Vec<u8>>, gallium_nfc::Error> {
    let r = link.transmit(&apdu(0x00, 0xA4, 0x04, 0x00, APP_ID, Some(256)))?;
    Ok(r.ok().then_some(r.data))
}

impl Card {
    /// The card that answered SELECT with `selected`, once it is known to
    /// be usable and genuine: a key of `makers` signed its certificate.
    pub fn new(
        link: Box<dyn Link>,
        selected: Selected,
        makers: &[PublicKey],
    ) -> Result<Card, Error> {
        let Selected::Known(info) = selected else {
            return Err(not_set_up());
        };
        info.usable()?;
        Card::genuine(link, info, makers)
    }

    /// [`Card::new`] for a card usable or not.
    pub(crate) fn genuine(
        mut link: Box<dyn Link>,
        info: Info,
        makers: &[PublicKey],
    ) -> Result<Card, Error> {
        match &info.generation {
            Generation::First { .. } => {
                let challenge = random::<32>()?;
                let r = link.transmit(&apdu(CLA, INS_IDENTIFY, 0, 0, &*challenge, Some(256)))?;
                match r.sw {
                    OK => {}
                    // It has no certificate.
                    0x6985 | 0x6D00 => return Err(Error::NotGenuine),
                    sw => return Err(Error::Refused("say what it is", sw)),
                }
                let mut f = Fields(whole(&r.data, 0xA0).ok_or(Error::NotGenuine)?);
                let certificate = match f.next() {
                    Some((0x8A, c)) => c.try_into().map_err(|_| Error::NotGenuine)?,
                    _ => return Err(Error::NotGenuine),
                };
                let key = certified(&certificate, makers)?;
                check_certified(&key, *challenge, f.0)?;
            }
            // Its key signs when the channel opens.
            Generation::Second { certificate, .. } => {
                certified(certificate, makers)?;
            }
        }
        Ok(Card {
            link,
            info,
            channel: None,
            place: None,
        })
    }

    pub fn info(&self) -> &Info {
        &self.info
    }

    /// PIN tries left, where the card says so without its channel.
    pub fn tries(&self) -> Option<u8> {
        match self.info.generation {
            Generation::First { .. } => None,
            Generation::Second { tries, .. } => Some(tries),
        }
    }

    /// A command before the channel is open.
    fn plain(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<Reply, Error> {
        Ok(self
            .link
            .transmit(&apdu(CLA, ins, p1, p2, data, Some(256)))?)
    }

    /// A command through the channel: the reply's data and status.
    fn send(
        &mut self,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, u16), Error> {
        let closed = Error::BadReply("its secure channel is closed");
        // Taken out: after any failure it is of no more use.
        let mut channel = self.channel.take().ok_or(closed.clone())?;
        let command = channel.seal(ins, p1, p2, data);
        let r = self.link.transmit(&command)?;
        if !r.ok() {
            return Err(Error::Refused("go on in its secure channel", r.sw));
        }
        let out = channel.open(&r).ok_or(closed)?;
        self.channel = Some(channel);
        Ok(out)
    }

    /// [`Card::send`] for a command that must succeed; `what` it does.
    fn ask(
        &mut self,
        what: &'static str,
        ins: u8,
        p2: u8,
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self.send(ins, DERIVE, p2, data)? {
            (data, OK) => Ok(data),
            (_, sw) => Err(Error::Refused(what, sw)),
        }
    }

    /// A command that sets a card up.
    #[cfg(feature = "emulator")]
    pub fn command(&mut self, ins: u8, p1: u8, data: &[u8]) -> Result<(), Error> {
        if self.channel.is_none() {
            self.open()?;
        }
        match self.send(ins, p1, 0, data)?.1 {
            OK => Ok(()),
            sw => Err(Error::Refused("be set up", sw)),
        }
    }

    /// Pairs with the card: the pairing's place and key. From applet 3.2 on
    /// for this session only; before, in one of its hundred places, given back
    /// as soon as the PIN is right.
    fn pair(&mut self) -> Result<(u8, Zeroizing<[u8; 32]>), Error> {
        let hash = |part: &[u8]| {
            let mut e = sha256::Hash::engine();
            e.input(&PAIRING_SECRET);
            e.input(part);
            sha256::Hash::from_engine(e).to_byte_array()
        };
        let ephemeral = self.info.version >= (3, 2);
        let challenge = random::<32>()?;
        let how = if ephemeral { EPHEMERAL } else { 0 };
        let r = self.plain(INS_PAIR, 0, how, &*challenge)?;
        match r.sw {
            OK => {}
            0x6A84 => {
                return Err(unusable(
                    "this Keycard has no place left for another pairing: remove a pairing in a wallet that manages them",
                ));
            }
            sw => return Err(Error::Refused("pair", sw)),
        }
        let (proof, theirs) = r
            .data
            .split_first_chunk::<32>()
            .filter(|(_, t)| t.len() == 32)
            .ok_or(Error::BadReply("its pairing"))?;
        if *proof != hash(&*challenge) {
            return Err(unusable(
                "this Keycard was set up with a pairing password of its own, which Gallium cannot use",
            ));
        }
        let r = self.plain(INS_PAIR, 1, 0, &hash(theirs))?;
        if !r.ok() {
            return Err(Error::Refused("pair", r.sw));
        }
        let (place, salt) = r
            .data
            .split_first()
            .filter(|(_, s)| s.len() == 32)
            .ok_or(Error::BadReply("its pairing"))?;
        Ok((*place, Zeroizing::new(hash(salt))))
    }

    /// Opens the secure channel.
    fn open(&mut self) -> Result<(), Error> {
        let ours = Ephemeral::new()?;
        match self.info.generation.clone() {
            Generation::First { key } => {
                let (place, pairing) = self.pair()?;
                let r = self.plain(INS_OPEN, place, 0, &ours.public())?;
                if !r.ok() {
                    return Err(Error::Refused("open a secure channel", r.sw));
                }
                let (salt, iv) = r
                    .data
                    .split_first_chunk::<32>()
                    .ok_or(Error::BadReply("its secure channel"))?;
                let iv = iv
                    .try_into()
                    .map_err(|_| Error::BadReply("its secure channel"))?;
                self.channel = Some(Channel::first(&ours.agree(&key), &pairing, salt, iv));
                // Each shows the other that it has the keys.
                let (reply, sw) = self.send(INS_AUTHENTICATE, 0, 0, &*random::<32>()?)?;
                if sw != OK || reply.len() != 32 {
                    return Err(Error::Refused("open a secure channel", sw));
                }
                self.place = (place != EPHEMERAL_PLACE).then_some(place);
            }
            Generation::Second { certificate, .. } => {
                let salt = random::<32>()?;
                let public = ours.public();
                let r = self.plain(INS_OPEN, 0, 0, &[&salt[..], &public].concat())?;
                if !r.ok() {
                    return Err(Error::Refused("open a secure channel", r.sw));
                }
                let (theirs, der) = r
                    .data
                    .split_at_checked(65)
                    .ok_or(Error::BadReply("its secure channel"))?;
                let mut e = sha256::Hash::engine();
                for part in [LABEL, &*salt, &public, theirs] {
                    e.input(part);
                }
                // The certificate itself was checked in `new`.
                let certified =
                    PublicKey::from_slice(&certificate[..33]).map_err(|_| Error::NotGenuine)?;
                let transcript = sha256::Hash::from_engine(e).to_byte_array();
                check_certified(&certified, transcript, der)?;
                let theirs = PublicKey::from_slice(theirs)
                    .map_err(|_| Error::BadReply("its secure channel"))?;
                self.channel = Some(Channel::second(&ours.agree(&theirs), &salt));
            }
        }
        Ok(())
    }

    /// Tries a PIN ([`PIN_LENGTH`] digits), opening the channel first.
    pub fn pin(&mut self, pin: &str) -> Result<Pin, Error> {
        if self.channel.is_none() {
            self.open()?;
        }
        match self.send(INS_VERIFY_PIN, 0, 0, pin.as_bytes())?.1 {
            OK => {}
            0x63C0 => return Err(blocked()),
            sw @ 0x63C1..=0x63CF => return Ok(Pin::Wrong((sw & 0x0F) as u8)),
            sw => return Err(Error::Refused("take the PIN", sw)),
        }
        if let Some(place) = self.place.take() {
            // The channel stays open; only the place is free again. That
            // it is not is no reason to stop.
            let _ = self.send(INS_UNPAIR, place, 0, &[])?;
        }
        Ok(Pin::Right)
    }

    fn node(&mut self, path: &DerivationPath, with_chain: bool) -> Result<Node, Error> {
        let how = if with_chain {
            PUBLIC_WITH_CHAIN
        } else {
            PUBLIC
        };
        let reply = self.ask("give a public key", INS_EXPORT, how, &path_bytes(path)?)?;
        parse_key(&reply, with_chain)
    }

    /// The fingerprint of the key at `path`.
    pub fn fingerprint(&mut self, path: &DerivationPath) -> Result<Fingerprint, Error> {
        let key = self.node(path, false)?.key;
        Ok(xpub(0, Fingerprint::default(), FIRST, key, [0; 32]).fingerprint())
    }

    /// The extended key at `path`, which is not empty.
    pub fn xpub(&mut self, path: &DerivationPath) -> Result<Xpub, Error> {
        let steps: &[ChildNumber] = path.as_ref();
        let (last, parent) = steps
            .split_last()
            .ok_or_else(|| unusable("a Keycard does not give its master key's chain code"))?;
        let parent = self.fingerprint(&DerivationPath::from(parent))?;
        let node = self.node(path, true)?;
        let chain = node.chain.ok_or(Error::BadReply("a public key"))?;
        // At most ten steps, checked for the command.
        Ok(xpub(path.len() as u8, parent, *last, node.key, chain))
    }

    /// Signs with the key at `path`: that key, and a signature by it.
    pub fn sign_ecdsa(
        &mut self,
        path: &DerivationPath,
        digest: &Message,
    ) -> Result<(PublicKey, Signature), Error> {
        let data = [&digest.as_ref()[..], &path_bytes(path)?].concat();
        let reply = self.ask("sign", INS_SIGN, ECDSA, &data)?;
        let (key, der) = parse_signed(&reply)?;
        let mut signature = Signature::from_der(der).map_err(|_| Error::BadReply("a signature"))?;
        signature.normalize_s();
        Secp256k1::verification_only()
            .verify_ecdsa(digest, &signature, &key)
            .map_err(|_| Error::BadReply("a signature that does not verify"))?;
        Ok((key, signature))
    }

    /// Signs for a taproot output without scripts whose internal key is the
    /// one at `path`: that key, and a signature by the output's.
    pub fn sign_taproot(
        &mut self,
        path: &DerivationPath,
        internal: &bitcoin::XOnlyPublicKey,
        digest: &Message,
    ) -> Result<(PublicKey, schnorr::Signature), Error> {
        let tweak = TapTweakHash::from_key_and_tweak(*internal, None).to_byte_array();
        let data = [&digest.as_ref()[..], &tweak, &path_bytes(path)?].concat();
        let reply = self.ask("sign", INS_SIGN, SCHNORR, &data)?;
        let (key, rest) = parse_signed(&reply)?;
        let signature = whole(rest, 0x88)
            .and_then(|s| schnorr::Signature::from_slice(s).ok())
            .ok_or(Error::BadReply("a signature"))?;
        Ok((key, signature))
    }
}

const FIRST: ChildNumber = ChildNumber::Normal { index: 0 };

fn xpub(
    depth: u8,
    parent_fingerprint: Fingerprint,
    child_number: ChildNumber,
    public_key: PublicKey,
    chain: [u8; 32],
) -> Xpub {
    Xpub {
        network: NetworkKind::Main,
        depth,
        parent_fingerprint,
        child_number,
        public_key,
        chain_code: ChainCode::from(chain),
    }
}

/// The parsers behind the secure channel, which made-up replies do not
/// reach.
#[doc(hidden)]
pub fn fuzz_reply(data: &[u8]) {
    let _ = Selected::parse(data);
    let _ = parse_key(data, false);
    let _ = parse_key(data, true);
    if let Ok((_, rest)) = parse_signed(data) {
        let _ = whole(rest, 0x88);
        let _ = Signature::from_der(rest);
    }
    if let Some(c) = data.first_chunk() {
        let _ = certified(c, &[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields() {
        let all = |d| Fields(d).collect::<Vec<_>>();
        assert_eq!(all(&[1, 0, 2, 1, 9]), [(1, &[][..]), (2, &[9][..])]);
        assert_eq!(all(&[1, 0x81, 1, 7]), [(1, &[7][..])]);
        // Cut short, or a length of another form.
        assert_eq!(all(&[1]), []);
        assert_eq!(all(&[1, 2, 0]), []);
        assert_eq!(all(&[1, 0x81]), []);
        assert_eq!(all(&[1, 0x82, 0, 1, 7]), []);
        assert_eq!(whole(&[1, 1, 7], 1), Some(&[7][..]));
        assert_eq!(whole(&[1, 1, 7, 0], 1), None);
        assert_eq!(whole(&[1, 1, 7], 2), None);
    }

    /// The pairing secret is what its comment says.
    #[test]
    fn pairing_secret() {
        use bitcoin::hashes::{Hmac, HmacEngine};
        let start = HmacEngine::<sha256::Hash>::new(b"KeycardDefaultPairing");
        let mac = |parts: &[&[u8]]| {
            let mut e = start.clone();
            parts.iter().for_each(|p| e.input(p));
            Hmac::from_engine(e).to_byte_array()
        };
        let mut u = mac(&[b"Keycard Pairing Password Salt", &1u32.to_be_bytes()]);
        let mut out = u;
        for _ in 1..50_000 {
            u = mac(&[&u]);
            out.iter_mut().zip(u).for_each(|(o, u)| *o ^= u);
        }
        assert_eq!(out, PAIRING_SECRET);
    }

    #[test]
    fn maker_is_a_key() {
        assert!(PublicKey::from_slice(&MAKER).is_ok());
    }
}
