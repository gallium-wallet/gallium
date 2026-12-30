//! A Tangem card in memory, written from the SDK: what the app sends there
//! is what this takes, and what the app reads there is what this answers.
//!
//! What it only assumes, as the SDK does not say:
//! - which refusal comes first when several apply (here: encryption, then
//!   the access code, the card id, the passcode, the delay, the wallet);
//! - that a command encrypted with a key made from the wrong access code is
//!   answered 6AF1;
//! - that replies are encrypted whenever the command was, those of a
//!   security delay too, and that a refusal carries no data;
//! - how many wallets one part of the list holds;
//! - that a security delay counts down by one step at each repeat;
//! - the size of the UID and of the fast key B.
//!
//! From the author's card: five steps of derivation at most (6A88 beyond),
//! and a READ of the card answered whatever the access code.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use gallium_hw::Ui;
use gallium_nfc::{Error, Link, Reply};

use crate::crypto::{self, Key, Offer};
use crate::tlv::{self, Body, Fields};
use crate::{Cards, Pick};

/// Changes a reply before it is encrypted: (command, status word, data).
type Tamper = Box<dyn FnMut(u8, &mut u16, &mut Vec<u8>) + Send>;

pub struct Slot {
    pub status: u8,
    pub curve: &'static str,
    /// On other curves than secp256k1: only its public half is made up.
    pub master: Option<Xpriv>,
}

pub struct Mock {
    pub id: Vec<u8>,
    pub firmware: &'static str,
    pub settings: u32,
    pub slots: Vec<Slot>,
    /// Slots in one part of the list.
    pub part: usize,
    pub access_code: String,
    pub passcode: String,
    /// Older cards: READ too is refused without the access code.
    pub locked_read: Option<u16>,
    /// The status a wrong passcode gets.
    pub bad_passcode: u16,
    /// The least encryption (0, 1, 2) it takes commands with.
    pub encryption: u8,
    pub max_steps: usize,
    /// Security delays to come, in hundredths of a second each reply.
    pub delays: VecDeque<u16>,
    pub tamper: Option<Tamper>,
    /// Taken off the reader after so many more commands.
    pub leaves_after: Option<usize>,
    /// Every APDU, as on the air.
    pub air: Vec<Vec<u8>>,
    /// The commands understood: (instruction, encryption, fields).
    pub taken: Vec<(u8, u8, Vec<u8>)>,
    session: Option<(u8, Key)>,
    selected: bool,
}

pub const DEFAULT_ACCESS_CODE: &str = "000000";
pub const DEFAULT_PASSCODE: &str = "000";

pub fn hash(code: &str) -> [u8; 32] {
    sha256::Hash::hash(code.as_bytes()).to_byte_array()
}

impl Mock {
    /// As the author's card: firmware 6.33r, room for 20 wallets, wallet 0
    /// on secp256k1 (here from `words`), 1 to 4 on others, all backed up.
    pub fn new(words: &str) -> Mock {
        let slot = |status, curve| Slot {
            status,
            curve,
            master: None,
        };
        let mut slots = vec![Slot {
            master: Some(gallium_hw::testing::master(
                words,
                bitcoin::Network::Bitcoin,
            )),
            ..slot(0x82, "secp256k1")
        }];
        for curve in ["ed25519", "ed25519_slip0010", "bls12381_G2_AUG", "bip0340"] {
            slots.push(slot(0x82, curve));
        }
        slots.extend((5..20).map(|_| slot(0x81, "")));
        Mock {
            id: vec![0xEE; 8],
            firmware: "6.33r\0",
            settings: 0x00E0_3030,
            slots,
            part: 8,
            access_code: DEFAULT_ACCESS_CODE.into(),
            passcode: DEFAULT_PASSCODE.into(),
            locked_read: None,
            bad_passcode: 0x6AF2,
            encryption: 0,
            max_steps: 5,
            delays: VecDeque::new(),
            tamper: None,
            leaves_after: None,
            air: Vec::new(),
            taken: Vec::new(),
            session: None,
            selected: false,
        }
    }

    pub fn count(&self, ins: u8) -> usize {
        self.taken.iter().filter(|t| t.0 == ins).count()
    }

    fn answer(&mut self, apdu: &[u8]) -> (u16, Vec<u8>) {
        if apdu[..4] == [0x00, 0xA4, 0x04, 0x00] {
            assert_eq!(apdu[4], 8);
            self.selected = apdu[5..] == [0xA0, 0, 0, 8, 0x12, 1, 2, 8];
            self.session = None;
            return (if self.selected { 0x9000 } else { 0x6A82 }, Vec::new());
        }
        assert!(self.selected, "a command before SELECT");
        let [0x00, ins, p1, p2, 0x00, hi, lo, data @ ..] = apdu else {
            panic!("not an extended APDU of class 0");
        };
        assert_eq!(data.len(), usize::from(u16::from_be_bytes([*hi, *lo])));
        if *ins == 0xFF {
            assert_eq!(*p1, 0);
            return self.open_session(*p2, data);
        }
        assert_eq!(*p2, 0);
        if *p1 < self.encryption {
            return (0x6982, Vec::new());
        }
        let (plain, key) = match (*p1, &self.session) {
            (0, _) => (data.to_vec(), None),
            (mode, Some((agreed, key))) if mode == *agreed => {
                match crypto::unseal(key, data) {
                    Some(d) => (d.to_vec(), Some(key.clone())),
                    // Made from another access code.
                    None => return (0x6AF1, Vec::new()),
                }
            }
            _ => panic!("encrypted without a session"),
        };
        self.taken.push((*ins, *p1, plain.clone()));
        let (mut sw, mut out) = match self.run(*ins, &plain) {
            Ok(b) => (0x9000, b.bytes().to_vec()),
            Err((sw, b)) => (sw, b.bytes().to_vec()),
        };
        if let Some(t) = &mut self.tamper {
            t(*ins, &mut sw, &mut out);
        }
        match key {
            Some(k) if !out.is_empty() => (sw, crypto::seal(&k, &out)),
            _ => (sw, out),
        }
    }

    fn open_session(&mut self, mode: u8, data: &[u8]) -> (u16, Vec<u8>) {
        let f = Fields::parse(data).unwrap();
        let key_a = f.get(tlv::SESSION_KEY_A).unwrap();
        let uid = [0xDD; 16];
        let code = hash(&self.access_code);
        let (key_b, key) = match mode {
            1 => {
                assert_eq!(key_a.len(), 16);
                let a = Offer::Fast(zeroize::Zeroizing::new(key_a.try_into().unwrap()));
                (vec![0xBB; 16], a.accept(&[0xBB; 16], &uid, &code).unwrap())
            }
            2 => {
                let ours = Offer::strong().unwrap();
                (ours.key_a(), ours.accept(key_a, &uid, &code).unwrap())
            }
            _ => panic!("no such encryption"),
        };
        self.session = Some((mode, key));
        let reply = Body::new()
            .with(tlv::SESSION_KEY_B, &key_b)
            .with(tlv::UID, &uid);
        (0x9000, reply.bytes().to_vec())
    }

    fn run(&mut self, ins: u8, data: &[u8]) -> Result<Body, (u16, Body)> {
        let no = |sw| Err((sw, Body::new()));
        let f = Fields::parse(data).unwrap();
        let right = f.get(tlv::ACCESS_CODE) == Some(&hash(&self.access_code));
        let mode = f.get(tlv::MODE);
        if ins == 0xF2 && mode == Some(&[1]) {
            return match self.locked_read {
                Some(sw) if !right => no(sw),
                _ => Ok(self.card()),
            };
        }
        if !right {
            return no(0x6AF1);
        }
        if f.get(tlv::CARD_ID) != Some(&self.id) {
            return no(0x6A86);
        }
        if ins == 0xFB && f.get(tlv::PASSCODE) != Some(&hash(&self.passcode)) {
            return no(self.bad_passcode);
        }
        if let Some(left) = self.delays.pop_front() {
            return Err((0x9789, Body::new().with(tlv::PAUSE, &left.to_be_bytes())));
        }
        let index = f.number(tlv::WALLET_INDEX).unwrap().unwrap_or(0) as usize;
        let id = Body::new().with(tlv::CARD_ID, &self.id);
        if ins == 0xF2 && mode == Some(&[3]) {
            let to = self.slots.len().min(index + self.part);
            return Ok(
                (index..to).fold(id, |b, i| b.with(tlv::WALLET, self.wallet(i, None).bytes()))
            );
        }
        let path: Vec<ChildNumber> = f
            .get(tlv::PATH)
            .unwrap_or_default()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_be_bytes(*c).into())
            .collect();
        let Some(key) = self
            .slots
            .get(index)
            .and_then(|s| s.master)
            .filter(|_| path.len() <= self.max_steps)
            .map(|m| m.derive_priv(&Secp256k1::new(), &path).unwrap())
        else {
            return no(0x6A88);
        };
        match (ins, mode) {
            (0xF2, Some(&[2])) => Ok(id.and(&self.wallet(index, Some(&key)))),
            (0xFB, None) => {
                assert_eq!(f.get(tlv::HASH_SIZE), Some(&[32][..]));
                let hashes = f.get(tlv::HASHES).unwrap();
                assert!((1..=10).contains(&(hashes.len() / 32)) && hashes.len().is_multiple_of(32));
                let sigs: Vec<u8> = hashes
                    .chunks(32)
                    .flat_map(|h| sign_high(h, &key.private_key))
                    .collect();
                Ok(id.with(tlv::SIGNATURES, &sigs).with(0x63, &[0, 0, 0, 1]))
            }
            _ => no(0x6D00),
        }
    }

    fn card(&self) -> Body {
        let data = Body::new()
            .with(0x81, &[0, 1])
            .with(0x82, &[0x07, 0xE9, 7, 2])
            .with(tlv::ISSUER_NAME, b"TEST ISSUER\0");
        let mut b = Body::new()
            .with(tlv::CARD_ID, &self.id)
            .with(tlv::STATUS, &[2])
            .with(tlv::FIRMWARE, self.firmware.as_bytes())
            .with(tlv::SETTINGS, &self.settings.to_be_bytes())
            .with(tlv::CARD_DATA, data.bytes())
            .with(tlv::SIGNING_METHOD, &[0])
            .with(tlv::SECURITY_DELAY, &1500u16.to_be_bytes())
            .with(tlv::WALLETS_COUNT, &[self.slots.len() as u8])
            .with(tlv::BACKUP_STATUS, &[2])
            .with(tlv::BACKUP_COUNT, &[1]);
        if self.access_code == DEFAULT_ACCESS_CODE {
            b = b.with(tlv::ACCESS_CODE_IS_DEFAULT, &[1]);
        }
        if self.passcode == DEFAULT_PASSCODE {
            b = b.with(tlv::PASSCODE_IS_DEFAULT, &[1]);
        }
        b
    }

    fn wallet(&self, index: usize, derived: Option<&Xpriv>) -> Body {
        let s = &self.slots[index];
        let b = Body::new()
            .with(tlv::STATUS, &[s.status])
            .with(tlv::WALLET_INDEX, &[index as u8]);
        if matches!(s.status, 1 | 3 | 0x81 | 0x83) {
            return b;
        }
        let b = b.with(tlv::CURVE, s.curve.as_bytes());
        match derived.or(s.master.as_ref()) {
            Some(k) => b
                .with(
                    tlv::WALLET_KEY,
                    &k.private_key.public_key(&Secp256k1::new()).serialize(),
                )
                .with(tlv::CHAIN_CODE, k.chain_code.as_bytes()),
            None => b.with(tlv::WALLET_KEY, &[index as u8; 32]),
        }
    }
}

/// A signature with a high S: valid, but no network relays it.
fn sign_high(hash: &[u8], key: &SecretKey) -> [u8; 64] {
    let digest = Message::from_digest(hash.try_into().unwrap());
    let mut sig = Secp256k1::new()
        .sign_ecdsa(&digest, key)
        .serialize_compact();
    let s = SecretKey::from_slice(&sig[32..]).unwrap().negate();
    sig[32..].copy_from_slice(&s.secret_bytes());
    sig
}

/// The card, held by the test and by the driver.
#[derive(Clone)]
pub struct Shared(Arc<Mutex<Mock>>);

impl Shared {
    pub fn new(m: Mock) -> Shared {
        Shared(Arc::new(Mutex::new(m)))
    }

    pub fn get(&self) -> MutexGuard<'_, Mock> {
        self.0.lock().unwrap()
    }
}

impl Link for Shared {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        let mut m = self.get();
        if let Some(n) = &mut m.leaves_after {
            *n = n.checked_sub(1).ok_or(Error::Removed)?;
        }
        m.air.push(apdu.to_vec());
        let (sw, data) = m.answer(apdu);
        Ok(Reply { data, sw })
    }
}

/// Some other card: every command gets this status.
pub struct Stranger(pub u16);

impl Link for Stranger {
    fn transmit(&mut self, _: &[u8]) -> Result<Reply, Error> {
        Ok(Reply {
            data: Vec::new(),
            sw: self.0,
        })
    }
}

/// A security key on USB, a card that never leaves: as [`Stranger`].
struct SecurityKey(Stranger);

impl Link for SecurityKey {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        self.0.transmit(apdu)
    }

    fn contactless(&self) -> bool {
        false
    }
}

/// A security key and a reader with a stranger's card on it first, if told
/// so, then the mock.
pub struct Rack {
    pub card: Shared,
    pub stranger: bool,
}

impl Cards for Rack {
    fn find(&self, ui: &dyn Ui, pick: Pick) -> Result<(), Error> {
        if self.stranger
            && (pick(Box::new(SecurityKey(Stranger(0x6A82))))? || pick(Box::new(Stranger(0x6A82)))?)
        {
            return Ok(());
        }
        loop {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            match pick(Box::new(self.card.clone())) {
                Ok(true) => return Ok(()),
                // Taken off, and put back for good.
                Err(Error::Removed) => self.card.get().leaves_after = None,
                Ok(false) => return Err(Error::Cancelled),
                Err(e) => return Err(e),
            }
        }
    }

    fn each(&self, f: &mut dyn FnMut(Box<dyn Link>)) {
        if self.stranger {
            f(Box::new(Stranger(0x6A82)));
        } else {
            f(Box::new(self.card.clone()));
        }
    }
}

/// `path` as text.
pub fn path(s: &str) -> DerivationPath {
    s.parse().unwrap()
}
