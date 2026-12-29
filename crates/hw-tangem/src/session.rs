//! A session with one card: its commands, the codes they carry, the
//! encryption around them and the waits the card imposes.
//!
//! The rule for codes is kept in one place, [`Session::command`]: a command
//! that carries a code its owner chose goes out only inside the strongest
//! encryption there is, whatever the card asks for.

use std::time::{Duration, Instant};

use bitcoin::bip32::{DerivationPath, Xpub};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{Message, Secp256k1, VerifyOnly};
use gallium_hw::{Prompt, Ui};
use gallium_nfc::{Link, Reply};
use zeroize::Zeroizing;

use crate::crypto::{self, Key, Offer};
use crate::data::{Card, Firmware, Node, Wallet};
use crate::tlv::{self, Body, Fields};

/// The id of Tangem's applet.
const APP_ID: [u8; 8] = [0xA0, 0x00, 0x00, 0x08, 0x12, 0x01, 0x02, 0x08];

const READ: u8 = 0xF2;
const SIGN: u8 = 0xFB;
const OPEN_SESSION: u8 = 0xFF;

/// What a READ is to read ([`tlv::MODE`]).
const READ_CARD: u8 = 1;
const READ_WALLET: u8 = 2;
const READ_WALLETS: u8 = 3;

/// Most hashes the card takes in one SIGN.
const MAX_HASHES: usize = 10;

/// Steps of the longest path known to work (measured by Gallium's author
/// on firmware 6.33): only for the message, a card may do more.
const KNOWN_STEPS: usize = 5;

mod sw {
    pub const OK: u16 = 0x9000;
    /// A security delay is running: send the command again.
    pub const PAUSE: u16 = 0x9789;
    pub const NEEDS_ENCRYPTION: u16 = 0x6982;
    pub const BAD_STATE: u16 = 0x6985;
    pub const BAD_PARAMS: u16 = 0x6A86;
    pub const NO_WALLET: u16 = 0x6A88;
    pub const BAD_ACCESS_CODE: u16 = 0x6AF1;
    pub const BAD_PASSCODE: u16 = 0x6AF2;
    pub const NO_SUCH_COMMAND: u16 = 0x6D00;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("cancelled")]
    Cancelled,
    #[error(
        "the card was taken off the reader too soon: hold it there until the signer is done, and try again"
    )]
    Removed,
    #[error("{0}")]
    Reader(gallium_nfc::Error),
    #[error("the card's reply is unreadable: {0}")]
    BadReply(&'static str),
    #[error("another card answered: keep one card on the reader until done")]
    OtherCard,
    #[error("the card does not take the access code")]
    AccessCode,
    #[error("the card does not take the passcode")]
    Passcode,
    #[error("the card refused ({}) right after the access code: it may be wrong", status(*.0))]
    AfterAccessCode(u16),
    #[error("{}", no_key(.0))]
    NoKey(DerivationPath),
    #[error("the card refused: {}", status(*.0))]
    Refused(u16),
    #[error("the card still makes us wait: try again later")]
    StillWaiting,
    #[error("{0}")]
    Unusable(&'static str),
    #[error(
        "this Tangem card is too old to be used here: its firmware {0} cannot derive keys (BIP32), 4.39 is the first that can"
    )]
    OldFirmware(String),
    #[error("the card made a signature that does not verify")]
    BadSignature,
    #[error("this computer gives no random numbers")]
    NoRandomness,
}

impl From<gallium_nfc::Error> for Error {
    fn from(e: gallium_nfc::Error) -> Error {
        match e {
            gallium_nfc::Error::Removed => Error::Removed,
            gallium_nfc::Error::Cancelled => Error::Cancelled,
            e => Error::Reader(e),
        }
    }
}

fn status(sw: u16) -> String {
    let what = match sw {
        sw::NEEDS_ENCRYPTION => "it does not take our encryption, ",
        sw::BAD_STATE => "it cannot do that now, ",
        sw::BAD_PARAMS => "it does not take the command, ",
        sw::NO_WALLET => "it has no such wallet, ",
        sw::NO_SUCH_COMMAND => "it does not know the command, ",
        _ => "",
    };
    format!("{what}status {sw:04X}")
}

fn no_key(path: &DerivationPath) -> String {
    let steps = path.len();
    if steps > KNOWN_STEPS {
        format!(
            "the card has no key at {path}: Tangem cards are known to reach {KNOWN_STEPS} steps deep, and this path has {steps}"
        )
    } else {
        format!("the card has no key at {path}")
    }
}

/// An access code or a passcode: what the card knows it by, its SHA-256.
struct Code {
    hash: Key,
    /// Its owner's choice, not the default everyone knows.
    secret: bool,
}

/// The two codes, by what they are when nobody set one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeKind {
    Access,
    Passcode,
}

impl CodeKind {
    fn default(self) -> &'static str {
        match self {
            CodeKind::Access => "000000",
            CodeKind::Passcode => "000",
        }
    }

    fn code(self, text: &str) -> Code {
        Code {
            hash: Zeroizing::new(sha256::Hash::hash(text.as_bytes()).to_byte_array()),
            secret: text != self.default(),
        }
    }
}

/// How commands go over the air, weakest first. The numbers are the
/// protocol's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Encryption {
    None = 0,
    Fast = 1,
    Strong = 2,
}

/// Asks for a code; `true` after one that was no good.
pub type AskCode<'a> = &'a mut dyn FnMut(bool) -> Result<Zeroizing<String>, Error>;

pub struct Session<'a> {
    link: Box<dyn Link + 'a>,
    ui: &'a dyn Ui,
    /// How long a command may be put off, where nobody can cancel.
    patience: Option<Duration>,
    access_code: Code,
    passcode: Code,
    encryption: Encryption,
    /// The key in use; `None` with encryption: to be agreed on.
    key: Option<Key>,
    card: Option<Card>,
    /// Keys the card gave: (wallet, path, key).
    derived: Vec<(u8, DerivationPath, Node)>,
    /// Whether the card signed in this session: then it took the passcode.
    signed: bool,
    secp: Secp256k1<VerifyOnly>,
}

impl<'a> Session<'a> {
    /// Selects Tangem's applet; `None`: another kind of card.
    pub fn select(
        mut link: Box<dyn Link + 'a>,
        ui: &'a dyn Ui,
        patience: Option<Duration>,
    ) -> Result<Option<Session<'a>>, gallium_nfc::Error> {
        let r = link.transmit(&gallium_nfc::apdu(0x00, 0xA4, 0x04, 0x00, &APP_ID, None))?;
        Ok(r.ok().then(|| Session {
            link,
            ui,
            patience,
            access_code: CodeKind::Access.code(CodeKind::Access.default()),
            passcode: CodeKind::Passcode.code(CodeKind::Passcode.default()),
            encryption: Encryption::None,
            key: None,
            card: None,
            derived: Vec::new(),
            signed: false,
            secp: Secp256k1::verification_only(),
        }))
    }

    /// The card, once [`Session::read_card`] read it.
    pub fn card(&self) -> Option<&Card> {
        self.card.as_ref()
    }

    /// Lengths always go in the extended form, as the SDK writes them.
    fn send(
        &mut self,
        ins: u8,
        p1: Encryption,
        p2: Encryption,
        data: &[u8],
    ) -> Result<Reply, Error> {
        let len = u16::try_from(data.len()).expect("our own commands are short");
        let mut apdu = Zeroizing::new(Vec::with_capacity(7 + data.len()));
        apdu.extend_from_slice(&[0x00, ins, p1 as u8, p2 as u8, 0x00]);
        apdu.extend_from_slice(&len.to_be_bytes());
        apdu.extend_from_slice(data);
        Ok(self.link.transmit(&apdu)?)
    }

    fn encrypt_with(&mut self, e: Encryption) {
        if self.encryption != e {
            self.encryption = e;
            self.key = None;
        }
    }

    /// The key commands are encrypted with, agreed on now if need be.
    fn key(&mut self) -> Result<Option<Key>, Error> {
        let offer = match (self.encryption, &self.key) {
            (Encryption::None, _) => return Ok(None),
            (_, Some(key)) => return Ok(Some(key.clone())),
            (Encryption::Fast, None) => Offer::fast()?,
            (Encryption::Strong, None) => Offer::strong()?,
        };
        let body = Body::new().with(tlv::SESSION_KEY_A, &offer.key_a());
        let r = self.send(
            OPEN_SESSION,
            Encryption::None,
            self.encryption,
            body.bytes(),
        )?;
        if !r.ok() {
            return Err(Error::Refused(r.sw));
        }
        let f = Fields::parse(&r.data)?;
        let key = offer.accept(
            f.need(tlv::SESSION_KEY_B, "no session key")?,
            f.need(tlv::UID, "no UID")?,
            &self.access_code.hash,
        )?;
        self.key = Some(key.clone());
        Ok(Some(key))
    }

    /// Runs a command: the access code, the passcode too for `signing`,
    /// then `rest`. Sits out the card's security delays and encrypts as
    /// soon as the card wants it, or before a code of the owner's is sent.
    fn command(
        &mut self,
        ins: u8,
        signing: bool,
        rest: &Body,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut body = Body::new().with(tlv::ACCESS_CODE, &*self.access_code.hash);
        if signing {
            body = body.with(tlv::PASSCODE, &*self.passcode.hash);
        }
        let body = body.and(rest);
        if self.access_code.secret || signing && self.passcode.secret {
            self.encrypt_with(Encryption::Strong);
        }
        let start = Instant::now();
        let mut shown = None;
        loop {
            if self.ui.cancelled() {
                return Err(Error::Cancelled);
            }
            let key = self.key()?;
            let r = match &key {
                Some(k) => {
                    let sealed = crypto::seal(k, body.bytes());
                    self.send(ins, self.encryption, Encryption::None, &sealed)?
                }
                None => self.send(ins, Encryption::None, Encryption::None, body.bytes())?,
            };
            if r.sw != sw::PAUSE && shown.take().is_some() {
                self.ui.prompt(Prompt::Working);
            }
            match r.sw {
                sw::OK => {
                    return opened(key.as_ref(), r.data)
                        .ok_or(Error::BadReply("it does not decrypt"));
                }
                sw::PAUSE => {
                    if self.patience.is_some_and(|p| start.elapsed() > p) {
                        return Err(Error::StillWaiting);
                    }
                    // Only shown: a pause that does not say how long is
                    // sat out all the same.
                    let left = opened(key.as_ref(), r.data)
                        .and_then(|d| Fields::parse(&d).ok()?.number(tlv::PAUSE).ok()?)
                        .map(|hundredths| hundredths.div_ceil(100));
                    if let Some(seconds) = left
                        && shown != left
                    {
                        self.ui.prompt(Prompt::Delay(seconds));
                        shown = left;
                    }
                }
                sw::NEEDS_ENCRYPTION => match self.encryption {
                    Encryption::None => self.encrypt_with(Encryption::Fast),
                    Encryption::Fast => self.encrypt_with(Encryption::Strong),
                    Encryption::Strong => return Err(Error::Refused(r.sw)),
                },
                sw::BAD_ACCESS_CODE => return Err(Error::AccessCode),
                sw::BAD_PASSCODE => return Err(Error::Passcode),
                sw => return Err(Error::Refused(sw)),
            }
        }
    }

    /// Checks that a reply is from the card that was read.
    fn same_card(&self, f: &Fields) -> Result<(), Error> {
        let id = f.need(tlv::CARD_ID, "no card id")?;
        match &self.card {
            Some(c) if c.id == id => Ok(()),
            _ => Err(Error::OtherCard),
        }
    }

    /// The fields that name the card, and what to read of it.
    fn read(&self, mode: u8) -> Result<Body, Error> {
        let card = self.card.as_ref().ok_or(Error::BadReply("no card id"))?;
        Ok(Body::new()
            .with(tlv::CARD_ID, &card.id)
            .with(tlv::MODE, &[mode]))
    }

    /// Reads the card. Older ones refuse without the right access code
    /// ([`Error::AccessCode`]), and may say so as "bad parameters".
    pub fn read_card(&mut self) -> Result<&Card, Error> {
        let body = Body::new().with(tlv::MODE, &[READ_CARD]);
        let data = self.command(READ, false, &body).map_err(|e| match e {
            Error::Refused(sw::BAD_PARAMS) => Error::AccessCode,
            e => e,
        })?;
        Ok(self.card.insert(Card::parse(&data)?))
    }

    /// The card's wallets by their place. The card gives the list in as
    /// many parts as it likes, empty places too.
    pub fn wallets(&mut self) -> Result<Vec<Wallet>, Error> {
        let room = match &self.card {
            Some(c) if c.firmware.version >= Firmware::HAS_WALLET_LIST => c.room,
            _ => {
                return Err(Error::Unusable(
                    "this Tangem card is too old for its wallets to be read",
                ));
            }
        };
        let mut wallets: Vec<Wallet> = Vec::new();
        let mut seen = 0u8;
        while seen < room {
            let mut body = self.read(READ_WALLETS)?;
            if seen > 0 {
                body = body.with(tlv::WALLET_INDEX, &[seen]);
            }
            let data = self.command(READ, false, &body)?;
            let f = Fields::parse(&data)?;
            self.same_card(&f)?;
            let before = seen;
            for w in f.all(tlv::WALLET) {
                if seen == room {
                    return Err(Error::BadReply("more wallets than there is room for"));
                }
                seen += 1;
                let Some(w) = Wallet::parse(&Fields::parse(w)?)? else {
                    continue;
                };
                if w.index >= room || wallets.iter().any(|o| o.index == w.index) {
                    return Err(Error::BadReply("two wallets in one place, or one in none"));
                }
                wallets.push(w);
            }
            if seen == before {
                return Err(Error::BadReply("the list of wallets ends too soon"));
            }
        }
        wallets.sort_by_key(|w| w.index);
        Ok(wallets)
    }

    /// [`Session::wallets`], the first command every card wants the right
    /// access code for: asked with `ask` until it takes it.
    pub fn wallets_asking(&mut self, ask: AskCode) -> Result<Vec<Wallet>, Error> {
        self.with_code(CodeKind::Access, ask, &mut |s| s.wallets())
    }

    /// The key at `path` of the wallet at `index`, whose master key is
    /// `master`. Each is asked of the card once.
    pub fn derive(
        &mut self,
        index: u8,
        master: &Node,
        path: &DerivationPath,
    ) -> Result<Node, Error> {
        if path.is_empty() {
            return Ok(*master);
        }
        if let Some((.., node)) = self
            .derived
            .iter()
            .find(|(i, p, _)| *i == index && p == path)
        {
            return Ok(*node);
        }
        let body = self
            .read(READ_WALLET)?
            .with(tlv::WALLET_INDEX, &[index])
            .with(tlv::PATH, &path_bytes(path));
        let data = self.command(READ, false, &body).map_err(|e| match e {
            Error::Refused(sw::NO_WALLET) => Error::NoKey(path.clone()),
            e => e,
        })?;
        let f = Fields::parse(&data)?;
        self.same_card(&f)?;
        let wallet = Wallet::parse(&f)?.ok_or_else(|| Error::NoKey(path.clone()))?;
        if wallet.index != index {
            return Err(Error::BadReply("it is of another wallet"));
        }
        let node = wallet
            .master
            .ok_or(Error::BadReply("a derived key without its chain code"))?;
        if node.key == master.key {
            return Err(Error::BadReply("the master key instead of the one derived"));
        }
        self.derived.push((index, path.clone(), node));
        Ok(node)
    }

    /// The extended key at `path`, exactly as BIP32 gives it.
    pub fn xpub(&mut self, index: u8, master: &Node, path: &DerivationPath) -> Result<Xpub, Error> {
        let Some((last, parent)) = path.as_ref().split_last() else {
            return Ok(master.master());
        };
        let parent = self.derive(index, master, &parent.to_vec().into())?;
        let node = self.derive(index, master, path)?;
        Ok(Xpub {
            depth: u8::try_from(path.len()).map_err(|_| Error::NoKey(path.clone()))?,
            parent_fingerprint: parent.master().fingerprint(),
            child_number: *last,
            ..node.master()
        })
    }

    /// Whether `e` says that the code of this kind is wrong. A passcode may
    /// also be refused as "bad parameters": that is taken for one unless
    /// the card says none is set.
    fn is_wrong(&self, kind: CodeKind, e: &Error) -> bool {
        match (kind, e) {
            (CodeKind::Access, Error::AccessCode) | (CodeKind::Passcode, Error::Passcode) => true,
            (CodeKind::Passcode, Error::Refused(sw::BAD_PARAMS)) => {
                self.passcode.secret || self.is_set(kind) != Some(false)
            }
            _ => false,
        }
    }

    fn code(&self, kind: CodeKind) -> &Code {
        match kind {
            CodeKind::Access => &self.access_code,
            CodeKind::Passcode => &self.passcode,
        }
    }

    /// Whether the owner set a code of this kind, if the card says so.
    fn is_set(&self, kind: CodeKind) -> Option<bool> {
        self.card.as_ref().and_then(|c| match kind {
            CodeKind::Access => c.access_code_set,
            CodeKind::Passcode => c.passcode_set,
        })
    }

    /// Runs `f`, whose first command shows whether the card takes the code
    /// of this kind, and asks for the code until it does. A code known to
    /// be wrong never goes to the card: the default one where the card says
    /// another is set, none at all, or one it refused before.
    pub fn with_code<T>(
        &mut self,
        kind: CodeKind,
        ask: AskCode,
        f: &mut dyn FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut wrong: Vec<Key> = Vec::new();
        // One typed before is tried first; so is the default one, unless
        // the card says it is not that.
        if self.code(kind).secret || self.is_set(kind) != Some(true) {
            match f(self) {
                Err(e) if self.is_wrong(kind, &e) => wrong.push(self.code(kind).hash.clone()),
                r => return r,
            }
        }
        let mut again = false;
        loop {
            if self.ui.cancelled() {
                return Err(Error::Cancelled);
            }
            let text = ask(again)?;
            again = true;
            let code = kind.code(&text);
            if text.is_empty() || !code.secret || wrong.contains(&code.hash) {
                continue;
            }
            let hash = code.hash.clone();
            match kind {
                CodeKind::Access => {
                    self.access_code = code;
                    // The session's key is made from the access code.
                    self.key = None;
                }
                CodeKind::Passcode => self.passcode = code,
            }
            self.ui.prompt(Prompt::Working);
            match f(self) {
                Err(e) if self.is_wrong(kind, &e) => wrong.push(hash),
                Err(Error::Refused(sw)) if kind == CodeKind::Access => {
                    return Err(Error::AfterAccessCode(sw));
                }
                r => return r,
            }
        }
    }

    /// Signs `digests` with the key at `path` of the wallet at `index`,
    /// which must be `key`. Each signature is low-S and verified. Before
    /// the first signature of the session the passcode is asked, if the
    /// card has one.
    pub fn sign(
        &mut self,
        index: u8,
        path: &DerivationPath,
        key: &Node,
        digests: &[Message],
        ask: AskCode,
    ) -> Result<Vec<Signature>, Error> {
        let mut sign = |s: &mut Self| s.sign_with_codes(index, path, key, digests);
        if self.signed {
            sign(self)
        } else {
            self.with_code(CodeKind::Passcode, ask, &mut sign)
        }
    }

    fn sign_with_codes(
        &mut self,
        index: u8,
        path: &DerivationPath,
        key: &Node,
        digests: &[Message],
    ) -> Result<Vec<Signature>, Error> {
        let card = self.card.as_ref().ok_or(Error::BadReply("no card id"))?;
        let head = Body::new()
            .with(tlv::CARD_ID, &card.id)
            .with(tlv::HASH_SIZE, &[32]);
        let mut tail = Body::new().with(tlv::WALLET_INDEX, &[index]);
        if !path.is_empty() {
            tail = tail.with(tlv::PATH, &path_bytes(path));
        }
        let mut out = Vec::with_capacity(digests.len());
        for part in digests.chunks(MAX_HASHES) {
            let hashes: Vec<u8> = part.iter().flat_map(|d| *d.as_ref()).collect();
            let body = Body::new().and(&head).with(tlv::HASHES, &hashes).and(&tail);
            let data = self.command(SIGN, true, &body)?;
            self.signed = true;
            let f = Fields::parse(&data)?;
            self.same_card(&f)?;
            let sigs = f.need(tlv::SIGNATURES, "no signature")?;
            let (sigs, rest) = sigs.as_chunks::<64>();
            if sigs.len() != part.len() || !rest.is_empty() {
                return Err(Error::BadReply("not one signature for each hash"));
            }
            for (sig, digest) in sigs.iter().zip(part) {
                let mut sig = Signature::from_compact(sig).map_err(|_| Error::BadSignature)?;
                sig.normalize_s();
                self.secp
                    .verify_ecdsa(digest, &sig, &key.key)
                    .map_err(|_| Error::BadSignature)?;
                out.push(sig);
            }
        }
        Ok(out)
    }
}

/// A path as the card takes it: four bytes a step, the high bit for a
/// hardened one.
fn path_bytes(path: &DerivationPath) -> Vec<u8> {
    path.into_iter()
        .flat_map(|step| u32::from(*step).to_be_bytes())
        .collect()
}

/// A reply's data in the clear; `None`: it does not decrypt. Less than one
/// block cannot be encrypted and is taken as it is, as the SDK does.
fn opened(key: Option<&Key>, data: Vec<u8>) -> Option<Zeroizing<Vec<u8>>> {
    match key {
        Some(k) if data.len() >= 16 => crypto::unseal(k, &data),
        _ => Some(Zeroizing::new(data)),
    }
}
