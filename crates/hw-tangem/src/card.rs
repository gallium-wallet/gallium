//! Tangem's card protocol before COS 8 (firmware 4.0 up to 8.59), from
//! its open-source SDK (`tangem-sdk-android`: `CommandApdu`, `ReadCommand`,
//! `ReadWalletsListCommand`, `ReadWalletCommand`, `SignCommand`,
//! `AttestCardKeyCommand`, `CardSession`, `TlvTag`, `StatusWord`).
//! Commands carry TLV in an extended-length APDU, as the SDK sends them;
//! sent in the clear unless the card asks for an encrypted session, then
//! Fast and then Strong (see [`crate::crypto`]).
//!
//! Everything a card answers is checked: TLV read strictly, keys parsed
//! as points, every signature verified against the key it is for, the
//! card's id the same on every reply that names it.

use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey, ecdh, ecdsa::Signature};
use gallium_nfc::Link;
use zeroize::Zeroizing;

use crate::crypto;
use crate::tlv::{Items, Malformed, put};

/// The Tangem Wallet applet.
pub const AID: [u8; 8] = [0xA0, 0x00, 0x00, 0x08, 0x12, 0x01, 0x02, 0x08];

/// The access code a card has until its owner sets one.
pub const DEFAULT_ACCESS_CODE: &str = "000000";
/// The passcode (`Pin2`) a card has until its owner sets one.
pub const DEFAULT_PASSCODE: &str = "000";

const INS_READ: u8 = 0xF2;
const INS_ATTEST_CARD_KEY: u8 = 0xF3;
const INS_SIGN: u8 = 0xFB;
const INS_OPEN_SESSION: u8 = 0xFF;

// Tags (`TlvTag`).
const CARD_ID: u8 = 0x01;
const STATUS: u8 = 0x02;
const CARD_PUBLIC_KEY: u8 = 0x03;
const CARD_SIGNATURE: u8 = 0x04;
const CURVE_ID: u8 = 0x05;
const SETTINGS_MASK: u8 = 0x0A;
const UID: u8 = 0x0B;
const PIN: u8 = 0x10;
const PIN2: u8 = 0x11;
const CHALLENGE: u8 = 0x16;
const SALT: u8 = 0x17;
const SESSION_KEY_A: u8 = 0x1A;
const SESSION_KEY_B: u8 = 0x1B;
const PAUSE: u8 = 0x1C;
const MANUFACTURER_NAME: u8 = 0x20;
const ISSUER_PUBLIC_KEY: u8 = 0x30;
const INTERACTION_MODE: u8 = 0x23;
const TRANSACTION_OUT_HASH: u8 = 0x50;
const TRANSACTION_OUT_HASH_SIZE: u8 = 0x51;
const WALLET_PUBLIC_KEY: u8 = 0x60;
const WALLET_SIGNATURE: u8 = 0x61;
const WALLET_INDEX: u8 = 0x65;
const WALLETS_COUNT: u8 = 0x66;
const CARD_WALLET: u8 = 0x68;
const WALLET_HD_PATH: u8 = 0x6A;
const WALLET_HD_CHAIN: u8 = 0x6B;
const FIRMWARE: u8 = 0x80;
const ISSUER_NAME: u8 = 0x83;
const PIN2_IS_DEFAULT: u8 = 0x59;
const PIN_IS_DEFAULT: u8 = 0x5A;

// `ReadMode`.
const READ_CARD: u8 = 0x01;
const READ_WALLET: u8 = 0x02;
const READ_WALLETS_LIST: u8 = 0x03;

// `EncryptionMode` (legacy).
const FAST: u8 = 0x01;
const STRONG: u8 = 0x02;

// Status words (`StatusWord`).
pub const SW_OK: u16 = 0x9000;
pub const SW_NEED_ENCRYPTION: u16 = 0x6982;
pub const SW_INVALID_PARAMS: u16 = 0x6A86;
pub const SW_WALLET_NOT_FOUND: u16 = 0x6A88;
pub const SW_INVALID_ACCESS_CODE: u16 = 0x6AF1;
pub const SW_INVALID_PASSCODE: u16 = 0x6AF2;
pub const SW_NEED_PAUSE: u16 = 0x9789;

/// `Card.SettingsMask.allowHDWallets`.
pub const ALLOW_HD_WALLETS: u32 = 0x0020_0000;

/// Hashes in one `Sign` (`ChunkHashesUtils.MAX_CHUNK_SIZE`).
pub const MAX_HASHES: usize = 10;
/// Deepest path taken.
pub const MAX_PATH: usize = 16;
/// Most `NeedPause` answers sat out for one command (the card sends one
/// every second or so of its security delay).
const MAX_PAUSES: u32 = 3600;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Link(#[from] gallium_nfc::Error),
    #[error("{0}")]
    Malformed(#[from] Malformed),
    #[error("the access code is wrong")]
    AccessCode,
    #[error("the passcode is wrong")]
    Passcode,
    #[error("the card has no such wallet")]
    WalletNotFound,
    #[error("the card asks for an encryption Gallium does not have")]
    Encryption,
    #[error("{0}")]
    Unsupported(String),
    #[error("another card answered")]
    OtherCard,
    #[error("the card's signature does not verify")]
    BadSignature,
    #[error("the card answered {0:04X}")]
    Status(u16),
}

/// A command APDU as the SDK builds it: data with an extended length.
pub fn command(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![0x00, ins, p1, p2];
    if !data.is_empty() {
        assert!(data.len() <= 0xFFFF, "APDU data too long");
        a.push(0);
        a.extend_from_slice(&(data.len() as u16).to_be_bytes());
        a.extend_from_slice(data);
    }
    a
}

/// An access code or passcode as the card takes it: SHA-256 of the text.
pub fn access_code_hash(code: &str) -> [u8; 32] {
    sha256::Hash::hash(code.as_bytes()).to_byte_array()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the system's random numbers");
    b
}

/// What a card says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardInfo {
    /// The card id as sent back in commands (at most 16 bytes).
    pub raw_id: Vec<u8>,
    /// The card id, in hex as Tangem prints it.
    pub id: String,
    /// Firmware, as the card names it (`6.33r`, `4.52`).
    pub firmware: String,
    pub manufacturer: Option<String>,
    pub issuer: Option<String>,
    /// `Card.Status`: 0 not personalized, 1 empty, 2 loaded, 3 purged.
    pub status: Option<u32>,
    /// Room for this many wallets.
    pub wallets: Option<u32>,
    /// `Card.SettingsMask`.
    pub settings: Option<u32>,
    /// The card's own key (it signs `AttestCardKey` with it).
    pub public_key: Option<PublicKey>,
    /// That key exactly as the card sent it (its issuer signed these
    /// bytes), at most 65 bytes.
    pub raw_public_key: Vec<u8>,
    /// The key of the card's issuer (`IssuerPublicKey`).
    pub issuer_key: Option<PublicKey>,
    /// Whether its owner set an access code (firmware 4.33 on: the card
    /// sends `PinIsDefault` while it has none). `READ` answers with any
    /// code; every other command checks it.
    pub access_code_set: Option<bool>,
    /// Whether its owner set a passcode for signing (firmware 4.1 on:
    /// `Pin2IsDefault`).
    pub passcode_set: Option<bool>,
}

impl CardInfo {
    /// Major and minor of the firmware (the digits before any letter).
    pub fn version(&self) -> (u32, u32) {
        let digits: String = self
            .firmware
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let mut p = digits.split('.').map(|n| n.parse::<u32>().unwrap_or(0));
        (p.next().unwrap_or(0), p.next().unwrap_or(0))
    }

    /// Whether its wallets derive BIP32 keys (`isHDWalletAllowed`, and
    /// firmware 4.39 or later).
    pub fn hd(&self) -> bool {
        self.version() >= (4, 39) && self.settings.is_some_and(|s| s & ALLOW_HD_WALLETS != 0)
    }

    fn of(items: &Items) -> Result<CardInfo, Malformed> {
        let raw_id = items.need(CARD_ID, "card id")?;
        if raw_id.is_empty() || raw_id.len() > 16 {
            return Err(Malformed("card id"));
        }
        Ok(CardInfo {
            raw_id: raw_id.to_vec(),
            id: raw_id.iter().map(|b| format!("{b:02X}")).collect(),
            firmware: items.text(FIRMWARE, 16).ok_or(Malformed("firmware"))?,
            manufacturer: items.text(MANUFACTURER_NAME, 32),
            issuer: items.text(ISSUER_NAME, 32),
            status: items.uint(STATUS),
            wallets: items.uint(WALLETS_COUNT),
            settings: items.uint(SETTINGS_MASK),
            public_key: items
                .get(CARD_PUBLIC_KEY)
                .and_then(|k| PublicKey::from_slice(k).ok()),
            raw_public_key: items
                .get(CARD_PUBLIC_KEY)
                .filter(|k| k.len() <= 65)
                .unwrap_or_default()
                .to_vec(),
            issuer_key: items
                .get(ISSUER_PUBLIC_KEY)
                .and_then(|k| PublicKey::from_slice(k).ok()),
            access_code_set: None,
            passcode_set: None,
        })
        .map(|mut c| {
            // `CardDeserializer`: the tags' presence is the flag.
            if c.version() >= (4, 33) {
                c.access_code_set = Some(items.get(PIN_IS_DEFAULT).is_none());
            }
            if c.version() >= (4, 1) {
                c.passcode_set = Some(items.get(PIN2_IS_DEFAULT).is_none());
            }
            c
        })
    }
}

/// One of the card's wallets (a key, made on the card or imported).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wallet {
    pub index: u8,
    /// `CardWallet.Status`: 1 empty, 2 loaded; 0x40 imported, 0x80
    /// backed up.
    pub status: u32,
    /// The curve, as the card names it (`secp256k1`, `ed25519`).
    pub curve: String,
    /// The wallet's key, if it is on secp256k1.
    pub public_key: Option<PublicKey>,
    /// Its BIP32 chain code, if the card derives from it.
    pub chain_code: Option<[u8; 32]>,
}

impl Wallet {
    pub fn secp256k1(&self) -> bool {
        self.curve == "secp256k1"
    }

    pub fn imported(&self) -> bool {
        self.status & 0x40 != 0
    }

    pub fn backed_up(&self) -> bool {
        self.status & 0x80 != 0
    }

    /// A wallet from its TLV: `None` for an empty slot.
    fn of(items: &Items) -> Result<Option<Wallet>, Malformed> {
        let status = items.uint(STATUS).ok_or(Malformed("wallet status"))?;
        if status & 0x0F != 2 {
            return Ok(None);
        }
        let index = items.uint(WALLET_INDEX).ok_or(Malformed("wallet index"))?;
        let curve = items.text(CURVE_ID, 16).ok_or(Malformed("wallet curve"))?;
        let public_key = if curve == "secp256k1" {
            let k = items.need(WALLET_PUBLIC_KEY, "wallet key")?;
            Some(PublicKey::from_slice(k).map_err(|_| Malformed("wallet key"))?)
        } else {
            None
        };
        let chain_code = match items.get(WALLET_HD_CHAIN) {
            Some(c) => Some(<[u8; 32]>::try_from(c).map_err(|_| Malformed("chain code"))?),
            None => None,
        };
        Ok(Some(Wallet {
            index: u8::try_from(index).map_err(|_| Malformed("wallet index"))?,
            status,
            curve,
            public_key,
            chain_code,
        }))
    }
}

/// A Tangem card on a reader, its applet selected.
pub struct Session<'p, L: Link> {
    link: L,
    code: Zeroizing<[u8; 32]>,
    passcode: Zeroizing<[u8; 32]>,
    /// The encryption the card asked for (0 none).
    mode: u8,
    key: Option<Zeroizing<[u8; 32]>>,
    card: Option<CardInfo>,
    /// Told the security delay left (centiseconds); false stops.
    pause: Box<dyn FnMut(u32) -> bool + Send + 'p>,
}

impl<L: Link> std::fmt::Debug for Session<'_, L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("mode", &self.mode)
            .field("card", &self.card)
            .finish_non_exhaustive()
    }
}

impl<'p, L: Link> Session<'p, L> {
    /// Selects the Tangem applet: `None` if this is not a Tangem card.
    pub fn open(mut link: L) -> Result<Option<Session<'p, L>>, Error> {
        let mut a = vec![0x00, 0xA4, 0x04, 0x00, AID.len() as u8];
        a.extend_from_slice(&AID);
        if !link.transmit(&a)?.ok() {
            return Ok(None);
        }
        Ok(Some(Session {
            link,
            code: Zeroizing::new(access_code_hash(DEFAULT_ACCESS_CODE)),
            passcode: Zeroizing::new(access_code_hash(DEFAULT_PASSCODE)),
            mode: 0,
            key: None,
            card: None,
            pause: Box::new(|_| true),
        }))
    }

    /// Called with the security delay left (centiseconds) while the card
    /// makes the user wait; returning false gives up.
    pub fn on_pause(&mut self, f: impl FnMut(u32) -> bool + Send + 'p) {
        self.pause = Box::new(f);
    }

    #[cfg(test)]
    pub(crate) fn link_log(&self) -> &[u8]
    where
        L: AsLog,
    {
        self.link.log()
    }

    /// The card as last read.
    pub fn card(&self) -> Option<&CardInfo> {
        self.card.as_ref()
    }

    fn info(&self) -> Result<&CardInfo, Error> {
        self.card
            .as_ref()
            .ok_or(Error::Unsupported("the card was not read first".into()))
    }

    /// `READ` (card) with access code `code`, which every later command
    /// uses. A card that checks it on `READ` refuses a wrong one
    /// ([`Error::AccessCode`]); from firmware 4.33 the card answers
    /// anyway and the first other command refuses it.
    pub fn read(&mut self, code: &str) -> Result<&CardInfo, Error> {
        let hash = Zeroizing::new(access_code_hash(code));
        if *hash != *self.code {
            // The session key comes from the code.
            self.key = None;
            self.code = hash;
        }
        let mut t = Zeroizing::new(Vec::new());
        put(&mut t, PIN, &self.code[..]);
        put(&mut t, INTERACTION_MODE, &[READ_CARD]);
        let items = match self.transceive(INS_READ, &t) {
            Err(Error::AccessCode | Error::Status(SW_INVALID_PARAMS)) => {
                return Err(Error::AccessCode);
            }
            r => r?,
        };
        let card = CardInfo::of(&items)?;
        if let Some(old) = &self.card
            && old.raw_id != card.raw_id
        {
            return Err(Error::OtherCard);
        }
        if card.version() >= (8, 59) {
            return Err(Error::Unsupported(format!(
                "firmware {} uses Tangem's newer protocol, which Gallium does not speak yet",
                card.firmware
            )));
        }
        if card.version() < (4, 0) {
            return Err(Error::Unsupported(format!(
                "firmware {} has no wallets list",
                card.firmware
            )));
        }
        Ok(self.card.insert(card))
    }

    /// Every command from now on in a Strong session (ECDH), asked or
    /// not: for a code of the owner's, whose hash would otherwise cross
    /// the air in the clear.
    pub fn encrypt(&mut self) {
        if self.mode != STRONG {
            self.mode = STRONG;
            self.key = None;
        }
    }

    /// The passcode for `Sign`, if the owner set one.
    pub fn set_passcode(&mut self, code: &str) {
        self.passcode = Zeroizing::new(access_code_hash(code));
    }

    /// `Pin` (and `Pin2`) unless the card takes their defaults unsaid
    /// (`shouldAddPin`: firmware 4.34 on), then `CardId`.
    fn auth(&self, t: &mut Vec<u8>, pin2: bool) -> Result<(), Error> {
        let c = self.info()?;
        let optional = c.version() >= (4, 34);
        if !(optional && *self.code == access_code_hash(DEFAULT_ACCESS_CODE)) {
            put(t, PIN, &self.code[..]);
        }
        if pin2 && !(optional && *self.passcode == access_code_hash(DEFAULT_PASSCODE)) {
            put(t, PIN2, &self.passcode[..]);
        }
        put(t, CARD_ID, &c.raw_id);
        Ok(())
    }

    /// Sends a command: encrypted once the card asked for it, the card's
    /// security delay sat out, the reply read and its card id checked.
    fn transceive(&mut self, ins: u8, tlv: &[u8]) -> Result<Items, Error> {
        let mut pauses = 0u32;
        loop {
            if self.mode != 0 && self.key.is_none() {
                match self.open_session() {
                    // A card that wants more than Fast may say so here.
                    Err(Error::Encryption) if self.mode == FAST => {
                        self.mode = STRONG;
                        continue;
                    }
                    r => r?,
                }
            }
            let (p1, data) = match &self.key {
                Some(k) => (self.mode, crypto::seal(k, tlv)),
                None => (0, tlv.to_vec()),
            };
            let r = self.link.transmit(&command(ins, p1, 0, &data))?;
            match r.sw {
                SW_OK => {
                    let plain = match &self.key {
                        Some(k) if r.data.len() >= 16 => crypto::open(k, &r.data)
                            .ok_or(Malformed("a reply that does not decrypt"))?,
                        _ => Zeroizing::new(r.data),
                    };
                    let items = Items::read(&plain)?;
                    if let (Some(c), Some(id)) = (&self.card, items.get(CARD_ID))
                        && c.raw_id != id
                    {
                        return Err(Error::OtherCard);
                    }
                    return Ok(items);
                }
                SW_NEED_PAUSE => {
                    pauses += 1;
                    if pauses > MAX_PAUSES {
                        return Err(Error::Status(SW_NEED_PAUSE));
                    }
                    let left = Items::read(&r.data)
                        .ok()
                        .and_then(|i| i.uint(PAUSE))
                        .unwrap_or(0);
                    if !(self.pause)(left) {
                        return Err(gallium_nfc::Error::Cancelled.into());
                    }
                }
                SW_NEED_ENCRYPTION => {
                    self.mode = match self.mode {
                        0 => FAST,
                        FAST => STRONG,
                        _ => return Err(Error::Encryption),
                    };
                    self.key = None;
                }
                SW_INVALID_ACCESS_CODE => return Err(Error::AccessCode),
                sw => return Err(Error::Status(sw)),
            }
        }
    }

    /// `OpenSession` in the current mode: Fast (random halves), or Strong
    /// (ECDH on secp256k1); the key also binds the access code.
    fn open_session(&mut self) -> Result<(), Error> {
        let secp = Secp256k1::new();
        let mut eph = None;
        let key_a = if self.mode == FAST {
            random::<16>().to_vec()
        } else {
            let sk = loop {
                if let Ok(k) = SecretKey::from_slice(&Zeroizing::new(random::<32>())[..]) {
                    break k;
                }
            };
            let a = PublicKey::from_secret_key(&secp, &sk)
                .serialize_uncompressed()
                .to_vec();
            eph = Some(sk);
            a
        };
        let mut t = Vec::new();
        put(&mut t, SESSION_KEY_A, &key_a);
        let r = self
            .link
            .transmit(&command(INS_OPEN_SESSION, 0, self.mode, &t))?;
        if !r.ok() {
            return Err(match r.sw {
                SW_NEED_ENCRYPTION | SW_INVALID_PARAMS => Error::Encryption,
                sw => Error::Status(sw),
            });
        }
        let i = Items::read(&r.data)?;
        let key_b = i.need(SESSION_KEY_B, "session key")?;
        let uid = i.need(UID, "card uid")?;
        if uid.is_empty() || uid.len() > 64 || key_b.is_empty() || key_b.len() > 65 {
            return Err(Malformed("session").into());
        }
        let secret = Zeroizing::new(match eph {
            None => [&key_a[..], key_b].concat(),
            Some(mut sk) => {
                let card = PublicKey::from_slice(key_b).map_err(|_| Malformed("session key"))?;
                let point = Zeroizing::new(ecdh::shared_secret_point(&card, &sk));
                sk.non_secure_erase();
                point[..32].to_vec()
            }
        });
        self.key = Some(crypto::session_key(&secret, &self.code, uid));
        Ok(())
    }

    /// Every loaded wallet (`ReadWalletsList`), by index.
    pub fn wallets(&mut self) -> Result<Vec<Wallet>, Error> {
        let room = self.info()?.wallets.ok_or(Malformed("wallet count"))?;
        if room == 0 || room > 255 {
            return Err(Malformed("wallet count").into());
        }
        let mut out: Vec<Wallet> = Vec::new();
        let mut received = 0u32;
        while received < room {
            let mut t = Zeroizing::new(Vec::new());
            put(&mut t, INTERACTION_MODE, &[READ_WALLETS_LIST]);
            self.auth(&mut t, false)?;
            if received > 0 {
                put(&mut t, WALLET_INDEX, &[received as u8]);
            }
            let items = self.transceive(INS_READ, &t)?;
            let before = received;
            for w in items.all(CARD_WALLET) {
                received += 1;
                if let Some(w) = Wallet::of(&Items::read(w)?)? {
                    if u32::from(w.index) >= room || out.iter().any(|o| o.index == w.index) {
                        return Err(Malformed("wallet index").into());
                    }
                    out.push(w);
                }
            }
            if received == before || received > room {
                return Err(Malformed("wallets list").into());
            }
        }
        out.sort_by_key(|w| w.index);
        Ok(out)
    }

    /// The key and chain code of wallet `index` at `path` (BIP32 steps,
    /// hardened ones with the top bit), derived on the card.
    pub fn derive(&mut self, index: u8, path: &[u32]) -> Result<(PublicKey, [u8; 32]), Error> {
        self.hd_path(path)?;
        let mut t = Zeroizing::new(Vec::new());
        put(&mut t, INTERACTION_MODE, &[READ_WALLET]);
        put(&mut t, WALLET_INDEX, &[index]);
        self.auth(&mut t, false)?;
        if !path.is_empty() {
            put(&mut t, WALLET_HD_PATH, &path_bytes(path));
        }
        let items = match self.transceive(INS_READ, &t) {
            Err(Error::Status(SW_WALLET_NOT_FOUND)) => return Err(Error::WalletNotFound),
            r => r?,
        };
        // The wallet comes in a `CardWallet`, or at the top.
        let nested = items.get(CARD_WALLET).map(Items::read).transpose()?;
        let w = Wallet::of(nested.as_ref().unwrap_or(&items))?.ok_or(Error::WalletNotFound)?;
        if w.index != index {
            return Err(Malformed("wallet index").into());
        }
        match (w.public_key, w.chain_code) {
            (Some(k), Some(c)) => Ok((k, c)),
            (None, _) => Err(Error::Unsupported(format!(
                "wallet {index} is on {}, not Bitcoin's curve",
                w.curve
            ))),
            (_, None) => Err(Error::Unsupported(format!(
                "wallet {index} does not derive keys"
            ))),
        }
    }

    /// What the card says to deriving at `path`, for `inspect`; no key.
    fn probe(&mut self, index: u8, path: &str) -> String {
        use bitcoin::bip32::DerivationPath;
        let Ok(p) = path.parse::<DerivationPath>() else {
            return "not a path".into();
        };
        let steps: Vec<u32> = p.into_iter().map(|c| u32::from(*c)).collect();
        match self.derive(index, &steps) {
            Ok(_) => "derived".into(),
            Err(e) => format!("refused: {e}"),
        }
    }

    fn hd_path(&self, path: &[u32]) -> Result<(), Error> {
        if path.len() > MAX_PATH {
            return Err(Error::Unsupported("the path is too deep".into()));
        }
        if !path.is_empty() && !self.info()?.hd() {
            return Err(Error::Unsupported(
                "this card does not derive keys (HD wallets are off on it)".into(),
            ));
        }
        Ok(())
    }

    /// Signs `digests` with wallet `index` at `path`, whose key is `key`
    /// (from [`Session::derive`]): every signature low-S and checked
    /// against `key`.
    pub fn sign(
        &mut self,
        index: u8,
        path: &[u32],
        key: &PublicKey,
        digests: &[[u8; 32]],
    ) -> Result<Vec<Signature>, Error> {
        self.hd_path(path)?;
        let secp = Secp256k1::verification_only();
        let mut out = Vec::with_capacity(digests.len());
        for chunk in digests.chunks(MAX_HASHES) {
            let mut t = Zeroizing::new(Vec::new());
            put(&mut t, TRANSACTION_OUT_HASH_SIZE, &[32]);
            put(&mut t, TRANSACTION_OUT_HASH, &chunk.concat());
            put(&mut t, WALLET_INDEX, &[index]);
            self.auth(&mut t, true)?;
            if !path.is_empty() {
                put(&mut t, WALLET_HD_PATH, &path_bytes(path));
            }
            let items = match self.transceive(INS_SIGN, &t) {
                Err(Error::Status(SW_INVALID_PASSCODE | SW_INVALID_PARAMS)) => {
                    return Err(Error::Passcode);
                }
                Err(Error::Status(SW_WALLET_NOT_FOUND)) => return Err(Error::WalletNotFound),
                r => r?,
            };
            let sigs = items.need(WALLET_SIGNATURE, "signature")?;
            if sigs.len() != 64 * chunk.len() {
                return Err(Malformed("signature").into());
            }
            for (d, s) in chunk.iter().zip(sigs.chunks(64)) {
                let mut sig = Signature::from_compact(s).map_err(|_| Malformed("signature"))?;
                sig.normalize_s();
                secp.verify_ecdsa(&Message::from_digest(*d), &sig, key)
                    .map_err(|_| Error::BadSignature)?;
                out.push(sig);
            }
        }
        Ok(out)
    }

    /// `AttestCardKey`: the card signs a fresh challenge with the key it
    /// named in `READ`. Proves it holds that key, not who made the card.
    pub fn attest(&mut self) -> Result<(), Error> {
        let key = self.info()?.public_key.ok_or(Malformed("card key"))?;
        let challenge = random::<16>();
        let mut t = Zeroizing::new(Vec::new());
        put(&mut t, CHALLENGE, &challenge);
        self.auth(&mut t, false)?;
        let items = self.transceive(INS_ATTEST_CARD_KEY, &t)?;
        let salt = items.need(SALT, "salt")?;
        let sig = items.need(CARD_SIGNATURE, "card signature")?;
        let mut sig = Signature::from_compact(sig).map_err(|_| Malformed("card signature"))?;
        sig.normalize_s();
        let digest = sha256::Hash::hash(&[&challenge[..], salt].concat()).to_byte_array();
        Secp256k1::verification_only()
            .verify_ecdsa(&Message::from_digest(digest), &sig, &key)
            .map_err(|_| Error::BadSignature)
    }
}

#[cfg(test)]
pub(crate) trait AsLog {
    fn log(&self) -> &[u8];
}

#[cfg(test)]
impl AsLog for crate::mock::Mock {
    fn log(&self) -> &[u8] {
        &self.log
    }
}

/// A BIP32 path as the card takes it: each step 4 bytes big-endian.
fn path_bytes(path: &[u32]) -> Vec<u8> {
    path.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A link borrowed for one look at a card.
struct Borrowed<'a>(&'a mut dyn Link);

impl Link for Borrowed<'_> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<gallium_nfc::Reply, gallium_nfc::Error> {
        self.0.transmit(apdu)
    }
}

fn set(flag: Option<bool>) -> &'static str {
    match flag {
        Some(true) => "set",
        Some(false) => "not set",
        None => "unknown",
    }
}

/// What a card is, if it is a Tangem card (diagnostics).
pub fn identify(link: &mut dyn Link) -> Option<String> {
    let mut s = Session::open(Borrowed(link)).ok()??;
    Some(match s.read(DEFAULT_ACCESS_CODE) {
        Ok(c) => format!(
            "Tangem card {} (firmware {}{}{}){}",
            c.id,
            c.firmware,
            c.issuer
                .as_ref()
                .map(|i| format!(", issuer {i}"))
                .unwrap_or_default(),
            c.wallets
                .map(|n| format!(", room for {n} wallet{}", if n == 1 { "" } else { "s" }))
                .unwrap_or_default(),
            match c.access_code_set {
                Some(true) => ", an access code set",
                Some(false) => ", no access code set",
                None => "",
            },
        ),
        Err(Error::AccessCode) => {
            "Tangem card with an access code (firmware not shown without it)".into()
        }
        Err(Error::Encryption) => "Tangem card that asks for an encryption Gallium lacks".into(),
        Err(e) => format!("Tangem card; READ failed: {e}"),
    })
}

/// Paths `inspect` has the card derive: how deep it goes, and whether the
/// hardened steps matter.
const PROBED: [&str; 12] = [
    "m/87'/0'/0'/0/0",
    "m/84'/0'/0'/0",
    "m/84'/0'/0'/0/0",
    "m/84'/0'/0'/0/0/0",
    "m/48'/0'/0'/2'",
    "m/48'/0'/0'/2'/0",
    "m/48'/0'/0'/2'/0/0",
    "m/48'/0'/2'/0/0",
    "m/48'/0'/0'/2'/0'",
    "m/48'/0'/0'/2'/0'/0'",
    "m/45'/0/0",
    "m/0/0/0/0/0/0",
];

/// A card read more closely (`gallium-signer --tangem`): the card's key
/// proven, each wallet, and its first Native SegWit account key derived
/// on the card, and which of [`PROBED`] it derives. The access code, if one is set, comes from `ask` (none:
/// the card only as `READ` gives it). Nothing on the card changes.
/// `None` if it is not a Tangem card.
pub fn inspect(
    link: &mut dyn Link,
    ask: &mut dyn FnMut() -> Option<Zeroizing<String>>,
) -> Option<Vec<String>> {
    let mut s = Session::open(Borrowed(link)).ok()??;
    let mut out = Vec::new();
    let mut c = match s.read(DEFAULT_ACCESS_CODE) {
        Ok(c) => c.clone(),
        Err(e) => return Some(vec![format!("Tangem card: {e}")]),
    };
    out.push(format!(
        "Tangem card {}, firmware {}, settings {}, HD wallets {}, access code {}, passcode {}",
        c.id,
        c.firmware,
        c.settings.map_or("?".into(), |m| format!("{m:08X}")),
        if c.hd() { "on" } else { "off" },
        set(c.access_code_set),
        set(c.passcode_set),
    ));
    if c.access_code_set == Some(true) {
        let Some(code) = ask() else {
            out.push("the rest needs the card's access code".into());
            return Some(out);
        };
        s.encrypt();
        c = match s.read(&code) {
            Ok(c) => c.clone(),
            Err(e) => {
                out.push(format!("Tangem card: {e}"));
                return Some(out);
            }
        };
    }
    out.push(match s.attest() {
        Ok(()) => "card key: proven (it signed a fresh challenge)".into(),
        Err(e) => format!("card key: {e}"),
    });
    let wallets = match s.wallets() {
        Ok(w) => w,
        Err(e) => {
            out.push(format!("wallets: {e}"));
            return Some(out);
        }
    };
    if wallets.is_empty() {
        out.push("no wallets on the card".into());
    }
    let account = [0x8000_0054, 0x8000_0000, 0x8000_0000];
    for w in &wallets {
        let fp = match (&w.public_key, &w.chain_code) {
            (Some(k), Some(_)) => {
                let h = bitcoin::hashes::hash160::Hash::hash(&k.serialize());
                let fp: String = h[..4].iter().map(|b| format!("{b:02x}")).collect();
                format!(", master fingerprint {fp}")
            }
            _ => String::new(),
        };
        out.push(format!(
            "wallet {}: {}{}{}{}",
            w.index,
            w.curve,
            if w.imported() { ", imported" } else { "" },
            if w.backed_up() { ", backed up" } else { "" },
            fp
        ));
        if w.secp256k1() && w.chain_code.is_some() && c.hd() {
            out.push(match s.derive(w.index, &account) {
                Ok((k, _)) => format!("  m/84'/0'/0' key {k}"),
                Err(e) => format!("  m/84'/0'/0': {e}"),
            });
            for path in PROBED {
                out.push(format!("  {path}: {}", s.probe(w.index, path)));
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apdus_as_the_sdk_sends_them() {
        assert_eq!(command(0xF2, 0, 0, &[1, 2]), [0, 0xF2, 0, 0, 0, 0, 2, 1, 2]);
        assert_eq!(command(0xFF, 0, 0, &[]), [0, 0xFF, 0, 0]);
        // SHA-256("000000").
        assert_eq!(access_code_hash("000000")[..4], [0x91, 0xb4, 0xd1, 0x42]);
        assert_eq!(
            path_bytes(&[0x8000_0054, 7]),
            [0x80, 0, 0, 0x54, 0, 0, 0, 7]
        );
    }

    #[test]
    fn versions() {
        let c = |f: &str, s: Option<u32>| CardInfo {
            raw_id: vec![1],
            id: "01".into(),
            firmware: f.into(),
            manufacturer: None,
            issuer: None,
            status: None,
            wallets: None,
            settings: s,
            public_key: None,
            raw_public_key: Vec::new(),
            issuer_key: None,
            access_code_set: None,
            passcode_set: None,
        };
        assert_eq!(c("6.33", None).version(), (6, 33));
        assert_eq!(c("4.52r", None).version(), (4, 52));
        assert_eq!(c("8.59d SDK", None).version(), (8, 59));
        assert_eq!(c("x", None).version(), (0, 0));
        assert!(c("6.33r", Some(ALLOW_HD_WALLETS)).hd());
        assert!(!c("6.33r", Some(0)).hd());
        assert!(!c("4.12", Some(ALLOW_HD_WALLETS)).hd());
    }
}
