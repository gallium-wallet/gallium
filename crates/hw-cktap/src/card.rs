//! The Coinkite Tap protocol (SATSCARD, TAPSIGNER, SATSCHIP), from
//! Coinkite's `docs/protocol.md`: one APDU (`00 CB`) carrying a CBOR map
//! each way, after selecting the applet.
//!
//! Commands that need the card's code (CVC) send it masked: an ephemeral
//! key's ECDH with the card's key, hashed, is the session key; the CVC is
//! XORed with the session key XOR SHA-256(card nonce ‖ command). Secrets
//! coming back (a private key, a TAPSIGNER's public key) and a digest
//! going out are XORed with the session key.
//!
//! Nothing from the card is taken on its word: every signature it makes
//! over our nonces is checked, every key it names must be on the curve,
//! and its certificate chain must lead to Coinkite's factory root.

use bitcoin::bip32::{ChainCode, ChildNumber, Xpub};
use bitcoin::hashes::{Hash, hash160, sha256};
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId, Signature};
use bitcoin::secp256k1::{All, Message, PublicKey, Secp256k1, SecretKey, ecdh::SharedSecret};
use bitcoin::{Address, CompressedPublicKey, Network, NetworkKind};
use gallium_nfc::Link;
use zeroize::Zeroizing;

use crate::cbor::{Arg, Malformed, Map, request};

/// The applet's id: `f0` "CoinkiteCARDv1".
pub const APP_ID: &[u8] = b"\xf0CoinkiteCARDv1";

/// Coinkite's factory root key: every genuine card's certificate chain
/// ends here (`protocol.md`, "certs").
pub const FACTORY_ROOT: [u8; 33] = [
    0x03, 0x02, 0x8a, 0x0e, 0x89, 0xe7, 0x0d, 0x0e, 0xc0, 0xd9, 0x32, 0x05, 0x3a, 0x89, 0xab, 0x1d,
    0xa7, 0xd9, 0x18, 0x2b, 0xdc, 0x6d, 0x2f, 0x03, 0xe7, 0x06, 0xee, 0x99, 0x51, 0x7d, 0x05, 0xd9,
    0xe1,
];

const OPENDIME: &[u8] = b"OPENDIME";
/// Characters kept at each end of a SATSCARD's address in `status`.
const ADDR_TRIM: usize = 12;
/// Deepest TAPSIGNER derivation (`limitations.md`).
pub const MAX_PATH: usize = 8;
/// How often a signature is asked again after "unlucky number".
const SIGN_TRIES: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Link(#[from] gallium_nfc::Error),
    #[error("{0}")]
    Malformed(#[from] Malformed),
    /// The card refused: its error code and message.
    #[error("{}", card_message(*code, msg))]
    Card { code: u16, msg: String },
    /// A check of the card's answer failed: it is not what it claims.
    #[error("the card failed a check: {0}")]
    Check(&'static str),
    #[error("{0}")]
    Usage(&'static str),
}

pub const BAD_AUTH: u16 = 401;
pub const RATE_LIMITED: u16 = 429;
const UNLUCKY: u16 = 205;

fn card_message(code: u16, msg: &str) -> String {
    match code {
        BAD_AUTH => "wrong code (the CVC on the back of the card)".into(),
        RATE_LIMITED => "too many wrong codes: the card makes us wait".into(),
        406 => format!("the card cannot do that now ({msg})"),
        _ => format!("the card said {code}: {msg}"),
    }
}

/// Printable ASCII, at most `max` characters: text from the card as shown.
fn shown(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(max)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    Satscard,
    Tapsigner,
    /// A TAPSIGNER without backups, in a chip.
    Satschip,
}

impl Product {
    pub fn name(self) -> &'static str {
        match self {
            Product::Satscard => "SATSCARD",
            Product::Tapsigner => "TAPSIGNER",
            Product::Satschip => "SATSCHIP",
        }
    }
}

/// What `status` (and the applet select) tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub product: Product,
    /// Firmware version, as shown.
    pub version: String,
    /// Block height the card was made at.
    pub birth: u64,
    pub testnet: bool,
    /// The card's own key (fixed for its life).
    pub pubkey: PublicKey,
    /// Seconds to wait (`wait`) before a code can be tried.
    pub auth_delay: u64,
    /// SATSCARD: the active slot and how many there are.
    pub slots: Option<(u32, u32)>,
    /// SATSCARD: the active slot's address with its middle left out
    /// (`bc1q…___…`); none while the slot has no key yet.
    pub addr: Option<String>,
    /// TAPSIGNER: the derivation in effect; none until it is set up.
    pub path: Option<Vec<u32>>,
}

impl Status {
    fn read(m: &Map) -> Result<(Status, [u8; 16]), Error> {
        if m.uint("proto")? != 1 {
            return Err(Error::Usage("an unknown card protocol version"));
        }
        let tapsigner = m.flag("tapsigner")?;
        let product = match (tapsigner, m.flag("satschip")?) {
            (false, false) => Product::Satscard,
            (true, false) => Product::Tapsigner,
            (_, true) => Product::Satschip,
        };
        let pubkey = PublicKey::from_slice(m.bytes("pubkey")?)
            .map_err(|_| Error::Check("its key is not a valid key"))?;
        let slots = match product {
            Product::Satscard => {
                let s = m.numbers("slots")?;
                match s[..] {
                    [active, num] if (1..=255).contains(&num) && active <= num => {
                        Some((active, num))
                    }
                    _ => return Err(Malformed("slots").into()),
                }
            }
            _ => None,
        };
        let addr = match m.get("addr") {
            None => None,
            Some(_) => Some(shown(m.text("addr")?, 90)),
        };
        let path = match m.get("path") {
            None => None,
            Some(_) => {
                let p = m.numbers("path")?;
                if p.len() > MAX_PATH {
                    return Err(Malformed("path").into());
                }
                Some(p)
            }
        };
        let auth_delay = match m.get("auth_delay") {
            None => 0,
            Some(_) => m.uint("auth_delay")?.min(3600),
        };
        let status = Status {
            product,
            version: shown(m.text("ver")?, 16),
            birth: m.uint("birth")?,
            testnet: m.flag("testnet")?,
            pubkey,
            auth_delay,
            slots,
            addr,
            path,
        };
        Ok((status, m.array::<16>("card_nonce")?))
    }

    /// The network the card's addresses are for.
    pub fn network(&self) -> Network {
        if self.testnet {
            Network::Testnet
        } else {
            Network::Bitcoin
        }
    }

    /// The card's name for people: SHA-256 of its key, bytes 8 on, in
    /// base32, the first 20 characters in groups of five
    /// (`card_pubkey_to_ident`).
    pub fn ident(&self) -> String {
        ident(&self.pubkey)
    }
}

pub fn ident(pubkey: &PublicKey) -> String {
    let h = sha256::Hash::hash(&pubkey.serialize());
    let b32 = base32(&h.as_byte_array()[8..]);
    b32.as_bytes()[..20]
        .chunks(5)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// RFC 4648 base32, upper case, no padding.
fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// A slot of a SATSCARD, as `dump` tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    /// No key picked yet.
    Unused,
    /// Holds a key nobody knows yet; the address with its middle left out.
    Sealed { addr: Option<String> },
    /// Its key was revealed: the full address (and, with the CVC, the key).
    Unsealed {
        addr: String,
        key: Option<SecretKeyBytes>,
    },
}

/// A revealed private key; wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKeyBytes(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKeyBytes(..)")
    }
}

impl SecretKeyBytes {
    fn new(key: &SecretKey) -> SecretKeyBytes {
        SecretKeyBytes(Zeroizing::new(key.secret_bytes()))
    }

    pub fn key(&self) -> SecretKey {
        SecretKey::from_slice(&self.0[..]).expect("checked when read")
    }
}

/// A TAPSIGNER's answer to `derive`, checked: the key at the path, its
/// chain code and the master key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    pub master: PublicKey,
    pub chain_code: [u8; 32],
    pub pubkey: PublicKey,
}

impl Derived {
    /// The master key's fingerprint.
    pub fn fingerprint(&self) -> bitcoin::bip32::Fingerprint {
        let h = hash160::Hash::hash(&self.master.serialize());
        bitcoin::bip32::Fingerprint::from(
            <[u8; 4]>::try_from(&h.as_byte_array()[..4]).expect("4 bytes"),
        )
    }
}

/// The masked CVC and what goes with it, for one command.
struct Auth {
    session: Zeroizing<[u8; 32]>,
    epubkey: [u8; 33],
    xcvc: Zeroizing<Vec<u8>>,
}

fn xor<const N: usize>(a: &[u8; N], b: &[u8]) -> [u8; N] {
    let mut out = *a;
    for (o, k) in out.iter_mut().zip(b) {
        *o ^= k;
    }
    out
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the system's random numbers");
    b
}

/// A nonce of ours: random, and never all one byte (the card refuses
/// those as a sign of a broken app).
fn nonce() -> [u8; 16] {
    loop {
        let n: [u8; 16] = random();
        if n.iter().any(|b| *b != n[0]) {
            return n;
        }
    }
}

fn digest(parts: &[&[u8]]) -> Message {
    let mut e = sha256::Hash::engine();
    for p in parts {
        bitcoin::hashes::HashEngine::input(&mut e, p);
    }
    Message::from_digest(sha256::Hash::from_engine(e).to_byte_array())
}

/// A card's status as its applet select (or `status`) gives it.
pub fn status_of(data: &[u8]) -> Result<Status, Error> {
    Ok(Status::read(&Map::read(data)?)?.0)
}

/// A connection to one card (its applet selected), with the card nonce
/// the next command needs.
pub struct Session<L: Link> {
    link: L,
    status: Status,
    nonce: [u8; 16],
    secp: Secp256k1<All>,
    /// Coinkite's emulator signs `check` with 33 zero bytes for an unused
    /// active slot, where the protocol (and a card) adds nothing.
    #[cfg(feature = "emulator")]
    emulator: bool,
}

impl<L: Link> std::fmt::Debug for Session<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("status", &self.status)
            .finish()
    }
}

impl<L: Link> Session<L> {
    /// Selects the applet: none if this is not a Coinkite card.
    pub fn open(mut link: L) -> Result<Option<Session<L>>, Error> {
        let r = link.transmit(&gallium_nfc::apdu(0x00, 0xA4, 0x04, 0x00, APP_ID, None))?;
        if !r.ok() {
            return Ok(None);
        }
        // Some other applet answering with nonsense is not ours either.
        let Ok(m) = Map::read(&r.data) else {
            return Ok(None);
        };
        let (status, nonce) = Status::read(&m)?;
        Ok(Some(Session {
            link,
            status,
            nonce,
            secp: Secp256k1::new(),
            #[cfg(feature = "emulator")]
            emulator: false,
        }))
    }

    /// This is Coinkite's emulator, not a card (see `emulator`).
    #[cfg(feature = "emulator")]
    pub fn emulated(&mut self) {
        self.emulator = true;
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    /// Reads `status` again.
    pub fn refresh(&mut self) -> Result<&Status, Error> {
        let m = self.send("status", &[])?;
        let (status, nonce) = Status::read(&m)?;
        if status.pubkey != self.status.pubkey {
            return Err(Error::Check("it is not the same card"));
        }
        self.status = status;
        self.nonce = nonce;
        Ok(&self.status)
    }

    /// One command: the reply, or the card's error. A new card nonce in
    /// the reply is kept for the next command.
    fn send(&mut self, cmd: &str, args: &[(&str, Arg)]) -> Result<Map, Error> {
        let body = request(cmd, args);
        if body.len() > 255 {
            return Err(Error::Usage("a command too long for the card"));
        }
        let r = self
            .link
            .transmit(&gallium_nfc::apdu(0x00, 0xCB, 0x00, 0x00, &body, None))?;
        let m = if r.data.is_empty() {
            Map::read(&[0xA0])?
        } else {
            Map::read(&r.data)?
        };
        if m.has("card_nonce") {
            self.nonce = m.array::<16>("card_nonce")?;
        }
        if m.has("error") || !r.ok() {
            let code = match m.get("code") {
                Some(_) => u16::try_from(m.uint("code")?).unwrap_or(500),
                None => 500,
            };
            let msg = m.text("error").map(|s| shown(s, 60)).unwrap_or_default();
            if code == RATE_LIMITED {
                // The card now wants us to wait: learn for how long.
                let _ = self.refresh();
            }
            return Err(Error::Card { code, msg });
        }
        Ok(m)
    }

    /// The masked CVC for `cmd`, under a fresh ephemeral key.
    fn auth(&self, cmd: &str, cvc: &[u8]) -> Result<Auth, Error> {
        if !(6..=32).contains(&cvc.len()) {
            return Err(Error::Usage("the code must be 6 to 32 characters"));
        }
        let eph = loop {
            if let Ok(k) = SecretKey::from_slice(&Zeroizing::new(random::<32>())[..]) {
                break k;
            }
        };
        let epub = PublicKey::from_secret_key(&self.secp, &eph);
        // SHA-256 of the shared point, compressed (libsecp256k1's default).
        let session = Zeroizing::new(SharedSecret::new(&self.status.pubkey, &eph).secret_bytes());
        let md = digest(&[&self.nonce, cmd.as_bytes()]);
        let mask = xor(&session, md.as_ref());
        let xcvc = Zeroizing::new(cvc.iter().zip(mask).map(|(c, m)| c ^ m).collect());
        Ok(Auth {
            session,
            epubkey: epub.serialize(),
            xcvc,
        })
    }

    fn verify(&self, key: &PublicKey, msg: &Message, sig: &[u8; 64]) -> Result<(), Error> {
        let mut s =
            Signature::from_compact(sig).map_err(|_| Error::Check("a malformed signature"))?;
        s.normalize_s();
        self.secp
            .verify_ecdsa(msg, &s, key)
            .map_err(|_| Error::Check("a signature that does not verify"))
    }

    fn key(bytes: &[u8]) -> Result<PublicKey, Error> {
        PublicKey::from_slice(bytes).map_err(|_| Error::Check("a key that is not a valid key"))
    }

    /// Checks that the card was made by Coinkite: it signs our nonce with
    /// its own key (and, on a SATSCARD with a sealed slot, that slot's key
    /// `slot`), and its certificates lead from its key to one of `roots`
    /// ([`FACTORY_ROOT`] for real cards).
    pub fn check_certs(
        &mut self,
        slot: Option<&PublicKey>,
        roots: &[PublicKey],
    ) -> Result<(), Error> {
        let m = self.send("certs", &[])?;
        let chain: Vec<[u8; 65]> = m
            .byte_list("cert_chain")?
            .into_iter()
            .map(|c| <[u8; 65]>::try_from(c).map_err(|_| Malformed("cert_chain")))
            .collect::<Result<_, _>>()?;
        if chain.is_empty() || chain.len() > 8 {
            return Err(Malformed("cert_chain").into());
        }
        let n = nonce();
        let card_nonce = self.nonce;
        let m = self.send("check", &[("nonce", Arg::Bytes(&n))])?;
        let sig = m.array::<64>("auth_sig")?;
        // Firmware 0.9.0 never adds the slot's key.
        let slot = slot.filter(|_| self.status.version != "0.9.0");
        #[allow(unused_mut)]
        let mut slot_bytes = slot.map(|k| k.serialize());
        #[cfg(feature = "emulator")]
        if self.emulator && self.status.product == Product::Satscard && self.status.addr.is_none() {
            slot_bytes = Some([0; 33]);
        }
        let msg = digest(&[
            OPENDIME,
            &card_nonce,
            &n,
            slot_bytes.as_ref().map_or(&[][..], |b| &b[..]),
        ]);
        self.verify(&self.status.pubkey, &msg, &sig)?;
        let mut key = self.status.pubkey;
        for c in &chain {
            // A BIP-137 header (cards use 27–30 or 39–42): it only picks
            // the recovery id; the key it leads to is checked at the end.
            let rec = match c[0] {
                h @ 27..=42 => (h - 27) % 4,
                _ => return Err(Error::Check("a malformed certificate")),
            };
            let id = RecoveryId::from_i32(rec as i32)
                .map_err(|_| Error::Check("a malformed certificate"))?;
            let rs = RecoverableSignature::from_compact(&c[1..], id)
                .map_err(|_| Error::Check("a malformed certificate"))?;
            let md = digest(&[&key.serialize()]);
            key = self
                .secp
                .recover_ecdsa(&md, &rs)
                .map_err(|_| Error::Check("a certificate that does not verify"))?;
        }
        if !roots.contains(&key) {
            return Err(Error::Check(
                "its certificates do not lead to Coinkite's factory: it is not a genuine card",
            ));
        }
        Ok(())
    }

    /// The factory root as a key.
    pub fn factory_root() -> PublicKey {
        PublicKey::from_slice(&FACTORY_ROOT).expect("a valid key")
    }

    /// Waits one second of the card's delay after wrong codes (`wait`):
    /// the delay still left.
    pub fn wait(&mut self) -> Result<u64, Error> {
        let m = self.send("wait", &[])?;
        let left = match m.get("auth_delay") {
            None => 0,
            Some(_) => m.uint("auth_delay")?.min(3600),
        };
        self.status.auth_delay = left;
        Ok(left)
    }

    fn need(&self, satscard: bool) -> Result<(), Error> {
        if (self.status.product == Product::Satscard) != satscard {
            return Err(Error::Usage(if satscard {
                "this is not a SATSCARD"
            } else {
                "this is not a TAPSIGNER"
            }));
        }
        Ok(())
    }

    // SATSCARD

    /// The active slot's key (no CVC): the card signs our nonce with it,
    /// and its address must match the one `status` gives in part.
    pub fn read_slot(&mut self) -> Result<PublicKey, Error> {
        self.need(true)?;
        let (active, _) = self.status.slots.ok_or(Malformed("slots"))?;
        let addr = self
            .status
            .addr
            .clone()
            .ok_or(Error::Usage("the active slot has no key yet"))?;
        let n = nonce();
        let card_nonce = self.nonce;
        let m = self.send("read", &[("nonce", Arg::Bytes(&n))])?;
        let sig = m.array::<64>("sig")?;
        let key = Self::key(m.bytes("pubkey")?)?;
        let slot = u8::try_from(active).map_err(|_| Malformed("slots"))?;
        self.verify(&key, &digest(&[OPENDIME, &card_nonce, &n, &[slot]]), &sig)?;
        let full = address(&key, self.status.network());
        let (left, right) = match (addr.find('_'), addr.rfind('_')) {
            (Some(l), Some(r)) => (&addr[..l], &addr[r + 1..]),
            _ => return Err(Malformed("addr").into()),
        };
        if left.len() != ADDR_TRIM
            || right.len() != ADDR_TRIM
            || !full.starts_with(left)
            || !full.ends_with(right)
        {
            return Err(Error::Check("its key does not match its address"));
        }
        Ok(key)
    }

    /// Checks that the active slot's key `slot` was made from the slot's
    /// chain code (`derive`): the card proves its master key, and that key
    /// with the chain code gives `slot` at `m/0`. The chain code.
    pub fn check_derivation(&mut self, slot: &PublicKey) -> Result<[u8; 32], Error> {
        self.need(true)?;
        let n = nonce();
        let card_nonce = self.nonce;
        let m = self.send("derive", &[("nonce", Arg::Bytes(&n))])?;
        let sig = m.array::<64>("sig")?;
        let chain_code = m.array::<32>("chain_code")?;
        let master = Self::key(m.bytes("master_pubkey")?)?;
        self.verify(
            &master,
            &digest(&[OPENDIME, &card_nonce, &n, &chain_code]),
            &sig,
        )?;
        let x = Xpub {
            network: NetworkKind::Main,
            depth: 0,
            parent_fingerprint: Default::default(),
            child_number: ChildNumber::from_normal_idx(0).expect("0"),
            public_key: master,
            chain_code: ChainCode::from(chain_code),
        };
        let child = x
            .ckd_pub(&self.secp, ChildNumber::from_normal_idx(0).expect("0"))
            .map_err(|_| Error::Check("its key cannot be derived"))?;
        if child.public_key != *slot {
            return Err(Error::Check(
                "its slot key was not made from its chain code",
            ));
        }
        Ok(chain_code)
    }

    /// Unseals the active slot (cannot be undone) and returns its private
    /// key, which must give `expected`, the slot's key read before.
    pub fn unseal(&mut self, cvc: &[u8], expected: &PublicKey) -> Result<SecretKeyBytes, Error> {
        self.need(true)?;
        let (active, _) = self.status.slots.ok_or(Malformed("slots"))?;
        let a = self.auth("unseal", cvc)?;
        let m = self.send(
            "unseal",
            &[
                ("slot", Arg::Uint(active.into())),
                ("epubkey", Arg::Bytes(&a.epubkey)),
                ("xcvc", Arg::Bytes(&a.xcvc)),
            ],
        )?;
        if m.uint("slot")? != u64::from(active) {
            return Err(Error::Check("it unsealed another slot"));
        }
        let key = self.revealed(&m, &a)?;
        if PublicKey::from_secret_key(&self.secp, &key) != *expected {
            return Err(Error::Check("the key it revealed is not the slot's key"));
        }
        self.refresh()?;
        Ok(SecretKeyBytes::new(&key))
    }

    /// A private key in a reply, unmasked and checked.
    fn revealed(&self, m: &Map, a: &Auth) -> Result<SecretKey, Error> {
        let masked = Zeroizing::new(m.array::<32>("privkey")?);
        let raw = Zeroizing::new(xor(&masked, &a.session[..]));
        let key = SecretKey::from_slice(&raw[..])
            .map_err(|_| Error::Check("a private key that is not valid"))?;
        if m.has("pubkey")
            && Self::key(m.bytes("pubkey")?)? != PublicKey::from_secret_key(&self.secp, &key)
        {
            return Err(Error::Check("a private key that does not match its key"));
        }
        Ok(key)
    }

    /// What slot `slot` holds; with the CVC, an unsealed slot's key.
    pub fn dump(&mut self, slot: u32, cvc: Option<&[u8]>) -> Result<Slot, Error> {
        self.need(true)?;
        let auth = cvc.map(|c| self.auth("dump", c)).transpose()?;
        let mut args = vec![("slot", Arg::Uint(slot.into()))];
        if let Some(a) = &auth {
            args.push(("epubkey", Arg::Bytes(&a.epubkey)));
            args.push(("xcvc", Arg::Bytes(&a.xcvc)));
        }
        let m = self.send("dump", &args)?;
        if m.uint("slot")? != u64::from(slot) {
            return Err(Error::Check("it told about another slot"));
        }
        let net = self.status.network();
        if let (Some(a), true) = (&auth, m.has("privkey")) {
            let key = self.revealed(&m, a)?;
            let addr = address(&PublicKey::from_secret_key(&self.secp, &key), net);
            return Ok(Slot::Unsealed {
                addr,
                key: Some(SecretKeyBytes::new(&key)),
            });
        }
        if m.has("used") && !m.flag("used")? {
            return Ok(Slot::Unused);
        }
        if m.flag("sealed")? {
            let addr = match m.get("addr") {
                None => None,
                Some(_) => Some(shown(m.text("addr")?, 90)),
            };
            return Ok(Slot::Sealed { addr });
        }
        if m.has("sealed") {
            let addr = shown(m.text("addr")?, 90);
            // Since 1.0.3 the key comes along: it must give the address.
            if m.has("pubkey") && address(&Self::key(m.bytes("pubkey")?)?, net) != addr {
                return Err(Error::Check(
                    "an unsealed slot's key does not match its address",
                ));
            }
            return Ok(Slot::Unsealed { addr, key: None });
        }
        Err(Malformed("dump").into())
    }

    // TAPSIGNER

    /// Sets the derivation in effect to `path` (hardened steps only) and
    /// returns the key there, which the card proves it holds.
    pub fn derive(&mut self, cvc: &[u8], path: &[u32]) -> Result<Derived, Error> {
        self.need(false)?;
        if path.len() > MAX_PATH || path.iter().any(|c| c & 0x8000_0000 == 0) {
            return Err(Error::Usage(
                "TAPSIGNER derives hardened paths of up to 8 steps",
            ));
        }
        let n = nonce();
        let card_nonce = self.nonce;
        let a = self.auth("derive", cvc)?;
        let m = self.send(
            "derive",
            &[
                ("path", Arg::Path(path)),
                ("nonce", Arg::Bytes(&n)),
                ("epubkey", Arg::Bytes(&a.epubkey)),
                ("xcvc", Arg::Bytes(&a.xcvc)),
            ],
        )?;
        let sig = m.array::<64>("sig")?;
        let chain_code = m.array::<32>("chain_code")?;
        let master = Self::key(m.bytes("master_pubkey")?)?;
        let pubkey = Self::key(m.bytes("pubkey")?)?;
        self.verify(
            &pubkey,
            &digest(&[OPENDIME, &card_nonce, &n, &chain_code]),
            &sig,
        )?;
        if path.is_empty() && pubkey != master {
            return Err(Error::Check("its master key differs from itself"));
        }
        self.status.path = Some(path.to_vec());
        Ok(Derived {
            master,
            chain_code,
            pubkey,
        })
    }

    /// The extended public key of the master (`master`) or of the
    /// derivation in effect, as the card serializes it.
    pub fn xpub(&mut self, cvc: &[u8], master: bool) -> Result<Xpub, Error> {
        self.need(false)?;
        let a = self.auth("xpub", cvc)?;
        let m = self.send(
            "xpub",
            &[
                ("master", Arg::Bool(master)),
                ("epubkey", Arg::Bytes(&a.epubkey)),
                ("xcvc", Arg::Bytes(&a.xcvc)),
            ],
        )?;
        let raw = m.array::<78>("xpub")?;
        Xpub::decode(&raw).map_err(|_| Error::Check("an extended key that is not valid"))
    }

    /// Signs `digest` with the key at `subpath` (at most two normal steps)
    /// below the derivation in effect: the key and its signature, checked.
    pub fn sign(
        &mut self,
        cvc: &[u8],
        subpath: &[u32],
        digest: &[u8; 32],
    ) -> Result<(PublicKey, Signature), Error> {
        self.need(false)?;
        if subpath.len() > 2 || subpath.iter().any(|c| c & 0x8000_0000 != 0) {
            return Err(Error::Usage(
                "TAPSIGNER signs at most two normal steps below its path",
            ));
        }
        for _ in 0..SIGN_TRIES {
            let a = self.auth("sign", cvc)?;
            let masked = xor(digest, &a.session[..]);
            let r = self.send(
                "sign",
                &[
                    ("slot", Arg::Uint(0)),
                    ("subpath", Arg::Path(subpath)),
                    ("digest", Arg::Bytes(&masked)),
                    ("epubkey", Arg::Bytes(&a.epubkey)),
                    ("xcvc", Arg::Bytes(&a.xcvc)),
                ],
            );
            let m = match r {
                Err(Error::Card { code: UNLUCKY, .. }) => continue,
                r => r?,
            };
            let sig = m.array::<64>("sig")?;
            let key = Self::key(m.bytes("pubkey")?)?;
            let msg = Message::from_digest(*digest);
            self.verify(&key, &msg, &sig)?;
            let mut s = Signature::from_compact(&sig).map_err(|_| Malformed("sig"))?;
            s.normalize_s();
            return Ok((key, s));
        }
        Err(Error::Usage("the card kept failing to sign: try again"))
    }
}

/// A key's native segwit address (every SATSCARD address is one).
pub fn address(key: &PublicKey, network: Network) -> String {
    Address::p2wpkh(&CompressedPublicKey(*key), network).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idents() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(b"f"), "MY");
        // Coinkite's `card_pubkey_to_ident`, run on this key.
        let k = PublicKey::from_slice(
            &bitcoin::hex::FromHex::from_hex(
                "0312d005ca1501b1603c3b00412eefe27c6b20a74c29377263b357b3aff12de6fa",
            )
            .map(|v: Vec<u8>| v)
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ident(&k), "IYKC5-XN6ZN-3AGAA-BWABB");
    }

    /// A SATSCARD's status as firmware 1.0.3 sends it (an indefinite map,
    /// slot 1 of 10), with made-up values: the curve's generator as the
    /// card's key, an invented birth height, address and nonce.
    #[test]
    fn satscard_status_as_sent() {
        let hex = "bf6570726f746f016376657265312e302e336562697274681a000c350065736c6f747382010a646164647278236263317177353038643671655f5f5f7a6172766172793063357877376b763866337434667075626b657958210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817986a636172645f6e6f6e63655042000102030405060708090a0b0c0d0eff";
        let b: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let st = status_of(&b).unwrap();
        assert_eq!(st.product, Product::Satscard);
        assert_eq!(st.slots, Some((1, 10)));
        assert_eq!(st.version, "1.0.3");
        assert_eq!(st.birth, 800_000);
        assert!(!st.testnet);
        assert_eq!(st.ident().len(), 23);
    }

    #[test]
    fn nonces_are_never_flat() {
        for _ in 0..100 {
            let n = nonce();
            assert!(n.iter().any(|b| *b != n[0]));
        }
    }

    #[test]
    fn messages_for_people() {
        assert!(
            Error::Card {
                code: BAD_AUTH,
                msg: "bad auth".into()
            }
            .to_string()
            .contains("wrong code")
        );
        assert_eq!(shown("1.0.3\x1b[0m", 16), "1.0.3[0m");
    }
}
