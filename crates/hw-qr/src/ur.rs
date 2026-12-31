//! Uniform Resources (BC-UR): what air-gapped devices such as Foundation
//! Passport, Keystone, Jade or SeedSigner put in their (animated) QR codes.
//!
//! - [`Scanner`] collects the QR codes a camera reads, one text at a time,
//!   until the whole message is in (fountain-coded parts arrive in any
//!   order and some may be missed).
//! - [`accounts`] reads a device's account export: `crypto-account`
//!   (all its single-key accounts), `crypto-output` or `crypto-hdkey` (one
//!   account), or `bytes` holding Coldcard-style JSON.
//! - [`psbt_parts`] / [`psbt_of`] carry PSBTs both ways (`crypto-psbt`; the
//!   newer `psbt` type is read too).
//! - [`multisig_key`] reads a device's multisig (BIP48) key export;
//!   [`bytes_parts`] shows it the multisig's setup file.
//! - [`message_parts`] / [`message_signature`] carry a message to sign and
//!   its signature (`btc-sign-request`, `btc-signature`: Keycard Shell).
//!
//! What a camera reads is hostile input: sizes are capped before anything
//! is allocated, and every key that comes out is checked (network, depth,
//! path) before it is used.

use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::{Network, NetworkKind};
use minicbor::Decoder;
use minicbor::data::Type;

use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::MultiKey;
use gallium_core::types::ScriptType;

/// Longest message accepted (a PSBT with many inputs fits easily).
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// Most parts a message may be cut into.
pub const MAX_PARTS: usize = 20_000;
/// Longest text of one QR code.
pub const MAX_TEXT: usize = 8 * 1024;
/// Most accounts taken from one export.
pub const MAX_ACCOUNTS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrError {
    #[error("not a UR code")]
    NotUr,
    #[error("this code is from another export (type {0}); scan one thing at a time")]
    OtherType(String),
    #[error("the code is too large")]
    TooLarge,
    #[error("unreadable code: {0}")]
    Bad(String),
    #[error("{0} codes are not read here")]
    Unsupported(String),
    #[error("for {got}, but this wallet is on {want}")]
    Network { got: String, want: String },
    #[error("no accounts in this export")]
    Empty,
    #[error("a single-signature export: choose Multisig on the device")]
    SingleSig,
}

fn bad(e: impl std::fmt::Display) -> UrError {
    UrError::Bad(e.to_string())
}

/// How far a scan has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Part of a multi-part message: `done` of `total` fragments are
    /// rebuilt; `seen` different codes were read. Mixed codes (sent after
    /// the plain ones) wait until enough others are in, so `done` can stand
    /// still for a while and then jump; `seen` shows the scan is moving.
    Part {
        done: usize,
        seen: usize,
        total: usize,
    },
    /// The whole message is in: see [`Scanner::message`].
    Complete,
}

/// Collects the QR codes of one UR message.
#[derive(Default)]
pub struct Scanner {
    decoder: ur::Decoder,
    total: usize,
    /// Sequence numbers of the codes read (capped: a device keeps counting).
    seen: std::collections::BTreeSet<u64>,
    done: Option<(String, Vec<u8>)>,
    /// A Coldcard Q's codes ([`crate::bbqr`]), instead.
    bbqr: Option<crate::bbqr::Joiner>,
}

/// Most sequence numbers remembered for [`Progress::Part`]'s `seen`.
const MAX_SEEN: usize = 4 * MAX_PARTS;

impl Scanner {
    pub fn new() -> Scanner {
        Scanner::default()
    }

    /// Takes the text of one QR code. Codes repeat while a device loops
    /// through its parts; repeats are harmless.
    pub fn receive(&mut self, text: &str) -> Result<Progress, UrError> {
        if self.done.is_some() {
            return Ok(Progress::Complete);
        }
        let text = text.trim();
        if text.len() > MAX_TEXT {
            return Err(UrError::TooLarge);
        }
        if crate::bbqr::is(text) && self.total == 0 {
            let (progress, file) = self
                .bbqr
                .get_or_insert_with(Default::default)
                .receive(text)?;
            self.done = file.map(|(f, data)| (f.kind().to_string(), data));
            return Ok(progress);
        }
        if self.bbqr.is_some() {
            return Err(UrError::OtherType("UR".into()));
        }
        let lower = text.to_ascii_lowercase();
        let rest = lower.strip_prefix("ur:").ok_or(UrError::NotUr)?;
        let (kind, body) = rest.split_once('/').ok_or(UrError::NotUr)?;
        if let Some(want) = self.decoder.ur_type()
            && want != kind
        {
            return Err(UrError::OtherType(kind.to_string()));
        }
        match body.split_once('/') {
            // One code holds it all.
            None => {
                let (_, data) = ur::ur::decode(&lower).map_err(bad)?;
                if data.len() > MAX_MESSAGE {
                    return Err(UrError::TooLarge);
                }
                self.done = Some((kind.to_string(), data));
                Ok(Progress::Complete)
            }
            Some((seq, payload)) => {
                let (_, total) = seq.split_once('-').ok_or(UrError::NotUr)?;
                let total: usize = total.parse().map_err(|_| UrError::NotUr)?;
                if total == 0 || total > MAX_PARTS {
                    return Err(UrError::TooLarge);
                }
                if self.total != 0 && total != self.total {
                    return Err(UrError::OtherType(kind.to_string()));
                }
                let seq = check_part(payload, total)?;
                self.decoder.receive(&lower).map_err(bad)?;
                self.total = total;
                if self.seen.len() < MAX_SEEN {
                    self.seen.insert(seq);
                }
                if self.decoder.complete() {
                    let data = self.decoder.message().map_err(bad)?.ok_or(UrError::Empty)?;
                    self.done = Some((kind.to_string(), data));
                    return Ok(Progress::Complete);
                }
                Ok(Progress::Part {
                    done: self.decoder.resolved_fragment_count().unwrap_or(0),
                    seen: self.seen.len(),
                    total,
                })
            }
        }
    }

    /// The UR type and message, once complete.
    pub fn message(&self) -> Option<(&str, &[u8])> {
        self.done.as_ref().map(|(t, m)| (t.as_str(), m.as_slice()))
    }
}

/// Checks a fountain part's header before the decoder sees it: a part
/// claims the message length and the fragment count, and the decoder
/// allocates from them. Returns the part's sequence number.
fn check_part(payload: &str, total: usize) -> Result<u64, UrError> {
    let cbor = ur::bytewords::decode(payload, ur::bytewords::Style::Minimal).map_err(bad)?;
    let mut d = Decoder::new(&cbor);
    if d.array().map_err(bad)? != Some(5) {
        return Err(bad("not a fountain part"));
    }
    let seq = d.u64().map_err(bad)?;
    let count = d.u64().map_err(bad)? as usize;
    let length = d.u64().map_err(bad)? as usize;
    let _checksum = d.u32().map_err(bad)?;
    let fragment = d.bytes().map_err(bad)?.len();
    if count != total || length == 0 || length > MAX_MESSAGE || fragment == 0 {
        return Err(UrError::TooLarge);
    }
    // The fragments must cover the message, and not by far more.
    if fragment
        .checked_mul(count)
        .is_none_or(|n| n < length || n > length + fragment)
    {
        return Err(bad("inconsistent part"));
    }
    Ok(seq)
}

// ------------------------------------------------------------ PSBTs

/// The QR codes of a PSBT for a device to scan, in the order shown: the
/// plain parts first, then as many mixed ones as `extra` (a camera that
/// missed some catches up on those). A small PSBT is one code.
pub fn psbt_parts(psbt: &[u8], fragment: usize, extra: usize) -> Vec<String> {
    parts_of("crypto-psbt", psbt, fragment, extra)
}

/// The QR codes of `data` as a `bytes` message (a multisig setup file for
/// a device's Import from QR), in the order shown, like [`psbt_parts`].
pub fn bytes_parts(data: &[u8], fragment: usize, extra: usize) -> Vec<String> {
    parts_of("bytes", data, fragment, extra)
}

fn parts_of(ur_type: &'static str, data: &[u8], fragment: usize, extra: usize) -> Vec<String> {
    let mut cbor = Vec::with_capacity(data.len() + 5);
    // A CBOR byte string: the major type 2 header, then the bytes.
    minicbor::Encoder::new(&mut cbor)
        .bytes(data)
        .expect("writing to a Vec");
    cbor_parts(ur_type, &cbor, fragment, extra)
}

/// The codes of a message that is CBOR already.
fn cbor_parts(ur_type: &'static str, cbor: &[u8], fragment: usize, extra: usize) -> Vec<String> {
    if cbor.len() <= fragment {
        return vec![ur::ur::encode(cbor, &ur::Type::Custom(ur_type)).to_uppercase()];
    }
    let Ok(mut enc) = ur::Encoder::new(cbor, fragment, ur_type) else {
        return Vec::new();
    };
    let n = enc.fragment_count() + extra;
    (0..n)
        .filter_map(|_| enc.next_part().ok())
        .map(|p| p.to_uppercase())
        .collect()
}

/// A PSBT from a scanned message (`crypto-psbt` or `psbt`).
pub fn psbt_of(ur_type: &str, cbor: &[u8]) -> Result<Vec<u8>, UrError> {
    match ur_type {
        "crypto-psbt" | "psbt" => {
            let mut d = Decoder::new(cbor);
            if d.datatype().map_err(bad)? == Type::Tag {
                d.tag().map_err(bad)?;
            }
            Ok(d.bytes().map_err(bad)?.to_vec())
        }
        "bytes" => Ok(byte_string(cbor)?.to_vec()),
        "bbqr-psbt" => Ok(cbor.to_vec()),
        other => Err(UrError::OtherType(other.to_string())),
    }
}

fn byte_string(cbor: &[u8]) -> Result<&[u8], UrError> {
    Decoder::new(cbor).bytes().map_err(bad)
}

// ------------------------------------------------------------ messages

const TAG_UUID: u64 = 37;

/// The QR codes of a message for a device to sign with the key at `path`
/// of the seed `fingerprint`: a `btc-sign-request` (its data type 1, a
/// message), which the device answers with a `btc-signature` naming `id`.
pub fn message_parts(
    id: &[u8; 16],
    message: &[u8],
    fingerprint: Fingerprint,
    path: &DerivationPath,
    fragment: usize,
    extra: usize,
) -> Vec<String> {
    let mut cbor = Vec::with_capacity(message.len() + 80);
    message_request(&mut cbor, id, message, fingerprint, path).expect("writing to a Vec");
    cbor_parts("btc-sign-request", &cbor, fragment, extra)
}

fn message_request(
    out: &mut Vec<u8>,
    id: &[u8; 16],
    message: &[u8],
    fingerprint: Fingerprint,
    path: &DerivationPath,
) -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
    use minicbor::data::Tag;
    let mut e = minicbor::Encoder::new(out);
    e.map(4)?;
    e.u8(1)?.tag(Tag::new(TAG_UUID))?.bytes(id)?;
    e.u8(2)?.bytes(message)?;
    e.u8(3)?.u8(1)?;
    e.u8(4)?.array(1)?.tag(Tag::new(TAG_KEYPATH[0]))?.map(2)?;
    e.u8(1)?.array(2 * path.len() as u64)?;
    for c in path {
        let (ChildNumber::Hardened { index } | ChildNumber::Normal { index }) = *c;
        e.u32(index)?.bool(c.is_hardened())?;
    }
    e.u8(2)?.u32(u32::from_be_bytes(fingerprint.to_bytes()))?;
    Ok(())
}

/// The signature in a device's `btc-signature` answer to the request `id`:
/// 65 bytes, header first. Not checked against the message yet.
pub fn message_signature(ur_type: &str, cbor: &[u8], id: &[u8; 16]) -> Result<[u8; 65], UrError> {
    if ur_type != "btc-signature" {
        return Err(UrError::OtherType(ur_type.to_string()));
    }
    let mut d = Decoder::new(cbor);
    let n = d.map().map_err(bad)?.ok_or_else(|| bad("indefinite map"))?;
    let (mut answers, mut signature) = (false, None);
    for _ in 0..n {
        match d.u64().map_err(bad)? {
            1 => {
                if d.tag().map_err(bad)?.as_u64() != TAG_UUID {
                    return Err(bad("request id"));
                }
                answers = d.bytes().map_err(bad)? == id;
            }
            2 => signature = Some(<[u8; 65]>::try_from(d.bytes().map_err(bad)?).map_err(bad)?),
            _ => d.skip().map_err(bad)?,
        }
    }
    if !answers {
        return Err(bad("the signature is for another request"));
    }
    signature.ok_or_else(|| bad("no signature"))
}

// ------------------------------------------------------------ accounts

/// The accounts in a device's export, for `network`.
pub fn accounts(ur_type: &str, cbor: &[u8], network: Network) -> Result<Vec<Account>, UrError> {
    // A Coldcard Q's Generic JSON: many codes, or one of plain text.
    if matches!(ur_type, "bbqr-json" | "text") {
        let text = std::str::from_utf8(cbor).map_err(|_| bad("not text"))?;
        return export_accounts(&[text.to_string()], network);
    }
    let mut d = Decoder::new(cbor);
    let found = match ur_type {
        "crypto-account" | "account" => account(&mut d, network)?,
        "crypto-output" | "output" => vec![output(&mut d, network, 0)?],
        "crypto-hdkey" | "hdkey" => {
            let k = hdkey(&mut d, network)?;
            vec![Account {
                script_type: k
                    .standard_type()
                    .ok_or_else(|| UrError::Unsupported("keys without a standard path".into()))?,
                key: k.into_account()?,
            }]
        }
        "bytes" => {
            let data = byte_string(cbor)?;
            let text = std::str::from_utf8(data).map_err(|_| bad("not text"))?;
            coldcard_json(text, network)?
        }
        "crypto-psbt" | "psbt" => {
            return Err(UrError::OtherType(ur_type.to_string()));
        }
        other => return Err(UrError::Unsupported(other.to_string())),
    };
    if found.is_empty() {
        return Err(UrError::Empty);
    }
    if found.len() > MAX_ACCOUNTS {
        return Err(UrError::TooLarge);
    }
    Ok(found)
}

// CBOR tags (BCR-2020-006 and their newer 40xxx numbers).
const TAG_HDKEY: [u64; 2] = [303, 40303];
const TAG_KEYPATH: [u64; 2] = [304, 40304];
const TAG_COIN_INFO: [u64; 2] = [305, 40305];
const TAG_OUTPUT: [u64; 2] = [308, 40308];
const TAG_SH: u64 = 400;
const TAG_WSH: u64 = 401;
const TAG_PKH: u64 = 403;
const TAG_WPKH: u64 = 404;
const TAG_TR: u64 = 409;
const TAG_MULTI: u64 = 406;
const TAG_SORTED_MULTI: u64 = 407;

fn account(d: &mut Decoder, network: Network) -> Result<Vec<Account>, UrError> {
    let n = d.map().map_err(bad)?.ok_or_else(|| bad("indefinite map"))?;
    let mut master = None;
    let mut out = Vec::new();
    for _ in 0..n {
        match d.u64().map_err(bad)? {
            1 => master = Some(Fingerprint::from(d.u32().map_err(bad)?.to_be_bytes())),
            2 => {
                let k = d
                    .array()
                    .map_err(bad)?
                    .ok_or_else(|| bad("indefinite array"))?;
                if k as usize > MAX_ACCOUNTS {
                    return Err(UrError::TooLarge);
                }
                for _ in 0..k {
                    match output(d, network, 0) {
                        Ok(a) => out.push(a),
                        // Multisig keys and other scripts are not
                        // accounts of their own: skip them.
                        Err(UrError::Unsupported(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            _ => d.skip().map_err(bad)?,
        }
    }
    if let Some(fp) = master
        && let Some(a) = out.iter().find(|a| a.key.fingerprint != fp)
    {
        return Err(bad(format!(
            "account {} is from another device ({})",
            a.key.path, a.key.fingerprint
        )));
    }
    Ok(out)
}

/// A script expression around one key: `wpkh(k)`, `sh(wpkh(k))`, `pkh(k)`,
/// `tr(k)`. Multisig is refused (it is no single account).
fn output(d: &mut Decoder, network: Network, depth: u32) -> Result<Account, UrError> {
    if depth > 4 {
        return Err(bad("nested too deep"));
    }
    let tag = d.tag().map_err(bad)?.as_u64();
    let script_type = match tag {
        t if TAG_OUTPUT.contains(&t) => return output(d, network, depth + 1),
        TAG_WPKH => ScriptType::P2wpkh,
        TAG_PKH => ScriptType::P2pkh,
        TAG_TR => ScriptType::P2tr,
        TAG_SH => {
            // Only sh(wpkh(…)).
            let inner = d.probe().tag().map_err(bad)?.as_u64();
            if inner != TAG_WPKH {
                d.skip().map_err(bad)?;
                return Err(UrError::Unsupported("this script".into()));
            }
            d.tag().map_err(bad)?;
            ScriptType::P2shP2wpkh
        }
        TAG_WSH | TAG_MULTI | TAG_SORTED_MULTI => {
            d.skip().map_err(bad)?;
            return Err(UrError::Unsupported("multisig".into()));
        }
        _ => {
            d.skip().map_err(bad)?;
            return Err(UrError::Unsupported(format!("script tag {tag}")));
        }
    };
    let key_tag = d.tag().map_err(bad)?.as_u64();
    if !TAG_HDKEY.contains(&key_tag) {
        d.skip().map_err(bad)?;
        return Err(UrError::Unsupported("single keys".into()));
    }
    let k = read_hdkey(d, network)?;
    Ok(Account {
        script_type,
        key: k.into_account()?,
    })
}

struct HdKey {
    key: [u8; 33],
    chain_code: [u8; 32],
    origin: Vec<ChildNumber>,
    source: Option<Fingerprint>,
    depth: Option<u8>,
    parent: Fingerprint,
    network: NetworkKind,
}

impl HdKey {
    fn standard_type(&self) -> Option<ScriptType> {
        let purpose = match self.origin.first()? {
            ChildNumber::Hardened { index } => *index,
            ChildNumber::Normal { .. } => return None,
        };
        ScriptType::ALL.into_iter().find(|t| t.purpose() == purpose)
    }

    fn into_account(self) -> Result<AccountXpub, UrError> {
        let fingerprint = self
            .source
            .ok_or_else(|| bad("the key does not say which device it is from"))?;
        if self.origin.len() > 255
            || self.depth.is_some_and(|d| d as usize != self.origin.len())
            || self.origin.is_empty()
        {
            return Err(bad("the key's path is incomplete"));
        }
        let public_key = bitcoin::secp256k1::PublicKey::from_slice(&self.key)
            .map_err(|_| bad("not a public key"))?;
        let xpub = Xpub {
            network: self.network,
            depth: self.origin.len() as u8,
            parent_fingerprint: self.parent,
            child_number: *self.origin.last().expect("not empty"),
            public_key,
            chain_code: ChainCode::from(self.chain_code),
        };
        Ok(AccountXpub {
            fingerprint,
            path: DerivationPath::from(self.origin),
            xpub,
        })
    }
}

fn hdkey(d: &mut Decoder, network: Network) -> Result<HdKey, UrError> {
    if d.datatype().map_err(bad)? == Type::Tag {
        let t = d.tag().map_err(bad)?.as_u64();
        if !TAG_HDKEY.contains(&t) {
            return Err(bad("not a key"));
        }
    }
    read_hdkey(d, network)
}

fn read_hdkey(d: &mut Decoder, network: Network) -> Result<HdKey, UrError> {
    let n = d.map().map_err(bad)?.ok_or_else(|| bad("indefinite map"))?;
    let mut key = None;
    let mut chain_code = None;
    let mut origin = (Vec::new(), None, None);
    let mut parent = Fingerprint::default();
    let mut testnet = false;
    for _ in 0..n {
        match d.u64().map_err(bad)? {
            1 => {
                if d.bool().map_err(bad)? {
                    return Err(UrError::Unsupported("master keys".into()));
                }
            }
            2 => {
                if d.bool().map_err(bad)? {
                    return Err(UrError::Unsupported("private keys".into()));
                }
            }
            3 => key = Some(<[u8; 33]>::try_from(d.bytes().map_err(bad)?).map_err(bad)?),
            4 => chain_code = Some(<[u8; 32]>::try_from(d.bytes().map_err(bad)?).map_err(bad)?),
            5 => testnet = coin_info(d)?,
            6 => origin = keypath(d)?,
            8 => parent = Fingerprint::from(d.u32().map_err(bad)?.to_be_bytes()),
            _ => d.skip().map_err(bad)?,
        }
    }
    let want_test = network != Network::Bitcoin;
    if testnet != want_test {
        let name = |t: bool| if t { "testnet" } else { "Bitcoin (mainnet)" };
        return Err(UrError::Network {
            got: name(testnet).into(),
            want: name(want_test).into(),
        });
    }
    Ok(HdKey {
        key: key.ok_or_else(|| bad("no key data"))?,
        chain_code: chain_code.ok_or_else(|| bad("no chain code"))?,
        origin: origin.0,
        source: origin.1,
        depth: origin.2,
        parent,
        network: if testnet {
            NetworkKind::Test
        } else {
            NetworkKind::Main
        },
    })
}

/// `use-info`: whether the key is for a test network. Said by the network
/// or, as Keycard Shell does too, by SLIP-44's coin type 1 (testnets).
fn coin_info(d: &mut Decoder) -> Result<bool, UrError> {
    if d.datatype().map_err(bad)? == Type::Tag {
        let t = d.tag().map_err(bad)?.as_u64();
        if !TAG_COIN_INFO.contains(&t) {
            return Err(bad("not coin info"));
        }
    }
    let n = d.map().map_err(bad)?.ok_or_else(|| bad("indefinite map"))?;
    let mut testnet = false;
    for _ in 0..n {
        match d.u64().map_err(bad)? {
            1 => match d.u64().map_err(bad)? {
                0 => {}
                1 => testnet = true,
                _ => return Err(UrError::Unsupported("coins other than bitcoin".into())),
            },
            2 => testnet |= d.u64().map_err(bad)? == 1,
            _ => d.skip().map_err(bad)?,
        }
    }
    Ok(testnet)
}

type Origin = (Vec<ChildNumber>, Option<Fingerprint>, Option<u8>);

fn keypath(d: &mut Decoder) -> Result<Origin, UrError> {
    if d.datatype().map_err(bad)? == Type::Tag {
        let t = d.tag().map_err(bad)?.as_u64();
        if !TAG_KEYPATH.contains(&t) {
            return Err(bad("not a key path"));
        }
    }
    let n = d.map().map_err(bad)?.ok_or_else(|| bad("indefinite map"))?;
    let (mut path, mut source, mut depth) = (Vec::new(), None, None);
    for _ in 0..n {
        match d.u64().map_err(bad)? {
            1 => {
                let k = d
                    .array()
                    .map_err(bad)?
                    .ok_or_else(|| bad("indefinite array"))?;
                if k % 2 != 0 || k > 2 * 255 {
                    return Err(bad("key path"));
                }
                for _ in 0..k / 2 {
                    if d.datatype().map_err(bad)? != Type::U8
                        && d.datatype().map_err(bad)? != Type::U16
                        && d.datatype().map_err(bad)? != Type::U32
                    {
                        return Err(UrError::Unsupported("wildcards in an account path".into()));
                    }
                    let index = d.u32().map_err(bad)?;
                    let hardened = d.bool().map_err(bad)?;
                    let c = if hardened {
                        ChildNumber::from_hardened_idx(index)
                    } else {
                        ChildNumber::from_normal_idx(index)
                    };
                    path.push(c.map_err(bad)?);
                }
            }
            2 => source = Some(Fingerprint::from(d.u32().map_err(bad)?.to_be_bytes())),
            3 => depth = Some(u8::try_from(d.u64().map_err(bad)?).map_err(bad)?),
            _ => d.skip().map_err(bad)?,
        }
    }
    Ok((path, source, depth))
}

/// The JSON account exports in a `bytes` QR code (or on microSD), in
/// `bip44`, `bip49`, `bip84`, `bip86` sections with an `xpub` each:
///
/// - Coldcard's generic export (Passport → Sparrow): the master
///   fingerprint as `xfp` at the top, the path as `deriv`. A section's
///   own `xfp` there is the account key's, not the device's: not used.
/// - Passport → Envoy: no top-level `xfp`; each section has the master
///   fingerprint as `xfp` (a number, Coldcard's little-endian
///   convention) and the path as `derivation`. Only bip84 and bip86.
pub fn coldcard_json(text: &str, network: Network) -> Result<Vec<Account>, UrError> {
    if text.len() > MAX_TEXT * 8 {
        return Err(UrError::TooLarge);
    }
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| bad("not JSON"))?;
    let top = v.get("xfp").map(xfp_of).transpose()?;
    let mut out = Vec::new();
    for (section, script_type) in [
        ("bip84", ScriptType::P2wpkh),
        ("bip86", ScriptType::P2tr),
        ("bip49", ScriptType::P2shP2wpkh),
        ("bip44", ScriptType::P2pkh),
    ] {
        let Some(s) = v.get(section) else { continue };
        let (Some(x), Some(deriv)) = (
            s.get("xpub").and_then(|x| x.as_str()),
            s.get("deriv")
                .or_else(|| s.get("derivation"))
                .and_then(|x| x.as_str()),
        ) else {
            continue;
        };
        let fingerprint = match top {
            Some(fp) => fp,
            None => xfp_of(s.get("xfp").ok_or_else(|| bad("no xfp"))?)?,
        };
        let (xpub, _) = gallium_core::watch::parse_any_xpub(x).map_err(|e| bad(e.to_string()))?;
        if xpub.network != NetworkKind::from(network) {
            return Err(UrError::Network {
                got: format!("{:?}", xpub.network),
                want: format!("{network}"),
            });
        }
        let path: DerivationPath = deriv.parse().map_err(|_| bad("deriv"))?;
        if path.len() != xpub.depth as usize {
            return Err(bad(format!("{section}: path and key disagree")));
        }
        out.push(Account {
            script_type,
            key: AccountXpub {
                fingerprint,
                path,
                xpub,
            },
        });
    }
    Ok(out)
}

/// The most export files taken at once.
pub const MAX_EXPORTS: usize = 20;

/// The accounts in a Coldcard's export files (Generic JSON, one for each
/// account number), all of one wallet and at their standard paths. Not the
/// Taproot one (`bip86`): its firmware does not spend from it.
pub fn export_accounts(files: &[String], network: Network) -> Result<Vec<Account>, UrError> {
    if files.len() > MAX_EXPORTS {
        return Err(UrError::TooLarge);
    }
    let mut out: Vec<Account> = Vec::new();
    for f in files {
        for a in coldcard_json(f, network)? {
            if a.script_type == ScriptType::P2tr {
                continue;
            }
            if out.iter().any(|o| o.key.fingerprint != a.key.fingerprint) {
                return Err(bad("the files are of different wallets"));
            }
            let coin = if network == Network::Bitcoin { 0 } else { 1 };
            let standard = matches!(a.key.path.as_ref(), [
                ChildNumber::Hardened { index: p },
                ChildNumber::Hardened { index: c },
                ChildNumber::Hardened { .. },
            ] if *p == a.script_type.purpose() && *c == coin);
            if !standard {
                return Err(bad(format!("{} is not an account's path", a.key.path)));
            }
            if !out.iter().any(|o| o.key.path == a.key.path) {
                out.push(a);
            }
        }
    }
    if out.is_empty() {
        return Err(bad("no accounts in it"));
    }
    Ok(out)
}

// ------------------------------------------------------------ multisig

/// A device's multisig cosigner key (BIP48) for `script_type`, from its
/// export: Passport → Connect Wallet → Sparrow (or Nunchuk, Keeper) →
/// Multisig gives a `bytes` code of Coldcard's generic multisig JSON,
/// Keycard Shell → Connect software wallet → Bitcoin MultiSig a
/// `crypto-account` of `wsh(key)` and `sh(wsh(key))`.
pub fn multisig_key(
    ur_type: &str,
    cbor: &[u8],
    network: Network,
    script_type: ScriptType,
) -> Result<MultiKey, UrError> {
    match ur_type {
        "bbqr-json" | "text" => {
            let text = std::str::from_utf8(cbor).map_err(|_| bad("not text"))?;
            multisig_json(text, network, script_type)
        }
        "bytes" => {
            let data = byte_string(cbor)?;
            let text = std::str::from_utf8(data).map_err(|_| bad("not text"))?;
            multisig_json(text, network, script_type)
        }
        "crypto-account" | "account" => account_multisig_key(cbor, network, script_type),
        "crypto-output" | "output" | "crypto-hdkey" | "hdkey" => Err(UrError::SingleSig),
        "crypto-psbt" | "psbt" => Err(UrError::OtherType(ur_type.to_string())),
        other => Err(UrError::Unsupported(other.to_string())),
    }
}

/// The multisig key for `script_type` in a `crypto-account`.
fn account_multisig_key(
    cbor: &[u8],
    network: Network,
    script_type: ScriptType,
) -> Result<MultiKey, UrError> {
    let want: &[u64] = match script_type {
        ScriptType::P2wshMulti => &[TAG_WSH],
        ScriptType::P2shP2wshMulti => &[TAG_SH, TAG_WSH],
        other => return Err(UrError::Unsupported(other.label().to_string())),
    };
    let mut d = Decoder::new(cbor);
    let n = d.map().map_err(bad)?.ok_or_else(|| bad("indefinite map"))?;
    let (mut master, mut found, mut single) = (None, None, false);
    for _ in 0..n {
        match d.u64().map_err(bad)? {
            1 => master = Some(Fingerprint::from(d.u32().map_err(bad)?.to_be_bytes())),
            2 => {
                let k = d
                    .array()
                    .map_err(bad)?
                    .ok_or_else(|| bad("indefinite array"))?;
                if k as usize > MAX_ACCOUNTS {
                    return Err(UrError::TooLarge);
                }
                for _ in 0..k {
                    let start = d.position();
                    let (scripts, key) = script_tags(&mut d)?;
                    if key && scripts == want {
                        if found.is_some() {
                            return Err(bad("two keys for one script type"));
                        }
                        found = Some(read_hdkey(&mut d, network)?.into_account()?);
                    } else {
                        single |= key
                            && matches!(
                                scripts[..],
                                [TAG_WPKH] | [TAG_PKH] | [TAG_TR] | [TAG_SH, TAG_WPKH]
                            );
                        d.set_position(start);
                        d.skip().map_err(bad)?;
                    }
                }
            }
            _ => d.skip().map_err(bad)?,
        }
    }
    let Some(k) = found else {
        return Err(if single {
            UrError::SingleSig
        } else {
            bad(format!("no {} key in it", script_type.label()))
        });
    };
    if master.is_some_and(|m| m != k.fingerprint) {
        return Err(bad("the key is from another device"));
    }
    check_bip48(&k.path, network, script_type)?;
    Ok(MultiKey {
        fingerprint: k.fingerprint,
        path: k.path,
        xpub: k.xpub,
    })
}

/// The script tags around an output's key, outermost first, and whether a
/// key follows them.
fn script_tags(d: &mut Decoder) -> Result<(Vec<u64>, bool), UrError> {
    let mut scripts = Vec::new();
    for _ in 0..5 {
        if d.datatype().map_err(bad)? != Type::Tag {
            break;
        }
        let t = d.tag().map_err(bad)?.as_u64();
        if TAG_HDKEY.contains(&t) {
            return Ok((scripts, true));
        }
        if !TAG_OUTPUT.contains(&t) {
            scripts.push(t);
        }
    }
    Ok((scripts, false))
}

/// Refuses a path other than BIP48's for `network` and `script_type`.
fn check_bip48(
    path: &DerivationPath,
    network: Network,
    script_type: ScriptType,
) -> Result<(), UrError> {
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    let script = match script_type {
        ScriptType::P2wshMulti => 2,
        ScriptType::P2shP2wshMulti => 1,
        other => return Err(UrError::Unsupported(other.label().to_string())),
    };
    match path.as_ref() {
        [
            ChildNumber::Hardened { index: 48 },
            ChildNumber::Hardened { index: c },
            ChildNumber::Hardened { .. },
            ChildNumber::Hardened { index: s },
        ] if *c == coin && *s == script => Ok(()),
        _ => Err(bad(format!(
            "{path} is not a BIP48 {} path",
            script_type.label()
        ))),
    }
}

/// Coldcard's generic multisig export, as Passport writes it
/// (`wallets/multisig_json.py`): the master fingerprint as `xfp`, then per
/// script type the key and its path, `p2wsh` / `p2wsh_deriv`
/// (`m/48'/coin'/account'/2'`) and `p2wsh_p2sh` / `p2wsh_p2sh_deriv`
/// (`…/1'`; Coldcard also writes it `p2sh_p2wsh`). The key must be a
/// BIP48 key for `network` at that path (or, in its Generic JSON, the
/// sections `bip48_2` and `bip48_1`): a key of another script type
/// (its SLIP-132 prefix), network or depth is refused.
pub fn multisig_json(
    text: &str,
    network: Network,
    script_type: ScriptType,
) -> Result<MultiKey, UrError> {
    if text.len() > MAX_TEXT * 8 {
        return Err(UrError::TooLarge);
    }
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| bad("not JSON"))?;
    let names: &[&str] = match script_type {
        ScriptType::P2wshMulti => &["p2wsh"],
        ScriptType::P2shP2wshMulti => &["p2wsh_p2sh", "p2sh_p2wsh"],
        other => return Err(UrError::Unsupported(other.label().to_string())),
    };
    let found = names.iter().find_map(|n| {
        let x = v.get(*n)?.as_str()?;
        let d = v.get(format!("{n}_deriv"))?.as_str()?;
        Some((x, d))
    });
    // Coldcard's Generic JSON holds them beside the accounts.
    let generic = || {
        let s = v.get(match script_type {
            ScriptType::P2wshMulti => "bip48_2",
            _ => "bip48_1",
        })?;
        Some((s.get("xpub")?.as_str()?, s.get("deriv")?.as_str()?))
    };
    let Some((x, deriv)) = found.or_else(generic) else {
        let single = ["bip44", "bip49", "bip84", "bip86"]
            .iter()
            .any(|s| v.get(s).is_some());
        return Err(if single {
            UrError::SingleSig
        } else {
            bad(format!("no {} key in it", script_type.label()))
        });
    };
    let fingerprint = xfp_of(v.get("xfp").ok_or_else(|| bad("no xfp"))?)?;
    let (xpub, st) = gallium_core::watch::parse_any_xpub(x).map_err(|e| bad(e.to_string()))?;
    if st.is_some_and(|st| st != script_type) {
        return Err(bad("the key is for another script type"));
    }
    if xpub.network != NetworkKind::from(network) {
        return Err(UrError::Network {
            got: format!("{:?}", xpub.network),
            want: format!("{network}"),
        });
    }
    let path: DerivationPath = deriv.parse().map_err(|_| bad("deriv"))?;
    if path.len() != xpub.depth as usize {
        return Err(bad("path and key disagree"));
    }
    check_bip48(&path, network, script_type)?;
    Ok(MultiKey {
        fingerprint,
        path,
        xpub,
    })
}

/// A master fingerprint in JSON: eight hex digits, or the number Coldcard
/// and Passport keep it as (its bytes little-endian, so `0xD4EEB537` is
/// `37b5eed4`).
fn xfp_of(v: &serde_json::Value) -> Result<Fingerprint, UrError> {
    if let Some(s) = v.as_str() {
        return s.to_ascii_lowercase().parse().map_err(|_| bad("xfp"));
    }
    let n = v.as_u64().ok_or_else(|| bad("xfp"))?;
    let n = u32::try_from(n).map_err(|_| bad("xfp"))?;
    Ok(Fingerprint::from(n.to_le_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(text: &str) -> (String, Vec<u8>) {
        let mut s = Scanner::new();
        assert_eq!(s.receive(text), Ok(Progress::Complete));
        let (t, m) = s.message().unwrap();
        (t.to_string(), m.to_vec())
    }

    /// A crypto-account the way Passport writes one: master fingerprint,
    /// then pkh, sh(wpkh), wpkh and tr outputs around tagged hdkeys.
    fn passport_export(testnet: bool) -> (Vec<u8>, Vec<AccountXpub>) {
        use bitcoin::bip32::Xpriv;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let net = if testnet {
            Network::Testnet
        } else {
            Network::Bitcoin
        };
        let master = Xpriv::new_master(net, &[42u8; 32]).unwrap();
        let fp = master.fingerprint(&secp);
        let coin = u32::from(testnet);
        let mut cbor = Vec::new();
        let mut e = minicbor::Encoder::new(&mut cbor);
        e.map(2)
            .unwrap()
            .u8(1)
            .unwrap()
            .u32(u32::from_be_bytes(fp.to_bytes()))
            .unwrap();
        e.u8(2).unwrap().array(4).unwrap();
        let mut keys = Vec::new();
        for (tags, purpose) in [
            (vec![TAG_PKH], 44),
            (vec![TAG_SH, TAG_WPKH], 49),
            (vec![TAG_WPKH], 84),
            (vec![TAG_TR], 86),
        ] {
            let path: DerivationPath = format!("m/{purpose}'/{coin}'/0'").parse().unwrap();
            let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
            for t in tags {
                e.tag(minicbor::data::Tag::new(t)).unwrap();
            }
            e.tag(minicbor::data::Tag::new(303))
                .unwrap()
                .map(5)
                .unwrap();
            e.u8(3)
                .unwrap()
                .bytes(&xpub.public_key.serialize())
                .unwrap();
            e.u8(4).unwrap().bytes(xpub.chain_code.as_bytes()).unwrap();
            e.u8(5).unwrap().tag(minicbor::data::Tag::new(305)).unwrap();
            e.map(2)
                .unwrap()
                .u8(1)
                .unwrap()
                .u8(0)
                .unwrap()
                .u8(2)
                .unwrap()
                .u32(coin)
                .unwrap();
            e.u8(6)
                .unwrap()
                .tag(minicbor::data::Tag::new(304))
                .unwrap()
                .map(3)
                .unwrap();
            e.u8(1).unwrap().array(6).unwrap();
            for c in path.as_ref() {
                let (ChildNumber::Hardened { index } | ChildNumber::Normal { index }) = *c;
                e.u32(index).unwrap().bool(c.is_hardened()).unwrap();
            }
            e.u8(2)
                .unwrap()
                .u32(u32::from_be_bytes(fp.to_bytes()))
                .unwrap();
            e.u8(3).unwrap().u8(3).unwrap();
            e.u8(8)
                .unwrap()
                .u32(u32::from_be_bytes(xpub.parent_fingerprint.to_bytes()))
                .unwrap();
            keys.push(AccountXpub {
                fingerprint: fp,
                path,
                xpub,
            });
        }
        (cbor, keys)
    }

    #[test]
    fn crypto_account_export() {
        let (cbor, keys) = passport_export(false);
        let text = ur::ur::encode(&cbor, &ur::Type::Custom("crypto-account")).to_uppercase();
        let mut s = Scanner::new();
        assert_eq!(s.receive(&text), Ok(Progress::Complete));
        let (t, m) = s.message().unwrap();
        assert_eq!(t, "crypto-account");
        let a = accounts(t, m, Network::Bitcoin).unwrap();
        let types: Vec<_> = a.iter().map(|x| x.script_type).collect();
        assert_eq!(
            types,
            [
                ScriptType::P2pkh,
                ScriptType::P2shP2wpkh,
                ScriptType::P2wpkh,
                ScriptType::P2tr
            ]
        );
        for (got, want) in a.iter().zip(&keys) {
            assert_eq!(got.key, *want);
            assert_eq!(got.number(), 0);
        }
        // The wrong network is refused, both ways.
        assert!(matches!(
            accounts(t, m, Network::Testnet4),
            Err(UrError::Network { .. })
        ));
        let (cbor, _) = passport_export(true);
        assert!(accounts("crypto-account", &cbor, Network::Testnet4).is_ok());
        assert!(matches!(
            accounts("crypto-account", &cbor, Network::Bitcoin),
            Err(UrError::Network { .. })
        ));
        // Cut short anywhere: an error, never a panic.
        for n in 0..cbor.len() {
            assert!(accounts("crypto-account", &cbor[..n], Network::Testnet4).is_err());
        }
    }

    #[test]
    fn psbt_round_trip_through_parts() {
        let psbt: Vec<u8> = (0..2000u32).map(|i| (i * 7 % 251) as u8).collect();
        let parts = psbt_parts(&psbt, 120, 10);
        assert!(parts.len() > 10 && parts.iter().all(|p| p.starts_with("UR:CRYPTO-PSBT/")));
        // Every other part is missed; the mixed ones fill the gaps, then
        // the loop starts over.
        let mut s = Scanner::new();
        let mut done = false;
        for p in parts.iter().step_by(2).chain(parts.iter()) {
            if s.receive(p).unwrap() == Progress::Complete {
                done = true;
                break;
            }
        }
        assert!(done);
        let (t, m) = s.message().unwrap();
        assert_eq!(psbt_of(t, m).unwrap(), psbt);
        // A small one is a single code.
        let one = psbt_parts(b"psbt", 120, 10);
        assert_eq!(one.len(), 1);
        let (t, m) = scan(&one[0]);
        assert_eq!(psbt_of(&t, &m).unwrap(), b"psbt");
    }

    #[test]
    fn hostile_codes() {
        let mut s = Scanner::new();
        assert_eq!(s.receive("hello"), Err(UrError::NotUr));
        assert_eq!(
            s.receive("ur:bytes/1-99999999/aaaa"),
            Err(UrError::TooLarge)
        );
        assert!(s.receive("ur:bytes/1-3/lpadaxcfaxhdcxaa").is_err());
        let parts = psbt_parts(&[7u8; 600], 100, 0);
        s.receive(&parts[0]).unwrap();
        // Another export's codes do not mix in.
        let other = ur::Encoder::new(&[1u8; 600], 100, "bytes")
            .unwrap()
            .next_part()
            .unwrap();
        assert!(matches!(s.receive(&other), Err(UrError::OtherType(_))));
    }

    /// Coldcard's Generic JSON: one file for each account number.
    #[test]
    fn coldcard_export_files() {
        use bitcoin::bip32::Xpriv;
        let net = Network::Bitcoin;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let file = |seed: u8, coin: u32, n: u32| {
            let m = Xpriv::new_master(net, &[seed; 32]).unwrap();
            let section = |name: &str, path: String| {
                let p: DerivationPath = path.parse().unwrap();
                let x = Xpub::from_priv(&secp, &m.derive_priv(&secp, &p).unwrap());
                format!(r#""{name}":{{"xfp":"00000000","deriv":"{path}","xpub":"{x}"}}"#)
            };
            let s = [
                section("bip44", format!("m/44h/{coin}h/{n}h")),
                section("bip49", format!("m/49h/{coin}h/{n}h")),
                section("bip84", format!("m/84h/{coin}h/{n}h")),
                section("bip86", format!("m/86h/{coin}h/{n}h")),
                section("bip48_1", format!("m/48h/{coin}h/{n}h/1h")),
                section("bip48_2", format!("m/48h/{coin}h/{n}h/2h")),
            ];
            let fp = m.fingerprint(&secp).to_string().to_uppercase();
            format!(
                r#"{{"chain":"BTC","xfp":"{fp}","account":{n},{}}}"#,
                s.join(",")
            )
        };
        let (a, b) = (file(7, 0, 0), file(7, 0, 1));
        let read = export_accounts(&[a.clone(), b.clone(), a.clone()], net).unwrap();
        // No Taproot, from a file or a Q's code.
        assert_eq!(read.len(), 6);
        assert!(read.iter().all(|x| x.script_type != ScriptType::P2tr));
        let q = accounts("text", a.as_bytes(), net).unwrap();
        assert!(q.len() == 3 && q.iter().all(|x| x.script_type != ScriptType::P2tr));
        assert!(
            read.iter()
                .all(|x| x.key.fingerprint == read[0].key.fingerprint)
        );
        for (st, last) in [(ScriptType::P2wshMulti, 2), (ScriptType::P2shP2wshMulti, 1)] {
            let k = multisig_json(&b, net, st).unwrap();
            assert_eq!(k.path.to_string(), format!("48'/0'/1'/{last}'"));
            assert_eq!(k.fingerprint, read[0].key.fingerprint);
        }
        // Two wallets, another coin's path, another network, nothing.
        assert!(export_accounts(&[a.clone(), file(8, 0, 0)], net).is_err());
        assert!(export_accounts(&[file(7, 1, 0)], net).is_err());
        assert!(export_accounts(std::slice::from_ref(&a), Network::Testnet4).is_err());
        assert!(export_accounts(&["{}".into()], net).is_err());
        assert!(export_accounts(&vec![a; MAX_EXPORTS + 1], net).is_err());
    }

    /// Passport's multisig export (`wallets/multisig_json.py`) of a test
    /// key: `xfp`, then `p2sh`, `p2wsh_p2sh`, `p2wsh` with their paths,
    /// the keys SLIP-132 (Ypub, Zpub) or plain when `plain`.
    fn multisig_export(plain: bool, account: u32) -> (String, Fingerprint, Xpub, Xpub) {
        use bitcoin::bip32::Xpriv;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let m = Xpriv::new_master(Network::Bitcoin, &[7u8; 32]).unwrap();
        let fp = m.fingerprint(&secp);
        let at = |p: &str| {
            let p: DerivationPath = p.parse().unwrap();
            Xpub::from_priv(&secp, &m.derive_priv(&secp, &p).unwrap())
        };
        let (nested, native, p2sh) = (
            at(&format!("m/48'/0'/{account}'/1'")),
            at(&format!("m/48'/0'/{account}'/2'")),
            at("m/45'"),
        );
        let show = |x: &Xpub, st| {
            if plain {
                x.to_string()
            } else {
                gallium_core::backup::slip132(x, st)
            }
        };
        let j = format!(
            r#"{{"p2sh_deriv":"m/45'","p2sh":"{}","p2wsh_p2sh_deriv":"m/48'/0'/{account}'/1'","p2wsh_p2sh":"{}","p2wsh_deriv":"m/48'/0'/{account}'/2'","p2wsh":"{}","xfp":"{}"}}"#,
            p2sh,
            show(&nested, ScriptType::P2shP2wshMulti),
            show(&native, ScriptType::P2wshMulti),
            fp.to_string().to_uppercase(),
        );
        (j, fp, native, nested)
    }

    #[test]
    fn passport_multisig_key() {
        for plain in [false, true] {
            let (j, fp, native, nested) = multisig_export(plain, 0);
            let k = multisig_json(&j, Network::Bitcoin, ScriptType::P2wshMulti).unwrap();
            assert_eq!((k.fingerprint, k.xpub), (fp, native));
            assert_eq!(k.path.to_string(), "48'/0'/0'/2'");
            let k = multisig_json(&j, Network::Bitcoin, ScriptType::P2shP2wshMulti).unwrap();
            assert_eq!((k.fingerprint, k.xpub), (fp, nested));
            assert_eq!(k.path.to_string(), "48'/0'/0'/1'");
            // In a `bytes` code, as Passport shows it.
            let mut cbor = Vec::new();
            minicbor::Encoder::new(&mut cbor)
                .bytes(j.as_bytes())
                .unwrap();
            let k = multisig_key("bytes", &cbor, Network::Bitcoin, ScriptType::P2wshMulti).unwrap();
            assert_eq!(k.xpub, native);
            assert!(multisig_json(&j, Network::Testnet4, ScriptType::P2wshMulti).is_err());
            assert!(multisig_json(&j, Network::Bitcoin, ScriptType::P2wpkh).is_err());
        }
        // Another account is read at its own path (the signer asks first).
        let (j, ..) = multisig_export(false, 3);
        let k = multisig_json(&j, Network::Bitcoin, ScriptType::P2wshMulti).unwrap();
        assert_eq!(k.path.to_string(), "48'/0'/3'/2'");
        // Coldcard's spelling of the nested key.
        let (j, _, _, nested) = multisig_export(true, 0);
        let c = j.replace("p2wsh_p2sh", "p2sh_p2wsh");
        let k = multisig_json(&c, Network::Bitcoin, ScriptType::P2shP2wshMulti).unwrap();
        assert_eq!(k.xpub, nested);
    }

    #[test]
    fn passport_multisig_key_refused() {
        let (j, _, native, nested) = multisig_export(false, 0);
        let ms = ScriptType::P2wshMulti;
        // A Ypub (nested) given as the native key.
        let z = gallium_core::backup::slip132(&native, ScriptType::P2wshMulti);
        let y = gallium_core::backup::slip132(&nested, ScriptType::P2shP2wshMulti);
        let swapped = j.replace(&z, &y);
        assert!(multisig_json(&swapped, Network::Bitcoin, ms).is_err());
        // A path that does not fit the key, or is no BIP48 path.
        let bad_path = j.replace("m/48'/0'/0'/2'", "m/48'/0'/0'");
        assert!(multisig_json(&bad_path, Network::Bitcoin, ms).is_err());
        let not48 = j.replace("m/48'/0'/0'/2'", "m/84'/0'/0'/2'");
        assert!(multisig_json(&not48, Network::Bitcoin, ms).is_err());
        let wrong_script = j.replace("m/48'/0'/0'/2'", "m/48'/0'/0'/1'");
        assert!(multisig_json(&wrong_script, Network::Bitcoin, ms).is_err());
        // No xfp; a single-sig export; another code type.
        let no_xfp = j.replace(r#""xfp""#, r#""xfq""#);
        assert!(multisig_json(&no_xfp, Network::Bitcoin, ms).is_err());
        let single = r#"{"xfp":"37B5EED4","bip84":{"deriv":"m/84'/0'/0'","xpub":"x"}}"#;
        assert_eq!(
            multisig_json(single, Network::Bitcoin, ms),
            Err(UrError::SingleSig)
        );
        assert_eq!(
            multisig_key(
                "crypto-account",
                &passport_export(false).0,
                Network::Bitcoin,
                ms
            ),
            Err(UrError::SingleSig)
        );
        assert!(multisig_key("crypto-psbt", &[], Network::Bitcoin, ms).is_err());
        // A private key is never taken.
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let m = bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, &[7u8; 32]).unwrap();
        let p: DerivationPath = "m/48'/0'/0'/2'".parse().unwrap();
        let prv = m.derive_priv(&secp, &p).unwrap().to_string();
        let private = j.replace(&z, &prv);
        assert!(multisig_json(&private, Network::Bitcoin, ms).is_err());
    }

    #[test]
    fn setup_file_round_trip_through_parts() {
        let text = "Name: Vault\nPolicy: 2 of 3\nFormat: P2WSH\n".repeat(20);
        let parts = bytes_parts(text.as_bytes(), 60, 3);
        assert!(parts.len() > 3);
        assert!(parts.iter().all(|p| p.starts_with("UR:BYTES/")));
        let mut s = Scanner::new();
        let mut done = false;
        for p in &parts {
            if s.receive(p).unwrap() == Progress::Complete {
                done = true;
                break;
            }
        }
        assert!(done);
        let (t, m) = s.message().unwrap();
        assert_eq!(t, "bytes");
        assert_eq!(byte_string(m).unwrap(), text.as_bytes());
        // A small one is a single code.
        let one = bytes_parts(b"Name: V", 60, 3);
        assert_eq!(one.len(), 1);
    }

    #[test]
    fn coldcard_style_json() {
        let j = r#"{"chain":"BTC","xfp":"37B5EED4","account":0,
            "bip84":{"name":"p2wpkh","deriv":"m/84'/0'/0'","xpub":"XPUB","_pub":"zpub"}}"#;
        let (_, keys) = passport_export(false);
        let j = j.replace("XPUB", &keys[2].xpub.to_string());
        let a = coldcard_json(&j, Network::Bitcoin).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].script_type, ScriptType::P2wpkh);
        assert_eq!(a[0].key.fingerprint.to_string(), "37b5eed4");
        assert_eq!(a[0].key.path, keys[2].path);
        assert!(coldcard_json(&j, Network::Testnet4).is_err());
        // A section's own xfp (the account key's) does not override the
        // device's.
        let k = j.replace(r#""_pub""#, r#""xfp":"AAAAAAAA","_pub""#);
        let a = coldcard_json(&k, Network::Bitcoin).unwrap();
        assert_eq!(a[0].key.fingerprint.to_string(), "37b5eed4");
    }

    /// Passport → Connect Wallet → Envoy, as passport2's `envoy.py` writes
    /// it (fingerprint a number in each section, path as `derivation`),
    /// the whole way through animated `bytes` codes.
    #[test]
    fn envoy_export() {
        let (_, keys) = passport_export(false);
        let xfp = u32::from_le_bytes([0x37, 0xb5, 0xee, 0xd4]);
        let j = format!(
            r#"{{"acct_name":"Primary","acct_num":0,"hw_version":1.2,"fw_version":"v2.3.5",
            "serial":"abcd-1234","device_name":"Passport",
            "bip84":{{"derivation":"m/84'/0'/0'","xfp":{xfp},"xpub":"{}"}},
            "bip86":{{"derivation":"m/86'/0'/0'","xfp":{xfp},"xpub":"{}"}}}}"#,
            keys[2].xpub, keys[3].xpub
        );
        let mut cbor = Vec::new();
        minicbor::Encoder::new(&mut cbor)
            .bytes(j.as_bytes())
            .unwrap();
        let mut enc = ur::Encoder::new(&cbor, 40, "bytes").unwrap();
        let total = enc.fragment_count();
        let parts: Vec<String> = (0..total * 3).map(|_| enc.next_part().unwrap()).collect();
        // Every third plain part is missed: the mixed ones make up for it.
        let mut s = Scanner::new();
        let mut last_seen = 0;
        let mut done = false;
        for (i, p) in parts.iter().enumerate() {
            if i < total && i % 3 == 0 {
                continue;
            }
            match s.receive(p).unwrap() {
                Progress::Complete => {
                    done = true;
                    break;
                }
                Progress::Part {
                    done,
                    seen,
                    total: t,
                } => {
                    assert_eq!(t, total);
                    assert!(seen > last_seen && done <= seen);
                    last_seen = seen;
                }
            }
        }
        assert!(done);
        let (t, m) = s.message().unwrap();
        let a = accounts(t, m, Network::Bitcoin).unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].script_type, ScriptType::P2wpkh);
        assert_eq!(a[1].script_type, ScriptType::P2tr);
        assert_eq!(a[0].key.fingerprint.to_string(), "37b5eed4");
        assert_eq!(a[1].key.path, keys[3].path);
        // A repeated code is not counted twice.
        let mut s = Scanner::new();
        s.receive(&parts[0]).unwrap();
        assert!(matches!(
            s.receive(&parts[0]),
            Ok(Progress::Part { seen: 1, .. })
        ));
    }

    /// A `crypto-account` as Keycard Shell writes it (`core.c`,
    /// `core_display_public_bitcoin` and `…_multisig`, by `ur.cddl`):
    /// every output tagged 308, each key with `is-private`, `use-info`
    /// (coin type and network both saying testnet), origin, parent and
    /// name.
    fn shell_export(outputs: &[(&[u64], &str)], coin: u32) -> (Vec<u8>, Vec<AccountXpub>) {
        use bitcoin::bip32::Xpriv;
        use minicbor::data::Tag;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let master = Xpriv::new_master(Network::Bitcoin, &[42u8; 32]).unwrap();
        let fp = master.fingerprint(&secp);
        let num = |f: Fingerprint| u32::from_be_bytes(f.to_bytes());
        let mut cbor = Vec::new();
        let mut keys = Vec::new();
        let mut e = minicbor::Encoder::new(&mut cbor);
        e.map(2).unwrap().u8(1).unwrap().u32(num(fp)).unwrap();
        e.u8(2).unwrap().array(outputs.len() as u64).unwrap();
        for (tags, path) in outputs {
            let path: DerivationPath = path.parse().unwrap();
            let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
            e.tag(Tag::new(308)).unwrap();
            for t in *tags {
                e.tag(Tag::new(*t)).unwrap();
            }
            e.tag(Tag::new(303)).unwrap().map(7).unwrap();
            e.u8(2).unwrap().bool(false).unwrap();
            let key = xpub.public_key.serialize();
            e.u8(3).unwrap().bytes(&key).unwrap();
            e.u8(4).unwrap().bytes(xpub.chain_code.as_bytes()).unwrap();
            e.u8(5).unwrap().tag(Tag::new(305)).unwrap().map(2).unwrap();
            e.u8(1).unwrap().u32(coin).unwrap();
            e.u8(2).unwrap().u32(coin).unwrap();
            e.u8(6).unwrap().tag(Tag::new(304)).unwrap().map(3).unwrap();
            e.u8(1).unwrap().array(2 * path.len() as u64).unwrap();
            for c in &path {
                let (ChildNumber::Hardened { index } | ChildNumber::Normal { index }) = *c;
                e.u32(index).unwrap().bool(c.is_hardened()).unwrap();
            }
            e.u8(2).unwrap().u32(num(fp)).unwrap();
            e.u8(3).unwrap().u32(path.len() as u32).unwrap();
            e.u8(8).unwrap().u32(num(xpub.parent_fingerprint)).unwrap();
            e.u8(9).unwrap().str("Keycard Shell").unwrap();
            keys.push(AccountXpub {
                fingerprint: fp,
                path,
                xpub,
            });
        }
        (cbor, keys)
    }

    #[test]
    fn shell_accounts() {
        for coin in [0, 1] {
            let paths: Vec<String> = [84, 49, 44, 86]
                .iter()
                .map(|p| format!("m/{p}'/{coin}'/0'"))
                .collect();
            let (cbor, keys) = shell_export(
                &[
                    (&[TAG_WPKH], &paths[0]),
                    (&[TAG_SH, TAG_WPKH], &paths[1]),
                    (&[TAG_PKH], &paths[2]),
                    (&[TAG_TR], &paths[3]),
                ],
                coin,
            );
            let (net, other) = match coin {
                0 => (Network::Bitcoin, Network::Testnet4),
                _ => (Network::Testnet4, Network::Bitcoin),
            };
            let a = accounts("crypto-account", &cbor, net).unwrap();
            assert_eq!(
                a.iter().map(|a| a.script_type).collect::<Vec<_>>(),
                [
                    ScriptType::P2wpkh,
                    ScriptType::P2shP2wpkh,
                    ScriptType::P2pkh,
                    ScriptType::P2tr
                ]
            );
            for (got, want) in a.iter().zip(&keys) {
                assert_eq!(
                    (&got.key.path, got.key.fingerprint),
                    (&want.path, want.fingerprint)
                );
                assert_eq!(got.key.xpub.public_key, want.xpub.public_key);
            }
            assert!(matches!(
                accounts("crypto-account", &cbor, other),
                Err(UrError::Network { .. })
            ));
            assert_eq!(
                multisig_key("crypto-account", &cbor, net, ScriptType::P2wshMulti),
                Err(UrError::SingleSig)
            );
        }
    }

    #[test]
    fn shell_multisig_key() {
        let outputs: [(&[u64], &str); 3] = [
            (&[TAG_WSH], "m/48'/0'/0'/2'"),
            (&[TAG_SH, TAG_WSH], "m/48'/0'/0'/1'"),
            (&[TAG_SH], "m/45'"),
        ];
        let read = |cbor: &[u8], net, st| multisig_key("crypto-account", cbor, net, st);
        let (cbor, keys) = shell_export(&outputs, 0);
        for (st, want) in [
            (ScriptType::P2wshMulti, &keys[0]),
            (ScriptType::P2shP2wshMulti, &keys[1]),
        ] {
            let k = read(&cbor, Network::Bitcoin, st).unwrap();
            assert_eq!(
                (k.fingerprint, &k.path, k.xpub),
                (want.fingerprint, &want.path, want.xpub)
            );
        }
        // The multisig export has no accounts of its own.
        assert_eq!(
            accounts("crypto-account", &cbor, Network::Bitcoin),
            Err(UrError::Empty)
        );
        let ms = ScriptType::P2wshMulti;
        assert!(matches!(
            read(&cbor, Network::Testnet4, ms),
            Err(UrError::Network { .. })
        ));
        assert!(read(&cbor, Network::Bitcoin, ScriptType::P2wpkh).is_err());
        // Another script's path, no BIP48 path, the key missing, twice.
        for bad in [
            vec![(outputs[0].0, "m/48'/0'/0'/1'")],
            vec![(outputs[0].0, "m/84'/0'/0'")],
            vec![outputs[1], outputs[2]],
            vec![outputs[0], outputs[0]],
        ] {
            assert!(read(&shell_export(&bad, 0).0, Network::Bitcoin, ms).is_err());
        }
        // Another device's fingerprint at the top.
        let mut other = cbor.clone();
        other[3] ^= 1;
        assert!(read(&other, Network::Bitcoin, ms).is_err());
        for n in 0..cbor.len() {
            assert!(read(&cbor[..n], Network::Bitcoin, ms).is_err());
        }
    }

    #[test]
    fn message_request_and_signature() {
        let id = [9u8; 16];
        let fp = Fingerprint::from([1, 2, 3, 4]);
        let path: DerivationPath = "m/84'/0'/0'/0/7".parse().unwrap();
        let one = message_parts(&id, b"hi", fp, &path, 200, 4);
        assert_eq!(one.len(), 1);
        let (t, m) = scan(&one[0]);
        assert_eq!(t, "btc-sign-request");
        // By hand, from the firmware's `ur.cddl`.
        let mut want = vec![0xa4, 0x01, 0xd8, 0x25, 0x50];
        want.extend([9u8; 16]);
        want.extend([0x02, 0x42, b'h', b'i', 0x03, 0x01]);
        want.extend([0x04, 0x81, 0xd9, 0x01, 0x30, 0xa2, 0x01, 0x8a]);
        want.extend([
            0x18, 84, 0xf5, 0x00, 0xf5, 0x00, 0xf5, 0x00, 0xf4, 0x07, 0xf4,
        ]);
        want.extend([0x02, 0x1a, 1, 2, 3, 4]);
        assert_eq!(m, want);
        // A long one is animated.
        assert!(message_parts(&id, &[b'a'; 900], fp, &path, 60, 4).len() > 10);

        let answer = |id: &[u8], sig: &[u8]| {
            let mut c = Vec::new();
            let mut e = minicbor::Encoder::new(&mut c);
            e.map(3).unwrap().u8(1).unwrap();
            e.tag(minicbor::data::Tag::new(37))
                .unwrap()
                .bytes(id)
                .unwrap();
            e.u8(2).unwrap().bytes(sig).unwrap();
            e.u8(3).unwrap().bytes(&[2u8; 33]).unwrap();
            c
        };
        let good = answer(&id, &[31u8; 65]);
        assert_eq!(
            message_signature("btc-signature", &good, &id),
            Ok([31u8; 65])
        );
        assert!(message_signature("crypto-psbt", &good, &id).is_err());
        assert!(message_signature("btc-signature", &good, &[8u8; 16]).is_err());
        assert!(message_signature("btc-signature", &answer(&id, &[31u8; 64]), &id).is_err());
        assert!(message_signature("btc-signature", &[0xa0], &id).is_err());
        for n in 0..good.len() {
            assert!(message_signature("btc-signature", &good[..n], &id).is_err());
        }
    }
}
