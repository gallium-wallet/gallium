//! What a watch-only wallet can watch, parsed from what people paste:
//!
//! - extended public keys: `xpub`/`tpub` (any script type, chosen by the
//!   caller), `ypub`/`upub` (nested segwit, BIP49), `zpub`/`vpub` (native
//!   segwit, BIP84), optionally with a key origin `[fingerprint/path]`;
//! - single-key output descriptors of an account: `pkh(…)`, `sh(wpkh(…))`,
//!   `wpkh(…)`, `tr(…)` with `…/<0;1>/*`, `…/0/*` or `…/1/*` (a checksum
//!   `#…`, if present, must be right);
//! - multisig descriptors: `wsh(sortedmulti(…))`, `sh(wsh(sortedmulti(…)))`
//!   (see `multisig`);
//! - addresses (P2PKH, P2SH, P2WPKH, P2TR).
//!
//! Error messages never repeat the input: a private key pasted by mistake
//! must not end up in a log or on screen.

use std::str::FromStr;

use bitcoin::base58;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::{Address, AddressType, NetworkKind};

use crate::types::{Chain, ScriptType};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchItem {
    /// An account: receive (`/0/*`) and change (`/1/*`) addresses under
    /// `xpub`. `script_type` is `None` for a plain xpub/tpub: the caller
    /// picks one.
    Account {
        xpub: Xpub,
        script_type: Option<ScriptType>,
        /// Master fingerprint and path of `xpub`, when given.
        origin: Option<(Fingerprint, DerivationPath)>,
    },
    Address(Address),
    /// A multisig account (all its keys).
    Multisig(crate::multisig::Policy),
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WatchError {
    #[error("this is a private key; only public keys and addresses can be watched")]
    Private,
    #[error(
        "a multisig key (Ypub/Zpub) alone is not enough: paste the multisig descriptor with all keys"
    )]
    Multisig,
    #[error("for another network than this wallet's ({0})")]
    Network(&'static str),
    #[error("{0} addresses are not supported yet (only single-key ones)")]
    AddressType(String),
    #[error("descriptor checksum does not match")]
    Checksum,
    #[error("unsupported descriptor: {0}")]
    Descriptor(&'static str),
    #[error("the descriptor's script type and its key's prefix disagree")]
    Conflict,
    #[error("not an address, extended public key or descriptor")]
    Unknown,
}

// SLIP-132 version bytes of extended public keys.
const XPUB: u32 = 0x0488_b21e;
const YPUB: u32 = 0x049d_7cb2;
const ZPUB: u32 = 0x04b2_4746;
const YPUB_MS: u32 = 0x0295_b43f;
const ZPUB_MS: u32 = 0x02aa_7ed3;
const TPUB: u32 = 0x0435_87cf;
const UPUB: u32 = 0x044a_5262;
const VPUB: u32 = 0x045f_1cf6;
const UPUB_MS: u32 = 0x0242_89ef;
const VPUB_MS: u32 = 0x0257_5483;

fn looks_private(s: &str) -> bool {
    let p = s.get(1..4) == Some("prv") || s.get(1..4) == Some("PRV");
    p && s.len() > 100
}

/// An extended public key in any single-key SLIP-132 form, and the script
/// type its prefix implies (`None` for xpub/tpub).
pub fn parse_xpub(s: &str) -> Result<(Xpub, Option<ScriptType>), WatchError> {
    match parse_any_xpub(s)? {
        (_, Some(t)) if t.is_multisig() => Err(WatchError::Multisig),
        r => Ok(r),
    }
}

/// Like [`parse_xpub`], also taking the multisig forms (Ypub, Zpub, Upub,
/// Vpub).
pub fn parse_any_xpub(s: &str) -> Result<(Xpub, Option<ScriptType>), WatchError> {
    if looks_private(s) {
        return Err(WatchError::Private);
    }
    let mut b = base58::decode_check(s).map_err(|_| WatchError::Unknown)?;
    if b.len() != 78 {
        return Err(WatchError::Unknown);
    }
    let version = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let (main, st) = match version {
        XPUB => (true, None),
        YPUB => (true, Some(ScriptType::P2shP2wpkh)),
        ZPUB => (true, Some(ScriptType::P2wpkh)),
        TPUB => (false, None),
        UPUB => (false, Some(ScriptType::P2shP2wpkh)),
        VPUB => (false, Some(ScriptType::P2wpkh)),
        YPUB_MS => (true, Some(ScriptType::P2shP2wshMulti)),
        ZPUB_MS => (true, Some(ScriptType::P2wshMulti)),
        UPUB_MS => (false, Some(ScriptType::P2shP2wshMulti)),
        VPUB_MS => (false, Some(ScriptType::P2wshMulti)),
        // xprv, yprv, zprv, tprv, uprv, vprv (and multisig forms).
        0x0488_ade4 | 0x049d_7878 | 0x04b2_430c | 0x0435_8394 | 0x044a_4e28 | 0x045f_18bc
        | 0x0295_b005 | 0x02aa_7a99 | 0x0242_85b5 | 0x0257_5048 => {
            return Err(WatchError::Private);
        }
        _ => return Err(WatchError::Unknown),
    };
    let std = if main { XPUB } else { TPUB };
    b[..4].copy_from_slice(&std.to_be_bytes());
    let x = Xpub::decode(&b).map_err(|_| WatchError::Unknown)?;
    Ok((x, st))
}

// ---- descriptor checksum (BIP380)

const INPUT_CHARSET: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(symbols: &[u64]) -> u64 {
    const G: [u64; 5] = [
        0xf5dee51989,
        0xa9fdca3312,
        0x1bab10e32d,
        0x3706b1677a,
        0x644d626ffd,
    ];
    let mut chk = 1u64;
    for &v in symbols {
        let top = chk >> 35;
        chk = ((chk & 0x7_ffff_ffff) << 5) ^ v;
        for (i, g) in G.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// The 8-character checksum of a descriptor (without `#`).
pub fn descriptor_checksum(desc: &str) -> Option<String> {
    let mut symbols = Vec::new();
    let mut groups = Vec::new();
    for c in desc.chars() {
        let v = INPUT_CHARSET.find(c)? as u64;
        symbols.push(v & 31);
        groups.push(v >> 5);
        if groups.len() == 3 {
            symbols.push(groups[0] * 9 + groups[1] * 3 + groups[2]);
            groups.clear();
        }
    }
    match groups.len() {
        1 => symbols.push(groups[0]),
        2 => symbols.push(groups[0] * 3 + groups[1]),
        _ => {}
    }
    symbols.extend([0; 8]);
    let c = polymod(&symbols) ^ 1;
    Some(
        (0..8)
            .map(|i| CHECKSUM_CHARSET[((c >> (5 * (7 - i))) & 31) as usize] as char)
            .collect(),
    )
}

/// `[fingerprint/path]key/suffix` inside a descriptor.
fn parse_key_expr(s: &str) -> Result<KeyExpr, WatchError> {
    let (origin, rest) = parse_origin(s)?;
    let (key, suffix) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    match suffix {
        "/<0;1>/*" | "/0/*" | "/1/*" => {}
        "" => {
            return Err(WatchError::Descriptor(
                "only ranged descriptors (…/<0;1>/*)",
            ));
        }
        _ => {
            return Err(WatchError::Descriptor(
                "only …/<0;1>/*, …/0/* or …/1/* derivation",
            ));
        }
    }
    let (x, st) = parse_xpub(key)?;
    Ok((x, st, origin))
}

fn parse_descriptor(s: &str, chain: Chain) -> Result<WatchItem, WatchError> {
    if s.contains("multi(") {
        return crate::multisig::parse_descriptor(s, chain.network()).map(WatchItem::Multisig);
    }
    let body = match s.split_once('#') {
        Some((d, sum)) => {
            if descriptor_checksum(d).as_deref() != Some(sum) {
                return Err(WatchError::Checksum);
            }
            d
        }
        None => s,
    };
    let forms: [(&str, &str, ScriptType); 4] = [
        ("sh(wpkh(", "))", ScriptType::P2shP2wpkh),
        ("wpkh(", ")", ScriptType::P2wpkh),
        ("pkh(", ")", ScriptType::P2pkh),
        ("tr(", ")", ScriptType::P2tr),
    ];
    for (open, close, st) in forms {
        if let Some(inner) = body.strip_prefix(open).and_then(|r| r.strip_suffix(close)) {
            if inner.contains(['(', ')', ',']) {
                return Err(WatchError::Descriptor("only single-key descriptors"));
            }
            let (xpub, implied, origin) = parse_key_expr(inner)?;
            if implied.is_some_and(|t| t != st) {
                return Err(WatchError::Conflict);
            }
            return Ok(WatchItem::Account {
                xpub,
                script_type: Some(st),
                origin,
            });
        }
    }
    Err(WatchError::Descriptor("only pkh, sh(wpkh), wpkh and tr"))
}

fn script_type_of(a: &Address) -> Result<ScriptType, WatchError> {
    match a.address_type() {
        Some(AddressType::P2pkh) => Ok(ScriptType::P2pkh),
        // Could be anything behind the hash; single-key nested segwit is
        // by far the most common, and only matters for fee estimates.
        Some(AddressType::P2sh) => Ok(ScriptType::P2shP2wpkh),
        Some(AddressType::P2wpkh) => Ok(ScriptType::P2wpkh),
        Some(AddressType::P2tr) => Ok(ScriptType::P2tr),
        Some(AddressType::P2wsh) => Err(WatchError::AddressType("P2WSH (script/multisig)".into())),
        Some(t) => Err(WatchError::AddressType(t.to_string())),
        None => Err(WatchError::AddressType("unknown".into())),
    }
}

/// The script type a watched address is treated as.
pub fn address_script_type(a: &Address) -> Option<ScriptType> {
    script_type_of(a).ok()
}

/// One line: an extended public key, a descriptor or an address, for a
/// wallet on `chain`.
pub fn parse_item(s: &str, chain: Chain) -> Result<WatchItem, WatchError> {
    let s = s.trim();
    if looks_private(s) {
        return Err(WatchError::Private);
    }
    let item = if s.contains('(') {
        parse_descriptor(s, chain)?
    } else if s.starts_with('[') {
        let (xpub, script_type, origin) = parse_key_expr_plain(s)?;
        WatchItem::Account {
            xpub,
            script_type,
            origin,
        }
    } else if let Ok((xpub, script_type)) = parse_xpub(s) {
        WatchItem::Account {
            xpub,
            script_type,
            origin: None,
        }
    } else {
        let a = Address::from_str(s).map_err(|_| match parse_xpub(s) {
            Err(e @ (WatchError::Private | WatchError::Multisig)) => e,
            _ => WatchError::Unknown,
        })?;
        let a = a
            .require_network(chain.network())
            .map_err(|_| WatchError::Network(chain.name()))?;
        script_type_of(&a)?;
        WatchItem::Address(a)
    };
    if let WatchItem::Account { xpub, .. } = &item {
        let want = NetworkKind::from(chain.network());
        if xpub.network != want {
            return Err(WatchError::Network(chain.name()));
        }
    }
    Ok(item)
}

/// `[fingerprint/path]xpub` with no derivation suffix (as wallets export
/// an account key).
fn parse_key_expr_plain(s: &str) -> Result<KeyExpr, WatchError> {
    let (origin, key) = parse_origin(s)?;
    let (x, st) = parse_xpub(key)?;
    Ok((x, st, origin))
}

type Origin = Option<(Fingerprint, DerivationPath)>;
/// A key with the script type its prefix implies and its origin.
type KeyExpr = (Xpub, Option<ScriptType>, Origin);

fn parse_origin(s: &str) -> Result<(Origin, &str), WatchError> {
    let Some(r) = s.strip_prefix('[') else {
        return Ok((None, s));
    };
    let (o, rest) = r
        .split_once(']')
        .ok_or(WatchError::Descriptor("unclosed key origin"))?;
    let (fp, path) = o.split_once('/').unwrap_or((o, ""));
    let fp =
        Fingerprint::from_str(fp).map_err(|_| WatchError::Descriptor("bad origin fingerprint"))?;
    let path = if path.is_empty() {
        DerivationPath::master()
    } else {
        DerivationPath::from_str(&format!("m/{path}"))
            .map_err(|_| WatchError::Descriptor("bad origin path"))?
    };
    Ok((Some((fp, path)), rest))
}

/// Every non-empty line of `text`, one item per line. Duplicates (e.g. the
/// receive and change descriptors of one account) are dropped. Returns
/// the items, and the errors by line number (1-based).
pub fn parse_list(text: &str, chain: Chain) -> (Vec<WatchItem>, Vec<(usize, WatchError)>) {
    let mut items: Vec<WatchItem> = Vec::new();
    let mut errors = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        match parse_item(line, chain) {
            Ok(it) if items.contains(&it) => {}
            Ok(it) => items.push(it),
            Err(e) => errors.push((i + 1, e)),
        }
    }
    (items, errors)
}
