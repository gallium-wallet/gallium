//! Multisig: m of n keys, `sortedmulti` behind P2WSH (BIP48 script 2')
//! or P2SH-P2WSH (script 1').
//!
//! A multisig account is a [`Policy`]: the threshold, every key (account
//! xpub with its master fingerprint and path) and the script type. Each
//! address derives every key at `…/change/index`, sorts the public keys
//! (BIP67) and pays to `m <keys…> n CHECKMULTISIG` behind the script hash.
//! The policy is the backup: seed words alone cannot restore a multisig
//! wallet, so it is shown as a descriptor
//! (`wsh(sortedmulti(2,[fp/48h/0h/0h/2h]xpub…/<0;1>/*,…))#checksum`).

use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::opcodes::all::OP_CHECKMULTISIG;
use bitcoin::script::{Builder, Instruction};
use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::{Address, Network, NetworkKind, PublicKey, ScriptBuf};

use crate::types::ScriptType;
use crate::watch::{Chains, WatchError, descriptor_checksum};

/// Most keys in one multisig (standard P2WSH CHECKMULTISIG limit we use).
pub const MAX_KEYS: usize = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiKey {
    pub fingerprint: Fingerprint,
    /// Path of `xpub` from its master key.
    pub path: DerivationPath,
    pub xpub: Xpub,
}

impl MultiKey {
    /// `[fingerprint/48h/0h/0h/2h]xpub…`
    pub fn expr(&self) -> String {
        let p = self.path.to_string().replace('\'', "h");
        let p = p.trim_start_matches('m').trim_start_matches('/');
        if p.is_empty() {
            format!("[{}]{}", self.fingerprint, self.xpub)
        } else {
            format!("[{}/{p}]{}", self.fingerprint, self.xpub)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub threshold: usize,
    /// In the order given (the script sorts the derived keys).
    pub keys: Vec<MultiKey>,
    /// [`ScriptType::P2wshMulti`] or [`ScriptType::P2shP2wshMulti`].
    pub script_type: ScriptType,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("{0} of {1}: the threshold must be 1 to the number of keys")]
    Threshold(usize, usize),
    #[error("a multisig has 2 to {MAX_KEYS} keys")]
    Count,
    #[error("key {0} appears twice")]
    Duplicate(usize),
    #[error("key {0} is for another network")]
    Network(usize),
    #[error("not a multisig script type")]
    ScriptType,
}

/// The BIP48 script number: 2' for P2WSH, 1' for P2SH-P2WSH.
pub fn bip48_script(st: ScriptType) -> Option<u32> {
    match st {
        ScriptType::P2wshMulti => Some(2),
        ScriptType::P2shP2wshMulti => Some(1),
        _ => None,
    }
}

/// m/48'/coin'/account'/script' for a multisig key.
pub fn bip48_path(coin: u32, account: u32, st: ScriptType) -> Option<DerivationPath> {
    let h = |i| ChildNumber::from_hardened_idx(i).ok();
    Some(DerivationPath::from(vec![
        h(48)?,
        h(coin)?,
        h(account)?,
        h(bip48_script(st)?)?,
    ]))
}

/// m/87'/coin'/account' for a multisig key (BIP87): one step short of
/// BIP48, whose script step the descriptor makes needless.
pub fn bip87_path(coin: u32, account: u32) -> Option<DerivationPath> {
    let h = |i| ChildNumber::from_hardened_idx(i).ok();
    Some(DerivationPath::from(vec![h(87)?, h(coin)?, h(account)?]))
}

/// Where device `device` gives its key for a new multisig: the BIP48 path,
/// but for Tangem the BIP87 one. Its cards derive at most five steps, and
/// the addresses' keys are two below.
pub fn device_path(
    device: &str,
    coin: u32,
    account: u32,
    st: ScriptType,
) -> Option<DerivationPath> {
    match device {
        "tangem" => bip87_path(coin, account),
        _ => bip48_path(coin, account, st),
    }
}

/// Whether `device` can sign with the addresses' keys below a multisig key
/// at `path`, two normal steps below it. Tangem's cards derive at most five
/// steps ([`device_path`]), a Keycard ten, a TAPSIGNER eight hardened ones.
pub fn device_signs_below(device: &str, path: &DerivationPath) -> bool {
    match device {
        "tangem" => path.len() <= 3,
        "keycard" => path.len() <= 8,
        "tapsigner" => path.len() <= 8 && path.into_iter().all(|c| c.is_hardened()),
        _ => true,
    }
}

fn rel(change: bool, index: u32) -> Option<[ChildNumber; 2]> {
    Some([
        ChildNumber::from_normal_idx(change as u32).ok()?,
        ChildNumber::from_normal_idx(index).ok()?,
    ])
}

/// `m <sorted keys> n CHECKMULTISIG`.
pub fn sorted_script(threshold: usize, keys: &[PublicKey]) -> ScriptBuf {
    let mut keys = keys.to_vec();
    keys.sort_by_key(|k| k.inner.serialize());
    let mut b = Builder::new().push_int(threshold as i64);
    for k in &keys {
        b = b.push_key(k);
    }
    b.push_int(keys.len() as i64)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script()
}

/// `(m, keys in script order)` of a bare `m <keys> n CHECKMULTISIG` script.
pub fn parse_script(s: &bitcoin::Script) -> Option<(usize, Vec<PublicKey>)> {
    let ins: Vec<Instruction> = s.instructions().collect::<Result<_, _>>().ok()?;
    let num = |i: &Instruction| -> Option<usize> {
        match i {
            Instruction::Op(op) => {
                let c = op.to_u8();
                (0x51..=0x60).contains(&c).then(|| (c - 0x50) as usize)
            }
            Instruction::PushBytes(b) if b.len() == 1 && b.as_bytes()[0] <= 16 => {
                Some(b.as_bytes()[0] as usize)
            }
            _ => None,
        }
    };
    if ins.len() < 4 {
        return None;
    }
    let m = num(&ins[0])?;
    let n = num(&ins[ins.len() - 2])?;
    if ins[ins.len() - 1] != Instruction::Op(OP_CHECKMULTISIG) || n != ins.len() - 3 {
        return None;
    }
    let keys = ins[1..ins.len() - 2]
        .iter()
        .map(|i| match i {
            Instruction::PushBytes(b) if b.len() == 33 => PublicKey::from_slice(b.as_bytes()).ok(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    (m >= 1 && m <= n).then_some((m, keys))
}

/// The output script of a multisig witness script.
pub fn script_pubkey(st: ScriptType, ws: &bitcoin::Script) -> Option<ScriptBuf> {
    let wsh = ScriptBuf::new_p2wsh(&ws.wscript_hash());
    match st {
        ScriptType::P2wshMulti => Some(wsh),
        ScriptType::P2shP2wshMulti => Some(ScriptBuf::new_p2sh(&wsh.script_hash())),
        _ => None,
    }
}

/// Estimated virtual size of a signed m-of-n input.
pub fn input_vbytes(st: ScriptType, m: usize, n: usize) -> f64 {
    // Witness: item count, empty item, m signatures (≈72 + 1), the script
    // (3 + 34 per key, plus its length prefix).
    let script = 3 + 34 * n;
    let witness = 1 + 1 + m * 73 + script + if script < 253 { 1 } else { 3 };
    let base = 41.0
        + if st == ScriptType::P2shP2wshMulti {
            35.0
        } else {
            0.0
        };
    base + witness as f64 / 4.0
}

impl Policy {
    pub fn new(
        threshold: usize,
        keys: Vec<MultiKey>,
        script_type: ScriptType,
        network: Network,
    ) -> Result<Policy, PolicyError> {
        if !script_type.is_multisig() {
            return Err(PolicyError::ScriptType);
        }
        if keys.len() < 2 || keys.len() > MAX_KEYS {
            return Err(PolicyError::Count);
        }
        if threshold < 1 || threshold > keys.len() {
            return Err(PolicyError::Threshold(threshold, keys.len()));
        }
        for (i, k) in keys.iter().enumerate() {
            if k.xpub.network != NetworkKind::from(network) {
                return Err(PolicyError::Network(i + 1));
            }
            if keys[..i]
                .iter()
                .any(|o| o.xpub.public_key == k.xpub.public_key)
            {
                return Err(PolicyError::Duplicate(i + 1));
            }
        }
        Ok(Policy {
            threshold,
            keys,
            script_type,
        })
    }

    /// Every key at `…/change/index`, with its full origin.
    pub fn derive<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        change: bool,
        index: u32,
    ) -> Option<Vec<(PublicKey, Fingerprint, DerivationPath)>> {
        let r = rel(change, index)?;
        self.keys
            .iter()
            .map(|k| {
                let x = k.xpub.derive_pub(secp, &r).ok()?;
                Some((
                    PublicKey::new(x.public_key),
                    k.fingerprint,
                    k.path.extend(r),
                ))
            })
            .collect()
    }

    pub fn witness_script<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        change: bool,
        index: u32,
    ) -> Option<ScriptBuf> {
        let keys: Vec<PublicKey> = self
            .derive(secp, change, index)?
            .into_iter()
            .map(|k| k.0)
            .collect();
        Some(sorted_script(self.threshold, &keys))
    }

    pub fn address<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        change: bool,
        index: u32,
        network: Network,
    ) -> Option<Address> {
        let ws = self.witness_script(secp, change, index)?;
        let spk = script_pubkey(self.script_type, &ws)?;
        Address::from_script(&spk, network).ok()
    }

    pub fn input_vbytes(&self) -> f64 {
        input_vbytes(self.script_type, self.threshold, self.keys.len())
    }

    /// "2 of 3".
    pub fn size(&self) -> String {
        format!("{} of {}", self.threshold, self.keys.len())
    }

    /// The vault number (the account of BIP48 or BIP87) where every key's
    /// path has the same one.
    pub fn vault_number(&self) -> Option<u32> {
        let number = |path: &DerivationPath| {
            let steps: Vec<u32> = path
                .into_iter()
                .map(|c| match c {
                    ChildNumber::Hardened { index } => Some(*index),
                    ChildNumber::Normal { .. } => None,
                })
                .collect::<Option<_>>()?;
            match steps[..] {
                [48, _, n, _] | [87, _, n] => Some(n),
                _ => None,
            }
        };
        let first = number(&self.keys.first()?.path)?;
        self.keys
            .iter()
            .all(|k| number(&k.path) == Some(first))
            .then_some(first)
    }

    /// How `backup`, a saved setup, differs from this multisig, in plain
    /// words; empty when it brings back the same one. The order of the
    /// keys does not matter: the script sorts them.
    pub fn differences(&self, backup: &Policy, network: Network) -> Vec<String> {
        let mut out = Vec::new();
        if self.size() != backup.size() {
            out.push(format!(
                "It is for {} keys, this vault for {}.",
                backup.size(),
                self.size()
            ));
        }
        if self.script_type != backup.script_type {
            out.push(format!(
                "Its addresses are {}, this vault's {}.",
                backup.script_type.label(),
                self.script_type.label()
            ));
        }
        // What the addresses come from.
        let same = |a: &MultiKey, b: &MultiKey| {
            a.xpub.public_key == b.xpub.public_key && a.xpub.chain_code == b.xpub.chain_code
        };
        for k in &self.keys {
            match backup.keys.iter().find(|b| same(k, b)) {
                None => out.push(format!("Key [{}] of this vault is not in it.", k.fingerprint)),
                Some(b) if b.fingerprint != k.fingerprint || b.path != k.path => {
                    out.push(format!(
                        "Key [{}] is there, but as [{}] at another path or from another seed: devices may refuse to sign with it.",
                        k.fingerprint, b.fingerprint
                    ))
                }
                Some(_) => {}
            }
        }
        for b in &backup.keys {
            if !self.keys.iter().any(|k| same(k, b)) {
                out.push(format!(
                    "Its key [{}] is not one of this vault's.",
                    b.fingerprint
                ));
            }
        }
        // The proof of it: the addresses themselves.
        let secp = Secp256k1::verification_only();
        let first = |p: &Policy| -> Vec<Option<Address>> {
            [false, true]
                .iter()
                .flat_map(|c| (0..5).map(|i| p.address(&secp, *c, i, network)))
                .collect()
        };
        let (a, b) = (first(self), first(backup));
        if out.is_empty() && (a != b || a.contains(&None)) {
            out.push("Its first addresses are not this vault's.".into());
        }
        out
    }

    /// The descriptor with both chains (`/<0;1>/*`) and its checksum.
    pub fn descriptor(&self) -> String {
        let keys: Vec<String> = self
            .keys
            .iter()
            .map(|k| format!("{}/<0;1>/*", k.expr()))
            .collect();
        let inner = format!("sortedmulti({},{})", self.threshold, keys.join(","));
        let d = match self.script_type {
            ScriptType::P2shP2wshMulti => format!("sh(wsh({inner}))"),
            _ => format!("wsh({inner})"),
        };
        match descriptor_checksum(&d) {
            Some(c) => format!("{d}#{c}"),
            None => d,
        }
    }

    /// If `path` is under one of the keys (`origin/change/index`):
    /// (change, index).
    pub fn locate(&self, fp: Fingerprint, path: &DerivationPath) -> Option<(bool, u32)> {
        for k in &self.keys {
            if k.fingerprint != fp {
                continue;
            }
            let base: &[ChildNumber] = k.path.as_ref();
            let full: &[ChildNumber] = path.as_ref();
            if full.len() == base.len() + 2 && full.starts_with(base) {
                match (full[base.len()], full[base.len() + 1]) {
                    (ChildNumber::Normal { index: c }, ChildNumber::Normal { index: i })
                        if c <= 1 =>
                    {
                        return Some((c == 1, i));
                    }
                    _ => {}
                }
            }
        }
        None
    }
}

/// A key of a multisig by itself: `[fp/path]xpub` (any SLIP-132 prefix, with
/// or without `/<0;1>/*`).
pub fn parse_key(s: &str) -> Result<MultiKey, WatchError> {
    let (key, _, suffix) = split_key(s)?;
    if !suffix.is_empty() {
        Chains::parse(suffix)?.whole()?;
    }
    Ok(key)
}

/// `[fp/path]xpub` and what follows it, with the multisig type its prefix
/// names (Ypub, Zpub), if any.
fn split_key(s: &str) -> Result<(MultiKey, Option<ScriptType>, &str), WatchError> {
    let s = s.trim();
    let (origin, rest) = match s.strip_prefix('[') {
        Some(r) => r
            .split_once(']')
            .ok_or(WatchError::Descriptor("unclosed key origin"))?,
        None => {
            return Err(WatchError::Descriptor(
                "each key needs its origin [fingerprint/path]",
            ));
        }
    };
    let (fp, path) = origin.split_once('/').unwrap_or((origin, ""));
    let fingerprint =
        Fingerprint::from_str(fp).map_err(|_| WatchError::Descriptor("bad origin fingerprint"))?;
    let path = if path.is_empty() {
        DerivationPath::master()
    } else {
        DerivationPath::from_str(&format!("m/{path}"))
            .map_err(|_| WatchError::Descriptor("bad origin path"))?
    };
    let (key, suffix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (xpub, implied) = crate::watch::parse_any_xpub(key)?;
    let key = MultiKey {
        fingerprint,
        path,
        xpub,
    };
    Ok((key, implied.filter(|t| t.is_multisig()), suffix))
}

/// `wsh(sortedmulti(m,key,…))` or `sh(wsh(sortedmulti(…)))`, checksum
/// optional (checked when present), for both chains.
pub fn parse_descriptor(s: &str, network: Network) -> Result<Policy, WatchError> {
    let (policy, chains) = parse_chains(s, network)?;
    chains.whole()?;
    Ok(policy)
}

/// Like [`parse_descriptor`], also taking a descriptor for one chain.
pub(crate) fn parse_chains(s: &str, network: Network) -> Result<(Policy, Chains), WatchError> {
    let s = s.trim();
    let body = match s.split_once('#') {
        Some((d, sum)) => {
            if descriptor_checksum(d).as_deref() != Some(sum) {
                return Err(WatchError::Checksum);
            }
            d
        }
        None => s,
    };
    let (inner, st) = if let Some(r) = body
        .strip_prefix("sh(wsh(sortedmulti(")
        .and_then(|r| r.strip_suffix(")))"))
    {
        (r, ScriptType::P2shP2wshMulti)
    } else if let Some(r) = body
        .strip_prefix("wsh(sortedmulti(")
        .and_then(|r| r.strip_suffix("))"))
    {
        (r, ScriptType::P2wshMulti)
    } else if body.contains("multi(") && !body.contains("sortedmulti(") {
        return Err(WatchError::Descriptor(
            "only sortedmulti (keys in sorted order)",
        ));
    } else {
        return Err(WatchError::Descriptor(
            "multisig must be wsh(sortedmulti(…)) or sh(wsh(sortedmulti(…)))",
        ));
    };
    let mut parts = inner.split(',');
    let m: usize = parts
        .next()
        .and_then(|p| p.trim().parse().ok())
        .ok_or(WatchError::Descriptor("bad threshold"))?;
    let mut keys = Vec::new();
    let mut chains = None;
    for p in parts {
        let (key, implied, suffix) = split_key(p)?;
        if implied.is_some_and(|t| t != st) {
            return Err(WatchError::Conflict);
        }
        let c = Chains::parse(suffix)?;
        if *chains.get_or_insert(c) != c {
            return Err(WatchError::Descriptor(
                "its keys differ in what follows them (…/0/*, …/1/*)",
            ));
        }
        keys.push(key);
    }
    let chains = chains.ok_or(WatchError::Descriptor("a multisig has 2 to 15 keys"))?;
    let policy = Policy::new(m, keys, st, network).map_err(|e| match e {
        PolicyError::Network(_) => WatchError::Network(match network {
            Network::Bitcoin => "Mainnet",
            _ => "a test network",
        }),
        PolicyError::Count => WatchError::Descriptor("a multisig has 2 to 15 keys"),
        PolicyError::Threshold(..) => WatchError::Descriptor("bad threshold"),
        PolicyError::Duplicate(_) => WatchError::Descriptor("the same key appears twice"),
        PolicyError::ScriptType => WatchError::Descriptor("not multisig"),
    })?;
    Ok((policy, chains))
}

/// A multisig from another wallet: a descriptor, a Coldcard-style setup
/// file (Coldcard, Passport, Keystone, Sparrow's export for them) or a
/// BSMS record (BIP129), with the name it carries, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    pub policy: Policy,
    pub name: Option<String>,
}

/// Longest name taken from a setup file (cut there).
pub const MAX_NAME: usize = 40;

/// Whether `text` is meant as one of the three, so that what is wrong with
/// it is worth saying.
pub fn looks_like_import(text: &str) -> bool {
    text.trim_start().starts_with("BSMS")
        || text.contains("multi(")
        || text.lines().any(|l| {
            l.split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("policy"))
        })
}

/// Reads whichever of the three `text` is. Comment lines (`#`) and blank
/// lines are skipped.
pub fn parse_import(text: &str, network: Network) -> Result<Imported, WatchError> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let first = lines.first().copied().unwrap_or_default();
    if first.starts_with("BSMS") {
        return parse_bsms(&lines, network);
    }
    if lines.iter().any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("policy"))
    }) {
        return parse_setup_file(&lines, network);
    }
    // One descriptor for each chain, as Bitcoin Core writes them.
    if let [a, b] = lines[..]
        && let (Ok((p, c)), Ok((q, d))) = (parse_chains(a, network), parse_chains(b, network))
    {
        if p != q || !c.completes(d) {
            return Err(WatchError::Descriptor(
                "two descriptors, but not the receive and change ones of one multisig",
            ));
        }
        return Ok(Imported {
            policy: p,
            name: None,
        });
    }
    // A descriptor, maybe wrapped over lines.
    let joined: String = lines.concat();
    Ok(Imported {
        policy: parse_descriptor(&joined, network)?,
        name: None,
    })
}

/// BIP129: `BSMS 1.0`, the descriptor, the path restrictions, the first
/// address (checked: it must be what the descriptor gives). All four are
/// needed: a record cut short has lost what shows that it was changed.
fn parse_bsms(lines: &[&str], network: Network) -> Result<Imported, WatchError> {
    if lines.first() != Some(&"BSMS 1.0") {
        return Err(WatchError::Descriptor("only BSMS 1.0 records"));
    }
    let [_, desc, paths, addr] = lines else {
        return Err(WatchError::Descriptor(
            "BSMS: not a whole record: it has four lines, the last one the first address",
        ));
    };
    if !matches!(
        paths.replace(' ', "").as_str(),
        "/0/*,/1/*" | "Nopathrestrictions"
    ) {
        return Err(WatchError::Descriptor(
            "BSMS: only the receive and change paths /0/*,/1/*",
        ));
    }
    let policy = parse_descriptor(desc, network)?;
    let secp = Secp256k1::verification_only();
    let first = policy
        .address(&secp, false, 0, network)
        .ok_or(WatchError::Descriptor("BSMS: no first address"))?;
    if first.to_string() != **addr {
        return Err(WatchError::Descriptor(
            "BSMS: its first address is not what its keys give",
        ));
    }
    Ok(Imported { policy, name: None })
}

/// The Coldcard multisig setup file:
///
/// ```text
/// Name: Family vault
/// Policy: 2 of 3
/// Derivation: m/48'/0'/0'/2'
/// Format: P2WSH
///
/// 73C5DA0A: xpub…
/// Derivation: m/48'/0'/1'/2'     (applies to the keys after it)
/// B8688DF1: Zpub…
/// ```
fn parse_setup_file(lines: &[&str], network: Network) -> Result<Imported, WatchError> {
    let bad = WatchError::Descriptor;
    let mut name = None;
    let mut threshold = None;
    let mut n = None;
    let mut path: Option<DerivationPath> = None;
    let mut st = None;
    let mut implied = Vec::new();
    let mut keys = Vec::new();
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            return Err(bad("setup file: a line without \"key: value\""));
        };
        let (k, v) = (k.trim(), v.trim());
        match k.to_ascii_lowercase().as_str() {
            "name" => {
                let clean: String = v.chars().filter(|c| !c.is_control()).collect();
                let clean: String = clean.trim().chars().take(MAX_NAME).collect();
                name = Some(clean.trim_end().to_string()).filter(|n| !n.is_empty());
            }
            "policy" => {
                let (m, of) = v
                    .split_once("of")
                    .ok_or(bad("setup file: Policy must be \"m of n\""))?;
                threshold = Some(
                    m.trim()
                        .parse::<usize>()
                        .map_err(|_| bad("setup file: bad Policy"))?,
                );
                n = Some(
                    of.trim()
                        .parse::<usize>()
                        .map_err(|_| bad("setup file: bad Policy"))?,
                );
            }
            "derivation" => {
                let p = format!("m/{}", v.trim_start_matches("m/"));
                path = Some(
                    DerivationPath::from_str(&p).map_err(|_| bad("setup file: bad Derivation"))?,
                );
            }
            "format" => {
                st = Some(match v.to_ascii_uppercase().as_str() {
                    "P2WSH" => ScriptType::P2wshMulti,
                    "P2SH-P2WSH" | "P2WSH-P2SH" => ScriptType::P2shP2wshMulti,
                    "P2SH" => {
                        return Err(bad(
                            "setup file: legacy P2SH multisig is not supported (P2WSH or P2SH-P2WSH)",
                        ));
                    }
                    _ => return Err(bad("setup file: unknown Format")),
                })
            }
            fp if fp.len() == 8 && fp.chars().all(|c| c.is_ascii_hexdigit()) => {
                let fingerprint =
                    Fingerprint::from_str(fp).map_err(|_| bad("setup file: bad fingerprint"))?;
                let (xpub, t) = crate::watch::parse_any_xpub(v)?;
                implied.extend(t.filter(|t| t.is_multisig()));
                let path = path
                    .clone()
                    .ok_or(bad("setup file: a key before any Derivation"))?;
                keys.push(MultiKey {
                    fingerprint,
                    path,
                    xpub,
                });
            }
            // Other fields some wallets add are left alone.
            _ => {}
        }
    }
    let m = threshold.ok_or(bad("setup file: no Policy"))?;
    if n != Some(keys.len()) {
        return Err(bad("setup file: Policy and the number of keys differ"));
    }
    let st = st.ok_or(bad(
        "setup file: no Format line, which means legacy P2SH and is not supported; if the wallet is P2WSH, add \"Format: P2WSH\"",
    ))?;
    if implied.iter().any(|t| *t != st) {
        return Err(bad(
            "setup file: its Format and its keys' prefix (Ypub, Zpub) disagree",
        ));
    }
    let policy = Policy::new(m, keys, st, network).map_err(|e| match e {
        PolicyError::Network(_) => WatchError::Network(match network {
            Network::Bitcoin => "Mainnet",
            _ => "a test network",
        }),
        _ => bad("setup file: not a valid multisig"),
    })?;
    Ok(Imported { policy, name })
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP48-style test keys from the "abandon … about" seed and two
    // others; addresses checked against Sparrow / Bitcoin Core.
    fn policy() -> Policy {
        let secp = Secp256k1::new();
        let keys = [
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        ]
        .iter()
        .map(|w| {
            let m = bip39::Mnemonic::parse(*w).unwrap();
            let master =
                bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, &m.to_seed("")).unwrap();
            let path = bip48_path(0, 0, ScriptType::P2wshMulti).unwrap();
            let x = master.derive_priv(&secp, &path).unwrap();
            MultiKey {
                fingerprint: master.fingerprint(&secp),
                path,
                xpub: Xpub::from_priv(&secp, &x),
            }
        })
        .collect();
        Policy::new(2, keys, ScriptType::P2wshMulti, Network::Bitcoin).unwrap()
    }

    #[test]
    fn devices_sign_below_their_own_paths() {
        for device in ["trezor", "tangem"] {
            for st in [ScriptType::P2wshMulti, ScriptType::P2shP2wshMulti] {
                let path = device_path(device, 0, 0, st).unwrap();
                assert!(device_signs_below(device, &path));
            }
        }
        let bip48 = bip48_path(0, 0, ScriptType::P2wshMulti).unwrap();
        assert!(!device_signs_below("tangem", &bip48));
        let path = |p: &str| p.parse::<DerivationPath>().unwrap();
        let deep = path("48h/0h/0h/2h/0h/0h/0h/0h");
        let deeper = path("48h/0h/0h/2h/0h/0h/0h/0h/0h");
        for device in ["keycard", "tapsigner"] {
            assert!(device_signs_below(device, &deep));
            assert!(!device_signs_below(device, &deeper));
        }
        // A TAPSIGNER derives only hardened steps of its own.
        assert!(!device_signs_below("tapsigner", &path("48h/0")));
        assert!(device_signs_below("keycard", &path("48h/0")));
    }

    /// A saved setup is the vault's own, in any order and form, or each
    /// difference is named.
    #[test]
    fn a_backup_is_compared() {
        let net = Network::Bitcoin;
        let p = policy();
        let diff = |b: &Policy| p.differences(b, net);
        let file = parse_import(&p.setup_file("Family"), net).unwrap().policy;
        assert_eq!(diff(&file), Vec::<String>::new());
        let mut b = p.clone();
        b.keys.reverse();
        assert!(diff(&b).is_empty());
        b.threshold = 1;
        assert_eq!(diff(&b), ["It is for 1 of 3 keys, this vault for 2 of 3."]);
        let mut b = p.clone();
        b.script_type = ScriptType::P2shP2wshMulti;
        assert_eq!(diff(&b).len(), 1);
        let mut b = p.clone();
        b.keys.pop();
        assert_eq!(diff(&b).len(), 2);
        // The same seed at another path is another key.
        let secp = Secp256k1::new();
        let mut b = p.clone();
        let next = [ChildNumber::from_normal_idx(0).unwrap()];
        b.keys[0].xpub = b.keys[0].xpub.derive_pub(&secp, &next).unwrap();
        let said = diff(&b);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].ends_with("is not in it.") && said[1].starts_with("Its key"));
        // The same keys, their origin told wrong.
        let mut b = p.clone();
        b.keys[1].path = bip48_path(0, 1, ScriptType::P2wshMulti).unwrap();
        let said = diff(&b);
        assert!(
            said.len() == 1 && said[0].contains("another path"),
            "{said:?}"
        );
    }

    #[test]
    fn descriptor_round_trip() {
        let p = policy();
        let d = p.descriptor();
        assert!(d.starts_with("wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]xpub"));
        assert_eq!(parse_descriptor(&d, Network::Bitcoin).unwrap(), p);
        // Without checksum, and the nested form.
        let body = d.split('#').next().unwrap();
        assert_eq!(parse_descriptor(body, Network::Bitcoin).unwrap(), p);
        let nested = format!("sh({body})");
        assert_eq!(
            parse_descriptor(&nested, Network::Bitcoin)
                .unwrap()
                .script_type,
            ScriptType::P2shP2wshMulti
        );
        assert!(parse_descriptor(&d.replace("2,[", "4,["), Network::Bitcoin).is_err());
        assert!(parse_descriptor(&d, Network::Testnet).is_err());
    }

    #[test]
    fn setup_file_and_bsms() {
        let p = policy();
        let keys: String = p
            .keys
            .iter()
            .map(|k| format!("{}: {}\n", k.fingerprint.to_string().to_uppercase(), k.xpub))
            .collect();
        let file = format!(
            "# Coldcard Multisig setup file\n#\nName: Family\nPolicy: 2 of 3\nDerivation: m/48'/0'/0'/2'\nFormat: P2WSH\n\n{keys}"
        );
        let got = parse_import(&file, Network::Bitcoin).unwrap();
        assert_eq!(got.policy, p);
        assert_eq!(got.name.as_deref(), Some("Family"));
        let cut = file.replace("2 of 3", "2 of 4");
        assert!(parse_import(&cut, Network::Bitcoin).is_err());
        assert!(looks_like_import(&cut) && !looks_like_import("abandon abandon about"));
        // A name is one short line of text, or none.
        let named = |n: &str| {
            let f = file.replace("Name: Family", &format!("Name: {n}"));
            parse_import(&f, Network::Bitcoin).unwrap().name
        };
        assert_eq!(named("a\u{7}\u{1b}b").as_deref(), Some("ab"));
        assert_eq!(named(&"x".repeat(500)), Some("x".repeat(MAX_NAME)));
        assert_eq!(named("\u{7}"), None);
        assert!(parse_import(&file.replace("P2WSH", "P2SH"), Network::Bitcoin).is_err());
        let nested = parse_import(&file.replace("P2WSH", "P2SH-P2WSH"), Network::Bitcoin).unwrap();
        assert_eq!(nested.policy.script_type, ScriptType::P2shP2wshMulti);

        // Coldcard: without a Format it is legacy P2SH.
        let none = file.replace("Format: P2WSH\n", "");
        assert!(parse_import(&none, Network::Bitcoin).is_err());

        let secp = Secp256k1::verification_only();
        let template = p
            .descriptor()
            .split('#')
            .next()
            .unwrap()
            .replace("/<0;1>/*", "/**");
        let first = p.address(&secp, false, 0, Network::Bitcoin).unwrap();
        let bsms = format!("BSMS 1.0\n{template}\n/0/*,/1/*\n{first}\n");
        assert_eq!(parse_import(&bsms, Network::Bitcoin).unwrap().policy, p);
        let wrong = bsms.replace(
            &first.to_string(),
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        assert!(parse_import(&wrong, Network::Bitcoin).is_err());
        let free = bsms.replace("/0/*,/1/*", "No path restrictions");
        assert_eq!(parse_import(&free, Network::Bitcoin).unwrap().policy, p);
        // Cut short, or with more than a record has.
        for n in 1..4 {
            let cut: Vec<&str> = bsms.lines().take(n).collect();
            assert!(parse_import(&cut.join("\n"), Network::Bitcoin).is_err());
        }
        assert!(parse_import(&format!("{bsms}x\n"), Network::Bitcoin).is_err());

        // A plain descriptor, with a comment line.
        let d = format!("# exported\n{}", p.descriptor());
        assert_eq!(parse_import(&d, Network::Bitcoin).unwrap().policy, p);
    }

    /// `xpub` with the prefix of a P2WSH multisig key (Zpub).
    fn zpub_ms(x: &Xpub) -> String {
        let mut b = x.encode();
        b[..4].copy_from_slice(&0x02aa_7ed3u32.to_be_bytes());
        bitcoin::base58::encode_check(&b)
    }

    /// A descriptor is read as the addresses it has, or not at all.
    #[test]
    fn one_chain_is_not_two() {
        let p = policy();
        let full = p.descriptor().split('#').next().unwrap().to_string();
        let with = |suffix: &str| full.replace("/<0;1>/*", suffix);
        let read = |s: &str| parse_import(s, Network::Bitcoin).map(|i| i.policy);
        let (receive, change) = (with("/0/*"), with("/1/*"));
        assert_eq!(read(&receive), Err(WatchError::ReceiveOnly));
        assert_eq!(read(&change), Err(WatchError::ChangeOnly));
        assert_eq!(
            parse_descriptor(&receive, Network::Bitcoin),
            Err(WatchError::ReceiveOnly)
        );
        // Both, as Bitcoin Core writes them.
        assert_eq!(read(&format!("{receive}\n{change}")).unwrap(), p);
        assert_eq!(read(&format!("{change}\n{receive}")).unwrap(), p);
        assert!(read(&format!("{receive}\n{receive}")).is_err());
        let other = change.replacen("multi(2", "multi(1", 1);
        assert!(read(&format!("{receive}\n{other}")).is_err());
        // A single address, and keys that differ.
        assert!(read(&with("")).is_err());
        assert!(read(&full.replacen("/<0;1>/*", "/0/*", 1)).is_err());
        // One descriptor wrapped over two lines is still one.
        let (a, b) = full.split_at(100);
        assert_eq!(read(&format!("{a}\n{b}")).unwrap(), p);
        // A key by itself has no chain, or both.
        let k = p.keys[0].expr();
        assert_eq!(parse_key(&k).unwrap(), p.keys[0]);
        assert_eq!(parse_key(&format!("{k}/<0;1>/*")).unwrap(), p.keys[0]);
        assert!(parse_key(&format!("{k}/0/*")).is_err());
    }

    /// A Zpub says P2WSH: nothing else is made of it.
    #[test]
    fn prefix_and_script_type_agree() {
        let p = policy();
        let x = p.keys[0].xpub;
        let d = p.descriptor().split('#').next().unwrap().to_string();
        let d = d.replace(&x.to_string(), &zpub_ms(&x));
        assert_eq!(parse_descriptor(&d, Network::Bitcoin).unwrap(), p);
        assert_eq!(
            parse_descriptor(&format!("sh({d})"), Network::Bitcoin),
            Err(WatchError::Conflict)
        );
        let file = |format: &str| {
            let keys: String = p
                .keys
                .iter()
                .map(|k| format!("{}: {}\n", k.fingerprint, zpub_ms(&k.xpub)))
                .collect();
            format!("Policy: 2 of 3\nDerivation: m/48'/0'/0'/2'\nFormat: {format}\n{keys}")
        };
        assert_eq!(
            parse_import(&file("P2WSH"), Network::Bitcoin)
                .unwrap()
                .policy,
            p
        );
        assert!(parse_import(&file("P2SH-P2WSH"), Network::Bitcoin).is_err());
    }

    #[test]
    fn script_and_address() {
        let secp = Secp256k1::new();
        let p = policy();
        let ws = p.witness_script(&secp, false, 0).unwrap();
        let (m, keys) = parse_script(&ws).unwrap();
        assert_eq!(m, 2);
        assert_eq!(keys.len(), 3);
        let mut sorted = keys.clone();
        sorted.sort_by_key(|k| k.inner.serialize());
        assert_eq!(keys, sorted);
        let a = p.address(&secp, false, 0, Network::Bitcoin).unwrap();
        assert!(a.to_string().starts_with("bc1q"));
        assert_eq!(a.to_string().len(), 62);
        let (fp, path) = {
            let d = p.derive(&secp, true, 7).unwrap();
            (d[1].1, d[1].2.clone())
        };
        assert_eq!(p.locate(fp, &path), Some((true, 7)));
        assert!(input_vbytes(ScriptType::P2wshMulti, 2, 3) > 100.0);
    }
}
