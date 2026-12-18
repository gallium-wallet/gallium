//! SLIP-39 Shamir backup shares (Trezor): parsing, checking and combining
//! shares into the master secret, which is used directly as the BIP32
//! seed.
//!
//! A share has 20 words (128-bit secret) or 33 (256-bit), from its own
//! 1024-word list. Shares are in groups: any `group_threshold` groups,
//! each with `member_threshold` of its shares, rebuild the encrypted
//! master secret (Shamir over GF(256)); the passphrase decrypts it (a
//! four-round Feistel cipher with PBKDF2-SHA256), any passphrase giving
//! a valid, different wallet. Checked against the reference test vectors
//! (`data/slip39-vectors.json`).

use std::sync::OnceLock;

use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256};
use zeroize::Zeroizing;

const RADIX_BITS: usize = 10;
const ID_EXP_WORDS: usize = 2;
const CHECKSUM_WORDS: usize = 3;
const METADATA_WORDS: usize = ID_EXP_WORDS + 2 + CHECKSUM_WORDS;
const MIN_WORDS: usize = METADATA_WORDS + 13;
const DIGEST_LEN: usize = 4;
const SECRET_INDEX: u8 = 255;
const DIGEST_INDEX: u8 = 254;
const BASE_ITERATIONS: u32 = 10_000;
const ROUNDS: u8 = 4;

/// The 1024 words, in order.
pub fn words() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| include_str!("../data/slip39-words.txt").lines().collect())
}

fn index_of(w: &str) -> Option<u16> {
    words().binary_search(&w).ok().map(|i| i as u16)
}

fn polymod(values: impl IntoIterator<Item = u32>) -> u32 {
    const GEN: [u32; 10] = [
        0xE0E040, 0x1C1C080, 0x3838100, 0x7070200, 0xE0E0009, 0x1C0C2412, 0x38086C24, 0x3090FC48,
        0x21B1F890, 0x3F3F120,
    ];
    let mut chk = 1u32;
    for v in values {
        let b = chk >> 20;
        chk = ((chk & 0xFFFFF) << 10) ^ v;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn customization(extendable: bool) -> &'static [u8] {
    if extendable {
        b"shamir_extendable"
    } else {
        b"shamir"
    }
}

/// One share, parsed.
#[derive(Clone)]
pub struct Share {
    pub identifier: u16,
    pub extendable: bool,
    pub iteration_exponent: u8,
    pub group_index: u8,
    pub group_threshold: u8,
    pub group_count: u8,
    pub index: u8,
    pub member_threshold: u8,
    value: Zeroizing<Vec<u8>>,
}

impl Share {
    fn common(&self) -> (u16, bool, u8, u8, u8) {
        (
            self.identifier,
            self.extendable,
            self.iteration_exponent,
            self.group_threshold,
            self.group_count,
        )
    }
}

/// Parses one share (its words, already from the word list).
pub fn parse_share(ws: &[&str]) -> Result<Share, String> {
    if ws.len() < MIN_WORDS {
        return Err(format!("a share has at least {MIN_WORDS} words"));
    }
    let data: Vec<u16> = ws
        .iter()
        .map(|w| index_of(w).ok_or("not a word of the share word list"))
        .collect::<Result<_, _>>()?;
    let padding = (RADIX_BITS * (data.len() - METADATA_WORDS)) % 16;
    if padding > 8 {
        return Err("wrong number of words for a share".into());
    }
    let id_exp = ((data[0] as u32) << 10) | data[1] as u32;
    let identifier = (id_exp >> 5) as u16;
    let extendable = (id_exp >> 4) & 1 == 1;
    let iteration_exponent = (id_exp & 0xF) as u8;
    let cs = customization(extendable)
        .iter()
        .map(|&b| b as u32)
        .chain(data.iter().map(|&d| d as u32));
    if polymod(cs) != 1 {
        return Err("checksum wrong: a word is wrong or in the wrong place".into());
    }
    let params = ((data[2] as u32) << 10) | data[3] as u32;
    let nib = |shift: u32| ((params >> shift) & 0xF) as u8;
    let (group_index, group_threshold, group_count, index, member_threshold) =
        (nib(16), nib(12) + 1, nib(8) + 1, nib(4), nib(0) + 1);
    if group_count < group_threshold {
        return Err("group threshold greater than group count".into());
    }
    let value_words = &data[4..data.len() - CHECKSUM_WORDS];
    let bits = RADIX_BITS * value_words.len() - padding;
    let len = bits / 8;
    // The value words as one big-endian number, right-aligned in bytes;
    // the bits above the value's length (padding) must be zero.
    let total_bits = RADIX_BITS * value_words.len();
    let mut big = Zeroizing::new(vec![0u8; total_bits.div_ceil(8)]);
    let mut bitpos = big.len() * 8 - total_bits;
    for &w in value_words {
        for k in (0..10).rev() {
            if (w >> k) & 1 == 1 {
                big[bitpos / 8] |= 0x80 >> (bitpos % 8);
            }
            bitpos += 1;
        }
    }
    let extra = big.len() - len;
    if big[..extra].iter().any(|&b| b != 0) {
        return Err("invalid share padding".into());
    }
    let value = Zeroizing::new(big[extra..].to_vec());
    if value.len() < 16 || !value.len().is_multiple_of(2) {
        return Err("invalid master secret length".into());
    }
    Ok(Share {
        identifier,
        extendable,
        iteration_exponent,
        group_index,
        group_threshold,
        group_count,
        index,
        member_threshold,
        value,
    })
}

// ---- GF(256)

fn tables() -> &'static ([u8; 255], [u8; 256]) {
    static T: OnceLock<([u8; 255], [u8; 256])> = OnceLock::new();
    T.get_or_init(|| {
        let mut exp = [0u8; 255];
        let mut log = [0u8; 256];
        let mut poly: u16 = 1;
        for (i, e) in exp.iter_mut().enumerate() {
            *e = poly as u8;
            log[poly as usize] = i as u8;
            poly = (poly << 1) ^ poly;
            if poly & 0x100 != 0 {
                poly ^= 0x11B;
            }
        }
        (exp, log)
    })
}

/// f(x) from the points (x_i, f(x_i)).
fn interpolate(shares: &[(u8, &[u8])], x: u8) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut xs: Vec<u8> = shares.iter().map(|s| s.0).collect();
    xs.sort();
    xs.dedup();
    if xs.len() != shares.len() {
        return Err("two shares have the same number".into());
    }
    let len = shares[0].1.len();
    if shares.iter().any(|s| s.1.len() != len) {
        return Err("the shares have different lengths".into());
    }
    if let Some(s) = shares.iter().find(|s| s.0 == x) {
        return Ok(Zeroizing::new(s.1.to_vec()));
    }
    let (exp, log) = tables();
    let lg = |v: u8| log[v as usize] as i32;
    let log_prod: i32 = shares.iter().map(|s| lg(s.0 ^ x)).sum();
    let mut out = Zeroizing::new(vec![0u8; len]);
    for s in shares {
        let others: i32 = shares
            .iter()
            .filter(|o| o.0 != s.0)
            .map(|o| lg(s.0 ^ o.0))
            .sum();
        let basis = (log_prod - lg(s.0 ^ x) - others).rem_euclid(255);
        for (o, &v) in out.iter_mut().zip(s.1) {
            if v != 0 {
                *o ^= exp[((lg(v) + basis) % 255) as usize];
            }
        }
    }
    Ok(out)
}

fn hmac(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let mut e = HmacEngine::<sha256::Hash>::new(key);
    for d in data {
        e.input(d);
    }
    Hmac::<sha256::Hash>::from_engine(e).to_byte_array()
}

fn recover(threshold: u8, shares: &[(u8, &[u8])]) -> Result<Zeroizing<Vec<u8>>, String> {
    if threshold == 1 {
        return Ok(Zeroizing::new(shares[0].1.to_vec()));
    }
    let secret = interpolate(shares, SECRET_INDEX)?;
    let digest = interpolate(shares, DIGEST_INDEX)?;
    if hmac(&digest[DIGEST_LEN..], &[&secret])[..DIGEST_LEN] != digest[..DIGEST_LEN] {
        return Err("the shares do not fit together (digest wrong)".into());
    }
    Ok(secret)
}

/// PBKDF2-HMAC-SHA256, at most 32 bytes out.
fn pbkdf2(password: &[u8], salt: &[&[u8]], iterations: u32, len: usize) -> Zeroizing<Vec<u8>> {
    let mut first: Vec<&[u8]> = salt.to_vec();
    let one = 1u32.to_be_bytes();
    first.push(&one);
    let mut u = hmac(password, &first);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac(password, &[&u]);
        for (a, b) in t.iter_mut().zip(u) {
            *a ^= b;
        }
    }
    let out = Zeroizing::new(t[..len].to_vec());
    t.iter_mut().for_each(|b| *b = 0);
    out
}

fn decrypt(
    ems: &[u8],
    passphrase: &[u8],
    exp: u8,
    identifier: u16,
    extendable: bool,
) -> Zeroizing<Vec<u8>> {
    let half = ems.len() / 2;
    let mut l = Zeroizing::new(ems[..half].to_vec());
    let mut r = Zeroizing::new(ems[half..].to_vec());
    let id = identifier.to_be_bytes();
    let salt: Vec<&[u8]> = if extendable {
        vec![]
    } else {
        vec![b"shamir", &id]
    };
    let iterations = (BASE_ITERATIONS << exp) / ROUNDS as u32;
    for i in (0..ROUNDS).rev() {
        let mut pw = Zeroizing::new(vec![i]);
        pw.extend_from_slice(passphrase);
        let mut s = salt.clone();
        s.push(&r);
        let f = pbkdf2(&pw, &s, iterations, r.len());
        let nr: Vec<u8> = l.iter().zip(f.iter()).map(|(a, b)| a ^ b).collect();
        l = r;
        r = Zeroizing::new(nr);
    }
    let mut out = Zeroizing::new(r.to_vec());
    out.extend_from_slice(&l);
    out
}

/// What is still missing, and whether it is complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    pub groups_needed: u8,
    pub groups_done: u8,
    /// Per group with shares in: (group number, shares in, shares needed).
    pub groups: Vec<(u8, u8, u8)>,
}

impl Progress {
    pub fn complete(&self) -> bool {
        self.groups_done >= self.groups_needed
    }

    /// "1 share in. Needs 2 of group 1." for the device screen.
    pub fn describe(&self) -> String {
        if self.complete() {
            return "Enough shares.".into();
        }
        let mut lines = Vec::new();
        for &(g, have, need) in &self.groups {
            if self.groups_needed == 1 {
                lines.push(format!("{have} of {need} shares in"));
            } else {
                lines.push(format!("group {}: {have} of {need}", g + 1));
            }
        }
        if self.groups_needed > 1 {
            lines.push(format!(
                "{} of {} groups complete",
                self.groups_done, self.groups_needed
            ));
        }
        lines.join("\n")
    }
}

/// Shares as they are typed in, one by one.
#[derive(Default)]
pub struct Collector {
    shares: Vec<Share>,
}

impl Collector {
    /// Adds a share if it fits the ones before it.
    pub fn add(&mut self, s: Share) -> Result<Progress, String> {
        if let Some(first) = self.shares.first() {
            if first.common() != s.common() {
                return Err("this share is from another backup (or the thresholds differ)".into());
            }
            for o in self
                .shares
                .iter()
                .filter(|o| o.group_index == s.group_index)
            {
                if o.member_threshold != s.member_threshold {
                    return Err("the group's thresholds differ".into());
                }
                if o.index == s.index {
                    return Err(if *o.value == *s.value {
                        "this share is in already".into()
                    } else {
                        "two different shares with the same number".into()
                    });
                }
            }
        }
        self.shares.push(s);
        Ok(self.progress())
    }

    pub fn count(&self) -> usize {
        self.shares.len()
    }

    pub fn progress(&self) -> Progress {
        let mut groups: Vec<(u8, u8, u8)> = Vec::new();
        for s in &self.shares {
            match groups.iter_mut().find(|g| g.0 == s.group_index) {
                Some(g) => g.1 += 1,
                None => groups.push((s.group_index, 1, s.member_threshold)),
            }
        }
        groups.sort();
        Progress {
            groups_needed: self.shares.first().map(|s| s.group_threshold).unwrap_or(1),
            groups_done: groups.iter().filter(|g| g.1 >= g.2).count() as u8,
            groups,
        }
    }

    /// *Slow* (PBKDF2): the master secret, once complete.
    pub fn master_secret(&self, passphrase: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        if !self.progress().complete() {
            return Err("not enough shares yet".into());
        }
        let first = &self.shares[0];
        let mut done: Vec<u8> = Vec::new();
        let mut group_secrets: Vec<(u8, Zeroizing<Vec<u8>>)> = Vec::new();
        for s in &self.shares {
            if done.contains(&s.group_index) || done.len() >= first.group_threshold as usize {
                continue;
            }
            let members: Vec<(u8, &[u8])> = self
                .shares
                .iter()
                .filter(|o| o.group_index == s.group_index)
                .take(s.member_threshold as usize)
                .map(|o| (o.index, &o.value[..]))
                .collect();
            if members.len() < s.member_threshold as usize {
                continue;
            }
            group_secrets.push((s.group_index, recover(s.member_threshold, &members)?));
            done.push(s.group_index);
        }
        let gs: Vec<(u8, &[u8])> = group_secrets.iter().map(|(i, v)| (*i, &v[..])).collect();
        let ems = recover(first.group_threshold, &gs)?;
        check_passphrase(passphrase)?;
        Ok(decrypt(
            &ems,
            passphrase.as_bytes(),
            first.iteration_exponent,
            first.identifier,
            first.extendable,
        ))
    }
}

/// SLIP-39 passphrases are printable ASCII.
pub fn check_passphrase(p: &str) -> Result<(), String> {
    if p.bytes().all(|c| (32..=126).contains(&c)) {
        Ok(())
    } else {
        Err("a Shamir passphrase uses printable ASCII only".into())
    }
}

/// Every share given at once, strictly as the reference does it (exactly
/// the threshold of groups and of members): for the test vectors.
#[cfg(test)]
fn combine(mnemonics: &[&str], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let shares = mnemonics
        .iter()
        .map(|m| parse_share(&m.split_whitespace().collect::<Vec<_>>()))
        .collect::<Result<Vec<_>, _>>()?;
    let first = shares.first().ok_or("no shares")?;
    if shares.iter().any(|s| s.common() != first.common()) {
        return Err("mismatch".into());
    }
    let mut groups: Vec<u8> = shares.iter().map(|s| s.group_index).collect();
    groups.sort();
    groups.dedup();
    if groups.len() != first.group_threshold as usize {
        return Err("wrong number of groups".into());
    }
    let mut gs = Vec::new();
    for g in groups {
        let members: Vec<&Share> = shares.iter().filter(|s| s.group_index == g).collect();
        if members
            .iter()
            .any(|m| m.member_threshold != members[0].member_threshold)
        {
            return Err("member thresholds differ".into());
        }
        if members.len() != members[0].member_threshold as usize {
            return Err("wrong number of members".into());
        }
        let pts: Vec<(u8, &[u8])> = members.iter().map(|m| (m.index, &m.value[..])).collect();
        gs.push((g, recover(members[0].member_threshold, &pts)?));
    }
    let pts: Vec<(u8, &[u8])> = gs.iter().map(|(i, v)| (*i, &v[..])).collect();
    let ems = recover(first.group_threshold, &pts)?;
    Ok(decrypt(
        &ems,
        passphrase.as_bytes(),
        first.iteration_exponent,
        first.identifier,
        first.extendable,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_list() {
        assert_eq!(words().len(), 1024);
        assert!(words().windows(2).all(|w| w[0] < w[1]));
        // Unique by their first four letters (completion relies on it).
        let mut p: Vec<&str> = words().iter().map(|w| &w[..w.len().min(4)]).collect();
        p.dedup();
        assert_eq!(p.len(), 1024);
    }

    #[test]
    fn reference_vectors() {
        let v: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../data/slip39-vectors.json")).unwrap();
        for t in v {
            let name = t[0].as_str().unwrap();
            let ms: Vec<&str> = t[1]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m.as_str().unwrap())
                .collect();
            let want = t[2].as_str().unwrap();
            let got = combine(&ms, "TREZOR");
            if want.is_empty() {
                assert!(got.is_err(), "{name}: should fail");
                continue;
            }
            let got = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, want, "{name}");
            let xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Bitcoin, &got).unwrap();
            assert_eq!(xprv.to_string(), t[3].as_str().unwrap(), "{name}");

            // One by one through the collector, too.
            let mut c = Collector::default();
            for m in &ms {
                let s = parse_share(&m.split_whitespace().collect::<Vec<_>>()).unwrap();
                c.add(s).unwrap();
            }
            assert!(c.progress().complete(), "{name}");
            assert_eq!(&*c.master_secret("TREZOR").unwrap(), &*got, "{name}");
        }
    }

    #[test]
    fn collector_reports_progress() {
        // Vector 17: 2 of 4 groups; group thresholds differ.
        let v: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../data/slip39-vectors.json")).unwrap();
        let ms: Vec<&str> = v[16][1]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        let mut c = Collector::default();
        let s = |m: &str| parse_share(&m.split_whitespace().collect::<Vec<_>>()).unwrap();
        let p = c.add(s(ms[0])).unwrap();
        assert!(!p.complete());
        assert!(c.add(s(ms[0])).is_err(), "same share twice");
        for m in &ms[1..] {
            c.add(s(m)).unwrap();
        }
        assert!(c.progress().complete());
        assert_eq!(c.progress().describe(), "Enough shares.");
    }
}
