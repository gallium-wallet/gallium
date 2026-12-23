//! Electrum's own seed phrases: telling their type from the words, and
//! the keys each type gives, derived as Electrum derives them
//! (`electrum/mnemonic.py`, `old_mnemonic.py`, `keystore.py` and the
//! TrustedCoin plugin). Checked against Electrum's test vectors (below).
//!
//! - **2.x seeds** (standard, segwit, 2FA, 2FA segwit) carry their type
//!   in HMAC-SHA512("Seed version", normalized phrase), whose hex starts
//!   with the type's prefix. The BIP32 seed is
//!   PBKDF2-HMAC-SHA512(phrase, "electrum" + passphrase, 2048 rounds).
//! - **Old seeds** (1.x): 12 or 24 words of Electrum's 1626-word list, or
//!   16 or 32 bytes of hex. Not BIP32: a master public key from a
//!   stretched secret, and uncompressed keys in Electrum's old sequence.
//! - **2FA**: a 2-of-3 multisig whose third key is TrustedCoin's,
//!   derived from TrustedCoin's public key and the seed's two keys.
//!
//! The old word list (`data/electrum-old-words.txt`) is Electrum's
//! (MIT licence), from Wiktionary's frequency list of contemporary poetry.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::OnceLock;

use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, hash160, sha256, sha256d, sha512};
use bitcoin::secp256k1::constants::CURVE_ORDER;
use bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey, Signing, Verification};
use bitcoin::{Network, NetworkKind};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::canonical_combining_class;
use zeroize::{Zeroize, Zeroizing};

/// The kinds of Electrum seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SeedType {
    /// 2.x, prefix `01`: P2PKH from the BIP32 master.
    Standard,
    /// 2.x, prefix `100`: P2WPKH under `m/0'`.
    Segwit,
    /// 2.x, prefix `101`: 2-of-3 P2SH with TrustedCoin.
    TwoFa,
    /// 2.x, prefix `102`: 2-of-3 P2WSH with TrustedCoin.
    TwoFaSegwit,
    /// 1.x: not BIP32.
    Old,
}

impl SeedType {
    pub const ALL: [SeedType; 5] = [
        SeedType::Standard,
        SeedType::Segwit,
        SeedType::TwoFa,
        SeedType::TwoFaSegwit,
        SeedType::Old,
    ];

    /// Electrum's name for the type.
    pub fn name(self) -> &'static str {
        match self {
            SeedType::Standard => "standard",
            SeedType::Segwit => "segwit",
            SeedType::TwoFa => "2fa",
            SeedType::TwoFaSegwit => "2fa_segwit",
            SeedType::Old => "old",
        }
    }

    pub fn parse(s: &str) -> Option<SeedType> {
        SeedType::ALL.into_iter().find(|t| t.name() == s)
    }

    pub fn label(self) -> &'static str {
        match self {
            SeedType::Standard => "Electrum standard seed",
            SeedType::Segwit => "Electrum segwit seed",
            SeedType::TwoFa => "Electrum 2FA seed",
            SeedType::TwoFaSegwit => "Electrum 2FA segwit seed",
            SeedType::Old => "Electrum old seed (1.x, legacy)",
        }
    }

    /// The hex prefix of a 2.x type's seed version.
    fn prefix(self) -> Option<&'static str> {
        match self {
            SeedType::Standard => Some("01"),
            SeedType::Segwit => Some("100"),
            SeedType::TwoFa => Some("101"),
            SeedType::TwoFaSegwit => Some("102"),
            SeedType::Old => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("not an Electrum seed")]
    NotElectrum,
    #[error("this kind of Electrum seed has no passphrase (seed extension)")]
    NoPassphrase,
    #[error("key derivation failed")]
    Derivation,
}

// --- Normalization ------------------------------------------------------

/// Electrum's CJK ranges: spaces between two of these characters go.
const CJK: [(u32, u32); 29] = [
    (0x4E00, 0x9FFF),
    (0x3400, 0x4DBF),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2B73F),
    (0x2B740, 0x2B81F),
    (0xF900, 0xFAFF),
    (0x2F800, 0x2FA1D),
    (0x3190, 0x319F),
    (0x2E80, 0x2EFF),
    (0x2F00, 0x2FDF),
    (0x31C0, 0x31EF),
    (0x2FF0, 0x2FFF),
    (0xE0100, 0xE01EF),
    (0x3100, 0x312F),
    (0x31A0, 0x31BF),
    (0xFF00, 0xFFEF),
    (0x3040, 0x309F),
    (0x30A0, 0x30FF),
    (0x31F0, 0x31FF),
    (0x1B000, 0x1B0FF),
    (0xAC00, 0xD7AF),
    (0x1100, 0x11FF),
    (0xA960, 0xA97F),
    (0xD7B0, 0xD7FF),
    (0x3130, 0x318F),
    (0xA4D0, 0xA4FF),
    (0x16F00, 0x16F9F),
    (0xA000, 0xA48F),
    (0xA490, 0xA4CF),
];

fn is_cjk(c: char) -> bool {
    let n = c as u32;
    CJK.iter().any(|&(lo, hi)| (lo..=hi).contains(&n))
}

/// Python's `str.split()` separators: Unicode white space and the four
/// ASCII information separators.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Electrum's `normalize_text`: NFKD, lower case, accents (combining
/// marks) removed, single spaces, no spaces between CJK characters.
pub fn normalize(text: &str) -> Zeroizing<String> {
    let lower = Zeroizing::new(text.nfkd().collect::<String>().to_lowercase());
    let bare: Zeroizing<String> = Zeroizing::new(
        lower
            .chars()
            .filter(|c| canonical_combining_class(*c) == 0)
            .collect(),
    );
    let words: Vec<&str> = bare.split(is_space).filter(|w| !w.is_empty()).collect();
    let joined = Zeroizing::new(words.join(" "));
    let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(joined.chars().collect());
    let mut out = String::with_capacity(joined.len());
    for i in 0..chars.len() {
        let c = chars[i];
        let between_cjk = c == ' ' && i > 0 && i + 1 < chars.len() && {
            is_cjk(chars[i - 1]) && is_cjk(chars[i + 1])
        };
        if !between_cjk {
            out.push(c);
        }
    }
    chars.zeroize();
    Zeroizing::new(out)
}

// --- Hashing ------------------------------------------------------------

fn hmac_sha512(key: &[u8], data: &[&[u8]]) -> [u8; 64] {
    let mut e = HmacEngine::<sha512::Hash>::new(key);
    for d in data {
        e.input(d);
    }
    Hmac::<sha512::Hash>::from_engine(e).to_byte_array()
}

/// PBKDF2-HMAC-SHA512, one 64-byte block.
fn pbkdf2_sha512(password: &[u8], salt: &[&[u8]], rounds: u32) -> Zeroizing<[u8; 64]> {
    let mut first: Vec<&[u8]> = salt.to_vec();
    let one = 1u32.to_be_bytes();
    first.push(&one);
    let mut u = Zeroizing::new(hmac_sha512(password, &first));
    let mut t = Zeroizing::new(*u);
    for _ in 1..rounds {
        *u = hmac_sha512(password, &[u.as_ref()]);
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    t
}

/// Does the seed version of `normalized` start with `prefix`?
fn has_prefix(normalized: &str, prefix: &str) -> bool {
    let h = hmac_sha512(b"Seed version", &[normalized.as_bytes()]);
    let hex: String = h.iter().take(2).map(|b| format!("{b:02x}")).collect();
    hex.starts_with(prefix)
}

// --- Old (1.x) seeds ----------------------------------------------------

/// Electrum's old word list, in its order (1626 words).
pub fn old_words() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| {
        include_str!("../data/electrum-old-words.txt")
            .lines()
            .collect()
    })
}

fn old_index(w: &str) -> Option<i64> {
    static I: OnceLock<HashMap<&'static str, i64>> = OnceLock::new();
    I.get_or_init(|| {
        old_words()
            .iter()
            .enumerate()
            .map(|(i, w)| (*w, i as i64))
            .collect()
    })
    .get(w)
    .copied()
}

/// `old_mnemonic.mn_decode`: each three words give a number, written as
/// at least 8 hex digits (9 for some hand-picked triples). Words after
/// the last full triple are ignored, as in Electrum.
fn mn_decode(words: &[&str]) -> Option<Zeroizing<String>> {
    let n = old_words().len() as i64;
    let mut out = Zeroizing::new(String::new());
    for t in words.as_chunks::<3>().0 {
        let w1 = old_index(t[0])?;
        let w2 = old_index(t[1])?;
        let w3 = old_index(t[2])?;
        let x = w1 + n * (w2 - w1).rem_euclid(n) + n * n * (w3 - w2).rem_euclid(n);
        out.push_str(&format!("{x:08x}"));
    }
    Some(out)
}

/// `old_mnemonic.mn_encode`: the words of a hex seed whose length is a
/// multiple of 8.
pub fn mn_encode(hex: &str) -> Option<Vec<&'static str>> {
    if hex.is_empty() || !hex.len().is_multiple_of(8) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let list = old_words();
    let n = list.len() as u64;
    let mut out = Vec::new();
    for i in 0..hex.len() / 8 {
        let x = u64::from_str_radix(&hex[8 * i..8 * i + 8], 16).ok()?;
        let w1 = x % n;
        let w2 = (x / n + w1) % n;
        let w3 = (x / n / n + w2) % n;
        out.extend([list[w1 as usize], list[w2 as usize], list[w3 as usize]]);
    }
    Some(out)
}

/// 16 or 32 bytes of hex, no spaces.
fn is_old_hex(normalized: &str) -> bool {
    matches!(normalized.len(), 32 | 64) && normalized.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `mnemonic.is_old_seed` (hex only without spaces: Electrum cannot
/// restore hex with spaces either).
fn is_old(normalized: &str) -> bool {
    let words: Vec<&str> = normalized.split(' ').collect();
    is_old_hex(normalized) || (matches!(words.len(), 12 | 24) && mn_decode(&words).is_some())
}

/// The hex an old seed is stretched from: the hex as given, or the
/// words decoded.
pub fn old_hex(phrase: &str) -> Result<Zeroizing<String>, Error> {
    let n = normalize(phrase);
    if is_old_hex(&n) {
        return Ok(n);
    }
    let words: Vec<&str> = n.split(' ').collect();
    if !matches!(words.len(), 12 | 24) {
        return Err(Error::NotElectrum);
    }
    mn_decode(&words).ok_or(Error::NotElectrum)
}

/// An old seed's master public key: the uncompressed point without its
/// `04` byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OldMpk([u8; 64]);

impl OldMpk {
    pub fn from_hex(s: &str) -> Option<OldMpk> {
        let b = hex_bytes(s)?;
        let a: [u8; 64] = b.try_into().ok()?;
        let mut full = [4u8; 65];
        full[1..].copy_from_slice(&a);
        PublicKey::from_slice(&full).ok()?;
        Some(OldMpk(a))
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn point(&self) -> PublicKey {
        let mut full = [4u8; 65];
        full[1..].copy_from_slice(&self.0);
        PublicKey::from_slice(&full).expect("checked when made")
    }

    /// Electrum's root fingerprint for an old wallet: HASH160 of the
    /// compressed master public key.
    pub fn fingerprint(&self) -> Fingerprint {
        let h = hash160::Hash::hash(&self.point().serialize());
        Fingerprint::from(<[u8; 4]>::try_from(&h.as_byte_array()[..4]).expect("4 bytes"))
    }

    /// The offset of key `index` on `change`: SHA256d("index:change:" ‖
    /// mpk), reduced mod the curve order.
    fn sequence(&self, change: bool, index: u32) -> Scalar {
        let mut e = sha256d::Hash::engine();
        e.input(format!("{index}:{}:", change as u8).as_bytes());
        e.input(&self.0);
        let z = reduce(sha256d::Hash::from_engine(e).to_byte_array());
        Scalar::from_be_bytes(z).expect("reduced")
    }

    /// The (uncompressed) public key at `change`/`index`.
    pub fn public_key<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        change: bool,
        index: u32,
    ) -> Option<bitcoin::PublicKey> {
        let p = self
            .point()
            .add_exp_tweak(secp, &self.sequence(change, index))
            .ok()?;
        Some(bitcoin::PublicKey::new_uncompressed(p))
    }
}

/// `x mod n` for a 256-bit `x` (one subtraction suffices: 2^256 < 2n).
fn reduce(x: [u8; 32]) -> [u8; 32] {
    if x < CURVE_ORDER {
        return x;
    }
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = x[i] as i16 - CURVE_ORDER[i] as i16 - borrow;
        borrow = (d < 0) as i16;
        out[i] = d.rem_euclid(256) as u8;
    }
    out
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

/// An old seed's secret: the stretched key and its master public key,
/// on a network (for its keys' WIF).
pub struct OldKeys {
    secret: Box<SecretKey>,
    pub mpk: OldMpk,
    network: NetworkKind,
}

impl Drop for OldKeys {
    fn drop(&mut self) {
        self.secret.non_secure_erase();
    }
}

impl OldKeys {
    /// `Old_KeyStore.stretch_key`: 100000 rounds of SHA256(x ‖ hex).
    fn from_hex<C: Signing>(
        secp: &Secp256k1<C>,
        hex: &str,
        network: Network,
    ) -> Result<OldKeys, Error> {
        let mut x = Zeroizing::new(sha256_pair(hex.as_bytes(), hex.as_bytes()));
        for _ in 1..100_000 {
            *x = sha256_pair(x.as_ref(), hex.as_bytes());
        }
        let secret = SecretKey::from_slice(x.as_ref()).map_err(|_| Error::Derivation)?;
        Ok(OldKeys::from_secret(secp, secret, network.into()))
    }

    fn from_secret<C: Signing>(
        secp: &Secp256k1<C>,
        secret: SecretKey,
        network: NetworkKind,
    ) -> OldKeys {
        let full = PublicKey::from_secret_key(secp, &secret).serialize_uncompressed();
        let mut mpk = [0u8; 64];
        mpk.copy_from_slice(&full[1..]);
        OldKeys {
            secret: Box::new(secret),
            mpk: OldMpk(mpk),
            network,
        }
    }

    /// The same keys again; both are wiped when dropped.
    pub(crate) fn duplicate(&self) -> OldKeys {
        OldKeys {
            secret: self.secret.clone(),
            mpk: self.mpk,
            network: self.network,
        }
    }

    /// The stretched key as saved: an uncompressed WIF.
    pub fn to_wif(&self) -> Zeroizing<String> {
        let mut k = bitcoin::PrivateKey {
            compressed: false,
            network: self.network,
            inner: *self.secret,
        };
        let wif = Zeroizing::new(k.to_wif());
        k.inner.non_secure_erase();
        wif
    }

    /// The keys again from the stretched key saved by [`Self::to_wif`].
    pub fn from_wif<C: Signing>(secp: &Secp256k1<C>, wif: &str) -> Result<OldKeys, Error> {
        let mut k = bitcoin::PrivateKey::from_wif(wif).map_err(|_| Error::Derivation)?;
        if k.compressed {
            k.inner.non_secure_erase();
            return Err(Error::Derivation);
        }
        let keys = OldKeys::from_secret(secp, k.inner, k.network);
        k.inner.non_secure_erase();
        Ok(keys)
    }

    /// The private key at `change`/`index` (signs with the uncompressed
    /// public key).
    pub fn private_key(&self, change: bool, index: u32) -> Option<bitcoin::PrivateKey> {
        let k = self
            .secret
            .add_tweak(&self.mpk.sequence(change, index))
            .ok()?;
        Some(bitcoin::PrivateKey {
            compressed: false,
            network: self.network,
            inner: k,
        })
    }
}

fn sha256_pair(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    e.input(a);
    e.input(b);
    sha256::Hash::from_engine(e).to_byte_array()
}

// --- Recognising a phrase -----------------------------------------------

/// `mnemonic.calc_seed_type`: the Electrum seed type of `phrase`, if any.
/// An old seed is tried first, then the 2.x prefixes; a `101` (2FA) seed
/// must have 12 words, or 20 and more (made before Electrum 2.7).
pub fn seed_type(phrase: &str) -> Option<SeedType> {
    let n = normalize(phrase);
    if n.is_empty() {
        return None;
    }
    let count = n.split(' ').count();
    if is_old(&n) {
        return Some(SeedType::Old);
    }
    [
        SeedType::Standard,
        SeedType::Segwit,
        SeedType::TwoFa,
        SeedType::TwoFaSegwit,
    ]
    .into_iter()
    .find(|t| {
        has_prefix(&n, t.prefix().expect("2.x"))
            && (*t != SeedType::TwoFa || count == 12 || count >= 20)
    })
}

/// A 2FA seed made before Electrum 2.7 (20 words and more): its two
/// halves are separate seeds and it has no passphrase.
fn is_pre27_2fa(normalized: &str) -> bool {
    normalized.split(' ').count() >= 20
}

/// `mnemonic.can_seed_have_passphrase` (Electrum's "seed extension").
pub fn can_have_passphrase(phrase: &str) -> bool {
    match seed_type(phrase) {
        None | Some(SeedType::Old) => false,
        Some(SeedType::TwoFa) => !is_pre27_2fa(&normalize(phrase)),
        Some(_) => true,
    }
}

/// The BIP32 seed of a 2.x phrase.
pub fn bip32_seed(phrase: &str, passphrase: &str) -> Zeroizing<[u8; 64]> {
    let p = normalize(phrase);
    let s = normalize(passphrase);
    pbkdf2_sha512(p.as_bytes(), &[b"electrum", s.as_bytes()], 2048)
}

// --- Keys ---------------------------------------------------------------

/// A BIP32 key from the seed: its master and the account path under it.
pub struct HdKey {
    pub master: Box<Xpriv>,
    pub path: DerivationPath,
}

impl Drop for HdKey {
    fn drop(&mut self) {
        crate::secrets::wipe(&mut self.master);
    }
}

impl HdKey {
    fn new(seed: &[u8], path: &[ChildNumber], network: Network) -> Result<HdKey, Error> {
        let master = crate::secrets::master_key(network, seed).map_err(|_| Error::Derivation)?;
        Ok(HdKey {
            master,
            path: DerivationPath::from(path.to_vec()),
        })
    }

    pub fn fingerprint<C: Signing>(&self, secp: &Secp256k1<C>) -> Fingerprint {
        self.master.fingerprint(secp)
    }

    /// The account key's xpub (the master's for an empty path).
    pub fn xpub<C: Signing>(&self, secp: &Secp256k1<C>) -> Result<Xpub, Error> {
        let x = crate::secrets::derive_key(secp, &self.master, &self.path)
            .map_err(|_| Error::Derivation)?;
        Ok(Xpub::from_priv(secp, &x))
    }
}

/// A 2FA wallet's keys: the two of the seed, and TrustedCoin's.
pub struct TwoFaKeys {
    pub keys: [HdKey; 2],
    pub trustedcoin: Xpub,
    /// 2FA segwit (P2WSH); else P2SH.
    pub segwit: bool,
}

/// The one account of a standard or segwit seed's Electrum wallet: its
/// path under the master and its script type.
pub fn account(t: SeedType) -> Option<(DerivationPath, crate::types::ScriptType)> {
    use crate::types::ScriptType;
    match t {
        SeedType::Standard => Some((DerivationPath::master(), ScriptType::P2pkh)),
        SeedType::Segwit => Some((DerivationPath::from(vec![hardened(0)]), ScriptType::P2wpkh)),
        _ => None,
    }
}

/// What a phrase gives, by its type.
pub enum Keys {
    /// P2PKH, receive `m/0/*`, change `m/1/*`.
    Standard(HdKey),
    /// P2WPKH, receive `m/0'/0/*`, change `m/0'/1/*`.
    Segwit(HdKey),
    /// 2-of-3 sorted multisig (P2SH, or P2WSH for 2FA segwit).
    TwoFa(Box<TwoFaKeys>),
    /// Uncompressed P2PKH in Electrum's old sequence.
    Old(OldKeys),
}

fn hardened(i: u32) -> ChildNumber {
    ChildNumber::from_hardened_idx(i).expect("small index")
}

/// The keys of an Electrum `phrase` (with `passphrase`, its seed
/// extension) on `network`, by its type.
pub fn keys<C: Signing + Verification>(
    secp: &Secp256k1<C>,
    phrase: &str,
    passphrase: &str,
    network: Network,
) -> Result<Keys, Error> {
    let t = seed_type(phrase).ok_or(Error::NotElectrum)?;
    if !passphrase.is_empty() && !can_have_passphrase(phrase) {
        return Err(Error::NoPassphrase);
    }
    match t {
        SeedType::Old => Ok(Keys::Old(OldKeys::from_hex(
            secp,
            &old_hex(phrase)?,
            network,
        )?)),
        SeedType::Standard => {
            let seed = bip32_seed(phrase, passphrase);
            Ok(Keys::Standard(HdKey::new(seed.as_ref(), &[], network)?))
        }
        SeedType::Segwit => {
            let seed = bip32_seed(phrase, passphrase);
            Ok(Keys::Segwit(HdKey::new(
                seed.as_ref(),
                &[hardened(0)],
                network,
            )?))
        }
        SeedType::TwoFa | SeedType::TwoFaSegwit => {
            let segwit = t == SeedType::TwoFaSegwit;
            let n = normalize(phrase);
            let keys = if !segwit && is_pre27_2fa(&n) {
                // Before 2.7: the first 12 words and the rest are two
                // seeds, each key at its master.
                let words: Vec<&str> = n.split(' ').collect();
                let a = Zeroizing::new(words[..12].join(" "));
                let b = Zeroizing::new(words[12..].join(" "));
                [
                    HdKey::new(bip32_seed(&a, "").as_ref(), &[], network)?,
                    HdKey::new(bip32_seed(&b, "").as_ref(), &[], network)?,
                ]
            } else {
                let seed = bip32_seed(phrase, passphrase);
                [
                    HdKey::new(seed.as_ref(), &[hardened(0)], network)?,
                    HdKey::new(seed.as_ref(), &[hardened(1)], network)?,
                ]
            };
            let trustedcoin =
                trustedcoin_key(secp, &keys[0].xpub(secp)?, &keys[1].xpub(secp)?, segwit)?;
            Ok(Keys::TwoFa(Box::new(TwoFaKeys {
                keys,
                trustedcoin,
                segwit,
            })))
        }
    }
}

/// The key a standard or segwit phrase gives as a multisig cosigner
/// (`keystore.from_seed(for_multisig=True)`): the master for standard
/// (P2SH), `m/1'` for segwit (P2WSH).
pub fn cosigner_key(phrase: &str, passphrase: &str, network: Network) -> Result<HdKey, Error> {
    let path: &[ChildNumber] = match seed_type(phrase) {
        Some(SeedType::Standard) => &[],
        Some(SeedType::Segwit) => &[hardened(1)],
        _ => return Err(Error::NotElectrum),
    };
    HdKey::new(bip32_seed(phrase, passphrase).as_ref(), path, network)
}

// --- TrustedCoin --------------------------------------------------------

/// TrustedCoin's signing key (`trustedcoin.get_signing_xpub`).
const TRUSTEDCOIN_MAIN: &str = "xpub661MyMwAqRbcGnMkaTx2594P9EDuiEqMq25PM2aeG6UmwzaohgA6uDmNsvSUV8ubqwA3Wpste1hg69XHgjUuCD5HLcEp2QPzyV1HMrPppsL";
const TRUSTEDCOIN_TEST: &str = "tpubD6NzVbkrYhZ4XdmyJQcCPjQfg6RXVUzGFhPjZ7uvRC8JLcS7Hw1i7UTpyhp9grHpak4TyK2hzBJrujDVLXQ6qB5tNpVx9rC6ixijUXadnmY";

/// An xpub as Electrum writes it: `xpub`/`tpub`, or `Zpub`/`Vpub` for
/// P2WSH.
fn electrum_xpub(x: &Xpub, segwit: bool) -> String {
    let header: u32 = match (x.network, segwit) {
        (NetworkKind::Main, false) => 0x0488_b21e,
        (NetworkKind::Main, true) => 0x02aa_7ed3,
        (NetworkKind::Test, false) => 0x0435_87cf,
        (NetworkKind::Test, true) => 0x0257_5483,
    };
    let mut b = x.encode();
    b[..4].copy_from_slice(&header.to_be_bytes());
    bitcoin::base58::encode_check(&b)
}

/// TrustedCoin's key of a 2FA wallet (`trustedcoin.make_xpub`): a child
/// of its signing key at the non-standard 32-byte index
/// SHA256(the two xpubs as Electrum writes them, sorted, joined). A
/// depth-0 key, as Electrum makes it.
pub fn trustedcoin_key<C: Verification>(
    secp: &Secp256k1<C>,
    x1: &Xpub,
    x2: &Xpub,
    segwit: bool,
) -> Result<Xpub, Error> {
    let mut s = [electrum_xpub(x1, segwit), electrum_xpub(x2, segwit)];
    s.sort();
    let long_id = sha256::Hash::hash(s.concat().as_bytes()).to_byte_array();
    let root = Xpub::from_str(match x1.network {
        NetworkKind::Main => TRUSTEDCOIN_MAIN,
        NetworkKind::Test => TRUSTEDCOIN_TEST,
    })
    .map_err(|_| Error::Derivation)?;
    let i = hmac_sha512(
        root.chain_code.as_bytes(),
        &[&root.public_key.serialize(), &long_id],
    );
    let tweak = Scalar::from_be_bytes(i[..32].try_into().expect("32 bytes"))
        .map_err(|_| Error::Derivation)?;
    let public_key = root
        .public_key
        .add_exp_tweak(secp, &tweak)
        .map_err(|_| Error::Derivation)?;
    Ok(Xpub {
        network: root.network,
        depth: 0,
        parent_fingerprint: Fingerprint::default(),
        child_number: ChildNumber::from_normal_idx(0).expect("0"),
        public_key,
        chain_code: ChainCode::from(<[u8; 32]>::try_from(&i[32..]).expect("32 bytes")),
    })
}

// --- New seeds ----------------------------------------------------------

/// A new standard or segwit seed, made as Electrum's `make_seed` does:
/// 132 bits of entropy from `fill` as 12 English words (the last one
/// not zero), then counting up from there to the first phrase that is
/// neither an old seed nor valid BIP39 and has the type's prefix.
/// None for the other types (2FA seeds need TrustedCoin's server).
pub fn make_seed(t: SeedType, fill: &mut dyn FnMut(&mut [u8])) -> Option<Zeroizing<String>> {
    if !matches!(t, SeedType::Standard | SeedType::Segwit) {
        return None;
    }
    let list = bip39::Language::English.word_list();
    // The number in base 2048, least significant word first.
    let mut digits: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::new());
    let mut bytes = Zeroizing::new([0u8; 17]);
    while digits.last().copied().unwrap_or(0) == 0 {
        fill(bytes.as_mut());
        digits.clear();
        let mut acc: u32 = 0;
        let mut bits = 0;
        for b in bytes.iter() {
            acc = (acc << 8) | *b as u32;
            bits += 8;
            if bits >= 11 && digits.len() < 12 {
                bits -= 11;
                digits.push(((acc >> bits) & 0x7ff) as u16);
            }
        }
        acc.zeroize();
    }
    loop {
        // + 1, carrying.
        let mut i = 0;
        loop {
            if i == digits.len() {
                digits.push(1);
                break;
            }
            digits[i] += 1;
            if digits[i] < 2048 {
                break;
            }
            digits[i] = 0;
            i += 1;
        }
        let words: Vec<&str> = digits.iter().map(|d| list[*d as usize]).collect();
        let phrase = Zeroizing::new(words.join(" "));
        if is_old(&phrase) || bip39::Mnemonic::parse_in(bip39::Language::English, &*phrase).is_ok()
        {
            continue;
        }
        if seed_type(&phrase) == Some(t) {
            return Some(phrase);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Address, CompressedPublicKey};

    fn unhex(s: &str) -> String {
        String::from_utf8(hex_bytes(s).unwrap()).unwrap()
    }

    const UNICODE_HORROR_HEX: &str = "e282bf20f09f988020f09f98882020202020e3818620e38191e3819fe381be20e3828fe3828b2077cda2cda2cd9d68cda16fcda2cda120ccb8cda26bccb5cd9f6eccb4cd98c7ab77ccb8cc9b73cd9820cc80cc8177cd98cda2e1b8a9ccb561d289cca1cda27420cca7cc9568cc816fccb572cd8fccb5726f7273cca120ccb6cda1cda06cc4afccb665cd9fcd9f20ccb6cd9d696ecda220cd8f74cc9568ccb7cca1cd9f6520cd9fcd9f64cc9b61cd9c72cc95cda16bcca2cca820cda168ccb465cd8f61ccb7cca2cca17274cc81cd8f20ccb4ccb7cda0c3b2ccb5ccb666ccb82075cca7cd986ec3adcc9bcd9c63cda2cd8f6fccb7cd8f64ccb8cda265cca1cd9d3fcd9e";

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// `tests/test_mnemonic.py`: SEED_TEST_CASES (words, passphrase,
    /// BIP32 seed, prefix).
    #[test]
    fn bip32_seeds() {
        let horror = unhex(UNICODE_HORROR_HEX);
        let wild =
            "wild father tree among universe such mobile favorite target dynamic credit identify";
        let ja = unhex(
            "e381aae381aee3818b20e381b2e3828de3818420e38197e381aae3829320e381bee381aae381b5e3829920e381a4e381b5e38299e3819920e38195e3818be38299e3819920e3818ae38197e38283e3828c20e3818be3828fe3818f20e3818ae38184e3818be38191e3828b20e38191e38195e3818d20e3818be38184e381a8e3818620e38195e3819fe38293",
        );
        let zh = unhex(
            "e79cbc20e682b220e58f9b20e694b920e88a8220e8b78320e8a1a120e5938d20e7968620e882a120e9818220e586ac",
        );
        let es = unhex(
            "616c6d69cc8162617220746962696f20737570657261722076656e63657220686163686120706561746fcc816e20707269cc816e63697065206d6174617220636f6e73656a6f20706f6c656e2076656869cc8163756c6f206f6469736561",
        );
        let es2 = unhex(
            "65717569706f20666961722061756765206c616e676f7374612068616368612063616c6f72207472616e63652063756272697220636172726f2070756c6d6fcc816e206f726f2061cc81737065726f",
        );
        let es3 = unhex(
            "76696472696f206a61626fcc816e206d756573747261207061cc816a61726f206361707563686120656c756469722066656c697a20726f74617220666f676174612070657a2072657a6172206f69cc8172",
        );
        let cases: [(&str, String, &str, &str); 10] = [
            (
                wild,
                "".into(),
                "100",
                "aac2a6302e48577ab4b46f23dbae0774e2e62c796f797d0a1b5faeb528301e3064342dafb79069e7c4c6b8c38ae11d7a973bec0d4f70626f8cc5184a8d0b0756",
            ),
            (
                wild,
                "Did you ever hear the tragedy of Darth Plagueis the Wise?".into(),
                "100",
                "4aa29f2aeb0127efb55138ab9e7be83b36750358751906f86c662b21a1ea1370f949e6d1a12fa56d3d93cadda93038c76ac8118597364e46f5156fde6183c82f",
            ),
            (
                &ja,
                "".into(),
                "01",
                "d3eaf0e44ddae3a5769cb08a26918e8b308258bcb057bb704c6f69713245c0b35cb92c03df9c9ece5eff826091b4e74041e010b701d44d610976ce8bfb66a8ad",
            ),
            (
                &ja,
                horror.clone(),
                "01",
                "251ee6b45b38ba0849e8f40794540f7e2c6d9d604c31d68d3ac50c034f8b64e4bc037c5e1e985a2fed8aad23560e690b03b120daf2e84dceb1d7857dda042457",
            ),
            (
                &zh,
                "".into(),
                "100",
                "0b9077db7b5a50dbb6f61821e2d35e255068a5847e221138048a20e12d80b673ce306b6fe7ac174ebc6751e11b7037be6ee9f17db8040bb44f8466d519ce2abf",
            ),
            (
                &zh,
                unhex("e7bb99e68891e4b880e4ba9be6b58be8af95e59091e9878fe8b0b7e6ad8c"),
                "100",
                "6c03dd0615cf59963620c0af6840b52e867468cc64f20a1f4c8155705738e87b8edb0fc8a6cee4085776cb3a629ff88bb1a38f37085efdbf11ce9ec5a7fa5f71",
            ),
            (
                &es,
                "".into(),
                "01",
                "18bffd573a960cc775bbd80ed60b7dc00bc8796a186edebe7fc7cf1f316da0fe937852a969c5c79ded8255cdf54409537a16339fbe33fb9161af793ea47faa7a",
            ),
            (
                &es,
                unhex(
                    "6172616ecc83612064696669cc8163696c20736f6c7563696fcc816e207465cc81726d696e6f206361cc817263656c",
                ),
                "01",
                "363dec0e575b887cfccebee4c84fca5a3a6bed9d0e099c061fa6b85020b031f8fe3636d9af187bf432d451273c625e20f24f651ada41aae2c4ea62d87e9fa44c",
            ),
            (
                &es2,
                "".into(),
                "100",
                "001ebce6bfde5851f28a0d44aae5ae0c762b600daf3b33fc8fc630aee0d207646b6f98b18e17dfe3be0a5efe2753c7cdad95860adbbb62cecad4dedb88e02a64",
            ),
            (
                &es3,
                unhex(
                    "c2a1566976612045737061c3b16121207265706974656e207665696e746520707565626c6f73207920616c206861626c61722064616e2066652064656c20c3a16e696d6f2065737061c3b16f6c2e2e2e20c2a14d61727175656e20617261646f206d617274696c6c6f207920636c6172c3ad6e",
                ),
                "100",
                "c274665e5453c72f82b8444e293e048d700c59bf000cacfba597629d202dcf3aab1cf9c00ba8d3456b7943428541fed714d01d8a0a4028fc3a9bb33d981cb49f",
            ),
        ];
        for (i, (words, pass, prefix, seed)) in cases.iter().enumerate() {
            assert!(has_prefix(&normalize(words), prefix), "case {i}");
            assert_eq!(hexs(bip32_seed(words, pass).as_ref()), *seed, "case {i}");
        }
        // Not a valid Electrum seed, but the same derivation.
        assert_eq!(
            hexs(bip32_seed("foobar", "none").as_ref()),
            "741b72fd15effece6bfe5a26a52184f66811bd2be363190e07a42cca442b1a5bb22b3ad0eb338197287e6d314866c7fba863ac65d3f156087a5052ebc7157fce"
        );
    }

    /// `tests/test_mnemonic.py`: Test_seeds.mnemonics, test_old_seed.
    #[test]
    fn seed_types() {
        use SeedType::*;
        let cases: &[(&str, Option<SeedType>)] = &[
            (
                "cell dumb heartbeat north boom tease ship baby bright kingdom rare squeeze",
                Some(Old),
            ),
            (
                &"cell dumb heartbeat north boom tease ".repeat(4),
                Some(Old),
            ),
            (
                "cell dumb heartbeat north boom tease ship baby bright kingdom rare badword",
                None,
            ),
            (
                "cElL DuMb hEaRtBeAt nOrTh bOoM TeAsE ShIp bAbY BrIgHt kInGdOm rArE SqUeEzE",
                Some(Old),
            ),
            (
                "   cElL  DuMb hEaRtBeAt nOrTh bOoM  TeAsE ShIp    bAbY BrIgHt kInGdOm rArE SqUeEzE   ",
                Some(Old),
            ),
            (
                "hurry idiot prefer sunset mention mist jaw inhale impossible kingdom rare squeeze",
                Some(Old),
            ),
            (
                "early given garden bond decay curtain companion random storm chair learn lust",
                Some(Old),
            ),
            (
                "bond decay curtain bond decay curtain bond decay curtain bond decay curtain",
                Some(Old),
            ),
            (
                "cram swing cover prefer miss modify ritual silly deliver chunk behind inform able",
                Some(Standard),
            ),
            (
                "cram swing cover prefer miss modify ritual silly deliver chunk behind inform",
                None,
            ),
            (
                "ostrich security deer aunt climb inner alpha arm mutual marble solid task",
                Some(Standard),
            ),
            (
                "OSTRICH SECURITY DEER AUNT CLIMB INNER ALPHA ARM MUTUAL MARBLE SOLID TASK",
                Some(Standard),
            ),
            (
                "   oStRiCh sEcUrItY DeEr aUnT ClImB       InNeR AlPhA ArM MuTuAl mArBlE   SoLiD TaSk  ",
                Some(Standard),
            ),
            (
                "science dawn member doll dutch real can brick knife deny drive list",
                Some(TwoFa),
            ),
            (
                "science dawn member doll dutch real ca brick knife deny drive list",
                None,
            ),
            (
                " sCience dawn   member doll Dutch rEAl can brick knife deny drive  lisT",
                Some(TwoFa),
            ),
            (
                "bind clever room kidney crucial sausage spy edit canvas soul liquid ribbon slam open alpha suffer gate relax voice carpet law hill woman tonight abstract",
                Some(TwoFa),
            ),
            (
                "  bInd cLEveR    room kidney crucial sausage spy edit canvas soul liquid ribbon SLAM open alpha suffer gate relax voice carpet law hill woman tonight abstract ",
                Some(TwoFa),
            ),
            (
                "sibling leg cable timber patient foot occur plate travel finger chef scale radio citizen promote immune must chef fluid sea sphere common acid lab",
                Some(TwoFa),
            ),
            (
                "frost pig brisk excite novel report camera enlist axis nation novel desert",
                Some(Segwit),
            ),
            (
                "  fRoSt pig brisk excIte novel rePort CamEra enlist axis nation nOVeL dEsert ",
                Some(Segwit),
            ),
            ("x8", Some(Standard)),
            ("9dk", Some(Segwit)),
            ("abandon bike", Some(Segwit)),
            ("6vs", Some(TwoFaSegwit)),
            ("agree install", Some(TwoFaSegwit)),
            (&"like ".repeat(12), Some(Old)),
            (&"like ".repeat(18), None),
            (&"like ".repeat(24), Some(Old)),
            ("not a seed", None),
            (&"0123456789ABCDEF".repeat(2), Some(Old)),
            (&"0123456789ABCDEF".repeat(4), Some(Old)),
            ("", None),
        ];
        for (words, t) in cases {
            assert_eq!(seed_type(words), *t, "{words}");
        }
        // test_can_seed_have_passphrase
        assert!(!can_have_passphrase("xxx"));
        assert!(!can_have_passphrase(
            "cell dumb heartbeat north boom tease ship baby bright kingdom rare squeeze"
        ));
        assert!(can_have_passphrase(
            "cram swing cover prefer miss modify ritual silly deliver chunk behind inform able"
        ));
        assert!(can_have_passphrase(
            "science dawn member doll dutch real can brick knife deny drive list"
        ));
        assert!(!can_have_passphrase(
            "bind clever room kidney crucial sausage spy edit canvas soul liquid ribbon slam open alpha suffer gate relax voice carpet law hill woman tonight abstract"
        ));
        assert!(can_have_passphrase(
            "frost pig brisk excite novel report camera enlist axis nation novel desert"
        ));
    }

    #[test]
    fn old_mnemonic() {
        let words =
            "hardly point goal hallway patience key stone difference ready caught listen fact";
        assert_eq!(
            mn_encode("8edad31a95e7d59f8837667510d75a4d")
                .unwrap()
                .join(" "),
            words
        );
        let w: Vec<&str> = words.split(' ').collect();
        assert_eq!(&*mn_decode(&w).unwrap(), "8edad31a95e7d59f8837667510d75a4d");
        assert_eq!(old_words().len(), 1626);
    }

    fn p2pkh(pk: bitcoin::PublicKey) -> String {
        Address::p2pkh(pk, Network::Bitcoin).to_string()
    }

    fn at(secp: &Secp256k1<bitcoin::secp256k1::All>, k: &HdKey, change: u32) -> bitcoin::PublicKey {
        let x = k.xpub(secp).unwrap();
        let c = x
            .derive_pub(secp, &[ChildNumber::from(change), ChildNumber::from(0)])
            .unwrap();
        bitcoin::PublicKey::new(c.public_key)
    }

    /// `tests/test_wallet_vertical.py`: test_electrum_seed_standard,
    /// _segwit, _segwit_passphrase.
    #[test]
    fn standard_and_segwit() {
        let secp = Secp256k1::new();
        let Keys::Standard(k) = keys(
            &secp,
            "cycle rocket west magnet parrot shuffle foot correct salt library feed song",
            "",
            Network::Bitcoin,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            k.master.to_string(),
            "xprv9s21ZrQH143K32jECVM729vWgGq4mUDJCk1ozqAStTphzQtCTuoFmFafNoG1g55iCnBTXUzz3zWnDb5CVLGiFvmaZjuazHDL8a81cPQ8KL6"
        );
        assert_eq!(
            k.xpub(&secp).unwrap().to_string(),
            "xpub661MyMwAqRbcFWohJWt7PHsFEJfZAvw9ZxwQoDa4SoMgsDDM1T7WK3u9E4edkC4ugRnZ8E4xDZRpk8Rnts3Nbt97dPwT52CwBdDWroaZf8U"
        );
        assert_eq!(
            p2pkh(at(&secp, &k, 0)),
            "1NNkttn1YvVGdqBW4PR6zvc3Zx3H5owKRf"
        );
        assert_eq!(
            p2pkh(at(&secp, &k, 1)),
            "1KSezYMhAJMWqFbVFB2JshYg69UpmEXR4D"
        );

        let words = "bitter grass shiver impose acquire brush forget axis eager alone wine silver";
        let horror = unhex(UNICODE_HORROR_HEX);
        for (pass, zpub, recv, change) in [
            (
                "",
                "zpub6nsHdRuY92FsMKdbn9BfjBCG6X8pyhCibNP6uDvpnw2cyrVhecvHRMa3Ne8kdJZxjxgwnpbHLkcR4bfnhHy6auHPJyDTQ3kianeuVLdkCYQ",
                "bc1q3g5tmkmlvxryhh843v4dz026avatc0zzr6h3af",
                "bc1qdy94n2q5qcp0kg7v9yzwe6wvfkhnvyzje7nx2p",
            ),
            (
                horror.as_str(),
                "zpub6nD7dvF6ArArjskKHZLmEL9ky8FqaSti1LN5maDWGwFrqwwGTp1b6ic4EHwciFNaYDmCXcQYxXSiF9BjcLCMPcaYkVN2nQD6QjYQ8vpSR3Z",
                "bc1qx94dutas7ysn2my645cyttujrms5d9p57f6aam",
                "bc1qcywwsy87sdp8vz5rfjh3sxdv6rt95kujdqq38g",
            ),
        ] {
            let Keys::Segwit(k) = keys(&secp, words, pass, Network::Bitcoin).unwrap() else {
                panic!()
            };
            let x = k.xpub(&secp).unwrap();
            let mut b = x.encode();
            b[..4].copy_from_slice(&0x04b2_4746u32.to_be_bytes());
            assert_eq!(bitcoin::base58::encode_check(&b), zpub);
            let addr = |c| {
                let pk = CompressedPublicKey::try_from(at(&secp, &k, c)).unwrap();
                Address::p2wpkh(&pk, Network::Bitcoin).to_string()
            };
            assert_eq!(addr(0), recv);
            assert_eq!(addr(1), change);
        }
    }

    /// test_electrum_seed_old, _old_odd_length_hex,
    /// _old_odd_length_hex_encrypted_keystore.
    #[test]
    fn old_seeds() {
        let secp = Secp256k1::new();
        for phrase in [
            "powerful random nobody notice nothing important anyway look away hidden message over",
            "acb740e454c3134901d7c8f16497cc1c",
        ] {
            assert_eq!(seed_type(phrase), Some(SeedType::Old));
            assert_eq!(
                &*old_hex(phrase).unwrap(),
                "acb740e454c3134901d7c8f16497cc1c"
            );
            let Keys::Old(k) = keys(&secp, phrase, "", Network::Bitcoin).unwrap() else {
                panic!()
            };
            assert_eq!(
                k.mpk.to_hex(),
                "e9d4b7866dd1e91c862aebf62a49548c7dbf7bcc6e4b7b8c9da820c7737968df9c09d5a3e271dc814a29981f81b3faaf2737b551ef5dcc6189cf0f8252c442b3"
            );
            assert_eq!(
                p2pkh(k.mpk.public_key(&secp, false, 0).unwrap()),
                "1FJEEB8ihPMbzs2SkLmr37dHyRFzakqUmo"
            );
            assert_eq!(
                p2pkh(k.mpk.public_key(&secp, true, 0).unwrap()),
                "1KRW8pH6HFHZh889VDq6fEKvmrsmApwNfe"
            );
            assert_eq!(
                mn_encode(&old_hex(phrase).unwrap()).unwrap().join(" "),
                "powerful random nobody notice nothing important anyway look away hidden message over"
            );
        }
        assert_eq!(
            keys(
                &secp,
                "acb740e454c3134901d7c8f16497cc1c",
                "x",
                Network::Bitcoin
            )
            .err(),
            Some(Error::NoPassphrase)
        );

        let odd = "early given garden bond decay curtain companion random storm chair learn lust";
        assert_eq!(&*old_hex(odd).unwrap(), "976741d01001ab4b7a17d6ce83a1bca93");
        assert_eq!(seed_type("976741d01001ab4b7a17d6ce83a1bca93"), None);
        assert!(mn_encode("976741d01001ab4b7a17d6ce83a1bca93").is_none());
        let Keys::Old(k) = keys(&secp, odd, "", Network::Bitcoin).unwrap() else {
            panic!()
        };
        assert_eq!(
            k.mpk.to_hex(),
            "8ecdca16d021e997c2d01fc14d95de1ef4baf28ee2425e67646a769f45f2d8174ecf5e930b600b969dec9e0ceecc01e5cd2b7aea7d70bf2b37ee9a849f90254f"
        );
        assert_eq!(
            p2pkh(k.mpk.public_key(&secp, false, 0).unwrap()),
            "1BjZwfcsFcS6NKiLTWZrSCb7AQTiNDtzgK"
        );
        assert_eq!(
            p2pkh(k.mpk.public_key(&secp, true, 0).unwrap()),
            "14dEHoXTPk67jws7FtsVHfnhVpeonDdXRc"
        );
        let sk = k.private_key(false, 0).unwrap();
        assert_eq!(
            sk.to_wif(),
            "5KT6sPpomFjbRtkgTH3p58trKTJ7NJ79mdmWzNoyWswkapLiiLH"
        );
        assert_eq!(
            sk.public_key(&secp),
            k.mpk.public_key(&secp, false, 0).unwrap()
        );
        assert_eq!(OldMpk::from_hex(&k.mpk.to_hex()), Some(k.mpk));
        // Saved and read back: the same keys.
        let back = OldKeys::from_wif(&secp, &k.to_wif()).unwrap();
        assert_eq!(back.mpk, k.mpk);
        assert_eq!(
            back.private_key(true, 7).unwrap(),
            k.private_key(true, 7).unwrap()
        );
        let compressed = bitcoin::PrivateKey::new(*back.secret, Network::Bitcoin).to_wif();
        assert!(OldKeys::from_wif(&secp, &compressed).is_err());
    }

    /// test_electrum_seed_2fa_legacy_pre27_25words, _pre27_24words,
    /// _legacy_post27, _2fa_segwit.
    #[test]
    fn two_fa() {
        let secp = Secp256k1::new();
        let cases = [
            (
                "bind clever room kidney crucial sausage spy edit canvas soul liquid ribbon slam open alpha suffer gate relax voice carpet law hill woman tonight abstract",
                "xpub661MyMwAqRbcEwwgkoFakyXCTDazT9WiS6CJx3VhNrRetv7vKJVARtyihwCVatSsUtVsEYcvdxhvDtkSk8qKV3VVtcL3csz6sQTbGzmEckd",
                "xpub661MyMwAqRbcGLAk7ig1pyMxkFxPAftvkmCA1hoX15BeLnhjktuA29oGb7bh9opQgNERu6iWhwcY6b5bZX57dYsGo7zYjwXTNCryfKuPfek",
                "3Bw5jczNModhFAbvfwvUHbdGrC2Lh2qRQp",
                "3Ke6pKrmtSyyQaMob1ES4pk8siAAkRmst9",
            ),
            (
                "sibling leg cable timber patient foot occur plate travel finger chef scale radio citizen promote immune must chef fluid sea sphere common acid lab",
                "xpub661MyMwAqRbcFboJqRKsYtxrATXM5ZBZgbsHzw5j35b5r8eKdQNcZ87UeR24LDSn2RxspwL9s7yM3KqtPFq5dwP5csmQ2Xb1dgaQztrNGyP",
                "xpub661MyMwAqRbcFKNZyWzsSjUXQxwgnhYPpyaGitW9HVCLng5wWdCJ1Neq2DLV3717ED1RG3aTGLJVVBt5CJEXmCzMLBjqXtK4MEvRXiYSvnJ",
                "39XK9VBGiK4bqNJYrajfKE8C1ky4gYA5Zy",
                "3PKtHrjiKdsZ73ULZ4Sf1vDBnrUoAEtLDe",
            ),
            (
                "kiss live scene rude gate step hip quarter bunker oxygen motor glove",
                "xpub68qvwUg8sewQvcUgwxuTYr9rrgu5nfn6BwajQpYT9p8fXWxdCRHpN86UWruWJAD1ede8Sv8ERrTa22Gyc4SBfm7zFpcyoVWVBKCVwnw6s1J",
                "xpub68qvwUg8sewQxoXBXCTLrFKbHkx3QLY5M63EiejxTQRKSFPHjmWCwK8byvZMM2wZNYA3SmxXoma3M1zxhGESHZwtB7SwrxRgKXAG8dCD2eS",
                "35L8XmCDoEBKeaWRjvmZvoZvhp8BXMMMPV",
                "3PeZEcumRqHSPNN43hd4yskGEBdzXgY8Cy",
            ),
            (
                "universe topic remind silver february ranch shine worth innocent cattle enhance wise",
                "Zpub6yzmSw6Fh7zdkoe7x9wEZQkLgpzVpsdB36vV68b5L3Zx7vkrJuKYyPReXMSjBegmtUjFBxP2uZEdL87cYvtTtGaVuwtRRCTSFUsoAdKZMge",
                "Zpub6yzmSw6Fh7zdo59CbLzxGzjvEM5ACLVAWRLAodGNTmXokBv46TEQXpoUYUaoxPCeynysxg7APfScikCQ2jhCfM3NcNEk46BCVfSSrdrSkbR",
                "bc1qpmufh0zjp5prfsrk2yskcy82sa26srqkd97j0457andc6m0gh5asw7kqd2",
                "bc1qd4q50nft7kxm9yglfnpup9ed2ukj3tkxp793y0zya8dc9m39jcwq308dxz",
            ),
        ];
        for (words, x1, x2, recv, change) in cases {
            let Keys::TwoFa(k) = keys(&secp, words, "", Network::Bitcoin).unwrap() else {
                panic!()
            };
            let segwit = k.segwit;
            assert_eq!(segwit, x1.starts_with('Z'));
            assert_eq!(electrum_xpub(&k.keys[0].xpub(&secp).unwrap(), segwit), x1);
            assert_eq!(electrum_xpub(&k.keys[1].xpub(&secp).unwrap(), segwit), x2);
            let addr = |c: u32| {
                let path = [ChildNumber::from(c), ChildNumber::from(0)];
                let mut pks: Vec<bitcoin::PublicKey> = k
                    .keys
                    .iter()
                    .map(|h| h.xpub(&secp).unwrap())
                    .chain([k.trustedcoin])
                    .map(|x| {
                        bitcoin::PublicKey::new(x.derive_pub(&secp, &path).unwrap().public_key)
                    })
                    .collect();
                pks.sort_by_key(|p| p.inner.serialize());
                let s = crate::multisig::sorted_script(2, &pks);
                if segwit {
                    Address::p2wsh(&s, Network::Bitcoin).to_string()
                } else {
                    Address::p2sh(&s, Network::Bitcoin).unwrap().to_string()
                }
            };
            assert_eq!(addr(0), recv, "{words}");
            assert_eq!(addr(1), change, "{words}");
        }
        // Pre-2.7 2FA seeds take no passphrase.
        assert_eq!(
            keys(&secp, cases[0].0, "x", Network::Bitcoin).err(),
            Some(Error::NoPassphrase)
        );
    }

    /// test_electrum_multisig_seed_standard, _segwit.
    #[test]
    fn cosigners() {
        let secp = Secp256k1::new();
        let k = cosigner_key(
            "blast uniform dragon fiscal ensure vast young utility dinosaur abandon rookie sure",
            "",
            Network::Bitcoin,
        )
        .unwrap();
        assert_eq!(
            k.xpub(&secp).unwrap().to_string(),
            "xpub661MyMwAqRbcGNEPu3aJQqXTydqR9t49Tkwb4Esrj112kw8xLthv8uybxvaki4Ygt9xiwZUQGeFTG7T2TUzR3eA4Zp3aq5RXsABHFBUrq4c"
        );
        let k = cosigner_key(
            "snow nest raise royal more walk demise rotate smooth spirit canyon gun",
            "",
            Network::Bitcoin,
        )
        .unwrap();
        assert_eq!(
            electrum_xpub(&k.xpub(&secp).unwrap(), true),
            "Zpub6xwgqLvc42wXB1wEELTdALD9iXwStMUkGqBgxkJFYumaL2dWgNvUkjEDWyDFZD3fZuDWDzd1KQJ4NwVHS7hs6H6QkpNYSShfNiUZsgMdtNg"
        );
        assert!(
            cosigner_key(
                "science dawn member doll dutch real can brick knife deny drive list",
                "",
                Network::Bitcoin
            )
            .is_err()
        );
    }

    #[test]
    fn new_seeds() {
        let mut state = 7u64;
        let mut fill = |b: &mut [u8]| {
            for x in b.iter_mut() {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *x = (state >> 33) as u8;
            }
        };
        for t in [SeedType::Standard, SeedType::Segwit] {
            for _ in 0..5 {
                let s = make_seed(t, &mut fill).unwrap();
                assert_eq!(seed_type(&s), Some(t));
                assert!((12..=13).contains(&s.split(' ').count()));
                assert!(bip39::Mnemonic::parse_in(bip39::Language::English, &*s).is_err());
            }
        }
        assert!(make_seed(SeedType::TwoFa, &mut fill).is_none());
        // A zero last word is drawn again.
        let mut n = 0;
        let mut zeros = |b: &mut [u8]| {
            n += 1;
            b.fill(if n == 1 { 0 } else { 0x55 });
        };
        assert!(make_seed(SeedType::Standard, &mut zeros).is_some());
        assert!(n >= 2);
    }

    #[test]
    fn normalization() {
        assert_eq!(&*normalize("  Ábc\tDEF\u{1f}g  "), "abc def g");
        assert_eq!(&*normalize("眼 悲 a 叛"), "眼悲 a 叛");
        assert_eq!(reduce(CURVE_ORDER), [0u8; 32]);
        let mut one = CURVE_ORDER;
        one[31] += 1;
        let mut want = [0u8; 32];
        want[31] = 1;
        assert_eq!(reduce(one), want);
    }
}
