//! What an encrypted session is made of: AES-256-CBC with a CRC inside,
//! under a key both sides work out from what OPEN SESSION exchanged and
//! from the access code.

use aes::Aes256;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey, ecdh::shared_secret_point};
use zeroize::Zeroizing;

use crate::session::Error;

pub type Key = Zeroizing<[u8; 32]>;

const BLOCK: usize = 16;
/// Rounds of PBKDF2 the access code's hash goes through.
const ROUNDS: u32 = 50;

/// CRC_A of ISO 14443-3, its low byte first.
fn crc(data: &[u8]) -> [u8; 2] {
    let crc = data.iter().fold(0x6363u16, |crc, byte| {
        let b = byte ^ crc as u8;
        let b = u16::from(b ^ (b << 4));
        (crc >> 8) ^ (b << 8) ^ (b << 3) ^ (b >> 4)
    });
    crc.to_le_bytes()
}

/// AES-256-CBC from a zero IV, padded as PKCS #7 says. In place, so that
/// no copy of the plain text stays behind.
fn encrypt(key: &Key, mut data: Zeroizing<Vec<u8>>) -> Vec<u8> {
    let pad = BLOCK - data.len() % BLOCK;
    let padded = data.len() + pad;
    data.resize(padded, pad as u8);
    let aes = Aes256::new((&**key).into());
    let mut last = [0u8; BLOCK];
    for block in data.as_chunks_mut::<BLOCK>().0 {
        block.iter_mut().zip(last).for_each(|(b, l)| *b ^= l);
        aes.encrypt_block(block.into());
        last = *block;
    }
    std::mem::take(&mut *data)
}

fn decrypt(key: &Key, data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (blocks, []) = data.as_chunks::<BLOCK>() else {
        return None;
    };
    let aes = Aes256::new((&**key).into());
    let mut out = Zeroizing::new(data.to_vec());
    let mut last = &[0u8; BLOCK];
    for (block, sealed) in out.as_chunks_mut::<BLOCK>().0.iter_mut().zip(blocks) {
        aes.decrypt_block(block.into());
        block.iter_mut().zip(last).for_each(|(b, l)| *b ^= l);
        last = sealed;
    }
    let pad = *out.last()? as usize;
    if !(1..=BLOCK).contains(&pad) || !out.ends_with(&vec![pad as u8; pad]) {
        return None;
    }
    let len = out.len() - pad;
    out.truncate(len);
    Some(out)
}

/// `data` as it goes over the air: its length, its CRC and itself, encrypted.
pub fn seal(key: &Key, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).expect("our own commands are short");
    // Room for the padding too: growing would leave a copy behind.
    let mut plain = Zeroizing::new(Vec::with_capacity(4 + data.len() + BLOCK));
    plain.extend_from_slice(&len.to_be_bytes());
    plain.extend_from_slice(&crc(data));
    plain.extend_from_slice(data);
    encrypt(key, plain)
}

/// What [`seal`] (the card's own) made `sealed` from.
pub fn unseal(key: &Key, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let plain = decrypt(key, sealed)?;
    let (head, rest) = plain.split_first_chunk::<4>()?;
    let len = u16::from_be_bytes([head[0], head[1]]) as usize;
    let data = rest.get(..len)?;
    (crc(data) == head[2..]).then(|| Zeroizing::new(data.to_vec()))
}

/// PBKDF2 with HMAC-SHA-256, for one block of output.
fn pbkdf2(password: &[u8], salt: &[u8], rounds: u32) -> Key {
    let mac = |parts: &[&[u8]]| -> Key {
        let mut e = HmacEngine::<sha256::Hash>::new(password);
        parts.iter().for_each(|p| e.input(p));
        Zeroizing::new(Hmac::from_engine(e).to_byte_array())
    };
    let mut u = mac(&[salt, &1u32.to_be_bytes()]);
    let mut out = u.clone();
    for _ in 1..rounds {
        u = mac(&[&*u]);
        out.iter_mut().zip(*u).for_each(|(o, u)| *o ^= u);
    }
    out
}

/// The session's key: SHA-256 of the shared secret and of the access
/// code's hash stretched with the card's UID.
fn session_key(secret: &[u8], access_code: &[u8; 32], uid: &[u8]) -> Key {
    let mut e = sha256::Hash::engine();
    e.input(secret);
    e.input(&*pbkdf2(access_code, uid, ROUNDS));
    Zeroizing::new(sha256::Hash::from_engine(e).to_byte_array())
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *bytes).map_err(|_| Error::NoRandomness)?;
    Ok(bytes)
}

/// Our side of an OPEN SESSION.
pub enum Offer {
    /// Random bytes, sent as they are: whoever listens learns the secret,
    /// so this hides nothing but behind the access code.
    Fast(Zeroizing<[u8; 16]>),
    /// A key made for this session only, for ECDH on secp256k1.
    Strong(Zeroizing<[u8; 32]>),
}

impl Offer {
    pub fn fast() -> Result<Offer, Error> {
        Ok(Offer::Fast(random()?))
    }

    pub fn strong() -> Result<Offer, Error> {
        loop {
            let bytes = random()?;
            // All but about one in 2^128 are keys.
            if SecretKey::from_slice(&*bytes).is_ok() {
                return Ok(Offer::Strong(bytes));
            }
        }
    }

    /// What the card is sent.
    pub fn key_a(&self) -> Vec<u8> {
        match self {
            Offer::Fast(random) => random.to_vec(),
            Offer::Strong(bytes) => {
                let mut sk = SecretKey::from_slice(&**bytes).expect("checked when made");
                let pk = PublicKey::from_secret_key(&Secp256k1::signing_only(), &sk);
                sk.non_secure_erase();
                pk.serialize_uncompressed().to_vec()
            }
        }
    }

    /// The session's key, from the card's answer.
    pub fn accept(&self, key_b: &[u8], uid: &[u8], access_code: &[u8; 32]) -> Result<Key, Error> {
        Ok(match self {
            Offer::Fast(key_a) => {
                let mut secret = Zeroizing::new(Vec::with_capacity(key_a.len() + key_b.len()));
                secret.extend_from_slice(&**key_a);
                secret.extend_from_slice(key_b);
                session_key(&secret, access_code, uid)
            }
            Offer::Strong(bytes) => {
                let card = PublicKey::from_slice(key_b)
                    .map_err(|_| Error::BadReply("its session key is not a key"))?;
                let mut sk = SecretKey::from_slice(&**bytes).expect("checked when made");
                let point = Zeroizing::new(shared_secret_point(&card, &sk));
                sk.non_secure_erase();
                // The secret is the point's x (SEC 1).
                session_key(&point[..32], access_code, uid)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hex::{DisplayHex, FromHex};

    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        Vec::from_hex(s).unwrap()
    }

    fn key(s: &str) -> Key {
        Zeroizing::new(hex(s).try_into().unwrap())
    }

    /// ISO 14443-3, annex B; and the check value of CRC-16/ISO-IEC-14443-3-A.
    #[test]
    fn crc_vectors() {
        assert_eq!(crc(&[0, 0]), [0xA0, 0x1E]);
        assert_eq!(crc(&[0x12, 0x34]), [0x26, 0xCF]);
        assert_eq!(crc(b"123456789"), [0x05, 0xBF]);
    }

    /// NIST SP 800-38A, F.2.5 (its IV, not zero, folded into the first
    /// block).
    #[test]
    fn aes_vectors() {
        let k = key("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let mut plain = hex(concat!(
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52ef",
            "f69f2445df4f9b17ad2b417be66c3710"
        ));
        (0u8..16).zip(&mut plain).for_each(|(iv, p)| *p ^= iv);
        let sealed = encrypt(&k, Zeroizing::new(plain.clone()));
        assert_eq!(
            sealed[..64].to_lower_hex_string(),
            concat!(
                "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
                "9cfc4e967edb808d679f777bc6702c7d",
                "39f23369a9d9bacfa530e26304231461",
                "b2eb05e2c39be9fcda6c19078c6a9d1b"
            )
        );
        assert_eq!(sealed.len(), 80, "a whole block of padding");
        assert_eq!(*decrypt(&k, &sealed).unwrap(), plain);
        assert!(decrypt(&k, &sealed[..64]).is_none(), "no padding");
        assert!(decrypt(&k, &sealed[..63]).is_none());
        assert!(decrypt(&k, &[]).is_none());
    }

    /// RFC 7914, section 11 (the first of its two blocks each).
    #[test]
    fn pbkdf2_vectors() {
        assert_eq!(
            pbkdf2(b"passwd", b"salt", 1).to_lower_hex_string(),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        assert_eq!(
            pbkdf2(b"Password", b"NaCl", 80_000).to_lower_hex_string(),
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
        );
    }

    #[test]
    fn sealed_and_changed() {
        let k = Zeroizing::new([7; 32]);
        for n in [1, 11, 12, 13, 300] {
            let data = vec![0x5A; n];
            let sealed = seal(&k, &data);
            assert_eq!(*unseal(&k, &sealed).unwrap(), data);
            assert!(unseal(&Zeroizing::new([8; 32]), &sealed).is_none());
            let mut bad = sealed;
            bad[0] ^= 1;
            assert!(unseal(&k, &bad).is_none());
        }
        // A length beyond what is there.
        let long = encrypt(&k, Zeroizing::new(vec![0, 9, 0, 0, 1]));
        assert!(unseal(&k, &long).is_none());
        let short = encrypt(&k, Zeroizing::new(vec![0, 0, 0]));
        assert!(unseal(&k, &short).is_none());
    }

    /// The mock card shares this code: what goes over the air is pinned
    /// here on its own, from the parts the vectors above check.
    #[test]
    fn layout() {
        let k = Zeroizing::new([7; 32]);
        let plain = decrypt(&k, &seal(&k, &[0x12, 0x34])).unwrap();
        assert_eq!(*plain, [0, 2, 0x26, 0xCF, 0x12, 0x34]);
        let stretched = pbkdf2(&[1; 32], b"uid", 50);
        let whole = [&b"secret"[..], &*stretched].concat();
        assert_eq!(
            *session_key(b"secret", &[1; 32], b"uid"),
            sha256::Hash::hash(&whole).to_byte_array()
        );
        // ECDH's secret is the shared point's x: here of 1 * G.
        let mut one = Zeroizing::new([0; 32]);
        one[31] = 1;
        let one = Offer::Strong(one);
        assert_eq!(
            one.accept(&one.key_a(), b"uid", &[1; 32]).unwrap(),
            session_key(
                &hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
                &[1; 32],
                b"uid"
            )
        );
    }

    /// Both sides reach the same key, and only with the same access code.
    #[test]
    fn agreed_keys() {
        let (ours, card) = (Offer::strong().unwrap(), Offer::strong().unwrap());
        assert_eq!(ours.key_a().len(), 65);
        let a = ours.accept(&card.key_a(), b"uid", &[1; 32]).unwrap();
        assert_eq!(a, card.accept(&ours.key_a(), b"uid", &[1; 32]).unwrap());
        assert_ne!(a, ours.accept(&card.key_a(), b"uid", &[2; 32]).unwrap());
        assert_ne!(a, ours.accept(&card.key_a(), b"UID", &[1; 32]).unwrap());
        assert!(ours.accept(&[4; 65], b"uid", &[1; 32]).is_err());
        let fast = Offer::fast().unwrap();
        assert_eq!(fast.key_a().len(), 16);
        let secret = [&fast.key_a()[..], b"card"].concat();
        assert_eq!(
            fast.accept(b"card", b"uid", &[1; 32]).unwrap(),
            session_key(&secret, &[1; 32], b"uid")
        );
    }
}
