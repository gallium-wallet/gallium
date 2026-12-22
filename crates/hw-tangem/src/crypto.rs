//! The legacy session encryption (cards before COS 8), from Tangem's SDK
//! (`CardSession.establishLegacyEncryption`, `EncryptionHelper`,
//! `CommandApdu.encryptLegacy`, `ResponseApdu.decrypt`, `CryptoUtils`,
//! `Pbkdf2`): a session key from `OpenSession`, then each command's TLV
//! as AES-256-CBC (zero IV, PKCS#7) of length ‖ CRC-16 ‖ TLV.

use aes::Aes256;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256};
use zeroize::Zeroizing;

/// ISO/IEC 14443-3 CRC-A (`calculateCrc16`): low byte first.
pub fn crc16(data: &[u8]) -> [u8; 2] {
    let mut w: u16 = 0x6363;
    for &b in data {
        let mut b = b ^ (w as u8);
        b ^= b << 4;
        w = (w >> 8) ^ ((b as u16) << 8) ^ ((b as u16) << 3) ^ ((b as u16) >> 4);
    }
    w.to_le_bytes()
}

/// PBKDF2-HMAC-SHA256, one 32-byte block (`Pbkdf2.deriveKey`).
pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mac = |data: &[u8]| {
        let mut e = HmacEngine::<sha256::Hash>::new(password);
        e.input(data);
        Hmac::<sha256::Hash>::from_engine(e).to_byte_array()
    };
    let mut first = Zeroizing::new(salt.to_vec());
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = Zeroizing::new(mac(&first));
    let mut t = Zeroizing::new(*u);
    for _ in 1..iterations {
        *u = mac(&u[..]);
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    t
}

/// The session key: SHA-256(secret ‖ PBKDF2(access code hash, card uid, 50)).
pub fn session_key(secret: &[u8], code_hash: &[u8; 32], uid: &[u8]) -> Zeroizing<[u8; 32]> {
    let protocol = pbkdf2(code_hash, uid, 50);
    let mut e = sha256::Hash::engine();
    e.input(secret);
    e.input(&protocol[..]);
    Zeroizing::new(sha256::Hash::from_engine(e).to_byte_array())
}

fn cbc_encrypt(key: &[u8; 32], iv: [u8; 16], plain: &[u8]) -> Vec<u8> {
    let c = Aes256::new(GenericArray::from_slice(key));
    let pad = 16 - plain.len() % 16;
    let mut data = Zeroizing::new(plain.to_vec());
    data.extend(std::iter::repeat_n(pad as u8, pad));
    let mut prev = iv;
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks(16) {
        let mut b = GenericArray::clone_from_slice(block);
        for (x, p) in b.iter_mut().zip(prev) {
            *x ^= p;
        }
        c.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        out.extend_from_slice(&b);
    }
    out
}

fn cbc_decrypt(key: &[u8; 32], iv: [u8; 16], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let c = Aes256::new(GenericArray::from_slice(key));
    let mut prev = iv;
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    for block in data.chunks(16) {
        let mut b = GenericArray::clone_from_slice(block);
        c.decrypt_block(&mut b);
        for (x, p) in b.iter_mut().zip(prev) {
            *x ^= p;
        }
        prev.copy_from_slice(block);
        out.extend_from_slice(&b);
    }
    let pad = *out.last()? as usize;
    if !(1..=16).contains(&pad) || out[out.len() - pad..].iter().any(|b| *b as usize != pad) {
        return None;
    }
    let n = out.len() - pad;
    out.truncate(n);
    Some(out)
}

/// A command's TLV as the card takes it in a session.
pub fn seal(key: &[u8; 32], tlv: &[u8]) -> Vec<u8> {
    assert!(tlv.len() <= 0xFFFF, "TLV too long");
    let mut p = Zeroizing::new(Vec::with_capacity(tlv.len() + 4));
    p.extend_from_slice(&(tlv.len() as u16).to_be_bytes());
    p.extend_from_slice(&crc16(tlv));
    p.extend_from_slice(tlv);
    cbc_encrypt(key, [0; 16], &p)
}

/// A reply's TLV out of a session: `None` if it does not decrypt, or
/// its length or CRC are wrong.
pub fn open(key: &[u8; 32], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let p = cbc_decrypt(key, [0; 16], data)?;
    let [h, l, c0, c1, rest @ ..] = &p[..] else {
        return None;
    };
    if u16::from_be_bytes([*h, *l]) as usize != rest.len() || crc16(rest) != [*c0, *c1] {
        return None;
    }
    Some(Zeroizing::new(rest.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn crc_a() {
        // ISO/IEC 14443-3, annex B.
        assert_eq!(crc16(&[0, 0]), [0xA0, 0x1E]);
        assert_eq!(crc16(&[0x12, 0x34]), [0x26, 0xCF]);
    }

    #[test]
    fn pbkdf2_vectors() {
        // RFC 7914 §11 style vector (c = 2, first block).
        assert_eq!(
            pbkdf2(b"password", b"salt", 2)[..],
            hex("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")[..]
        );
        // As a session uses it (Python's hashlib).
        let code = crate::card::access_code_hash("000000");
        let uid: Vec<u8> = (0..16).collect();
        assert_eq!(
            pbkdf2(&code, &uid, 50)[..],
            hex("073c0a3fbb74e9519d72ae4e02b6b62af677a7f7466e57a6e53500f24f8c331e")[..]
        );
    }

    #[test]
    fn aes_cbc_nist() {
        // NIST SP 800-38A, F.2.5 (CBC-AES256), first two blocks; then
        // a full PKCS#7 block of 16s.
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let c = cbc_encrypt(&key, iv, &plain);
        assert_eq!(
            c[..32],
            hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")[..]
        );
        assert_eq!(c.len(), 48);
        assert_eq!(cbc_decrypt(&key, iv, &c).unwrap()[..], plain[..]);
        assert!(cbc_decrypt(&key, iv, &c[..32]).is_none());
        assert!(cbc_decrypt(&key, iv, &c[..47]).is_none());
    }

    #[test]
    fn sealed_and_opened() {
        let key = [7u8; 32];
        let tlv = [0x01, 2, 0xAB, 0xCD];
        let s = seal(&key, &tlv);
        assert_eq!(s.len(), 16);
        assert_eq!(open(&key, &s).unwrap()[..], tlv);
        assert!(open(&[8u8; 32], &s).is_none());
        let mut bad = s.clone();
        bad[3] ^= 1;
        assert!(open(&key, &bad).is_none());
        // Empty TLV still seals to a block.
        assert_eq!(open(&key, &seal(&key, &[])).unwrap().len(), 0);
    }
}
