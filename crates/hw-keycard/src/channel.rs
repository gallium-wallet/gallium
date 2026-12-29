//! The two secure channels: what goes over the air once a card and the
//! signer have agreed on keys.
//!
//! The first (applets 3.x) is AES-256-CBC with a CBC-MAC that is the next
//! message's IV; the second (applets 4.x) is AES-128-CCM with a counter.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256, sha512};
use bitcoin::secp256k1::ecdh::shared_secret_point;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use gallium_nfc::{Reply, apdu};
use zeroize::Zeroizing;

use crate::card::Error;

const BLOCK: usize = 16;
type Block = [u8; BLOCK];

/// The class byte of the applet's commands.
pub const CLA: u8 = 0x80;
/// Carries a whole command of the second channel.
const INS_SECURED: u8 = 0x18;
/// Names the second channel in its key derivation and its signature.
pub const LABEL: &[u8] = b"sc_v2_ccm";
/// The authentication tag of the second channel.
const TAG: usize = 8;
const NONCE: usize = 13;

pub fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *bytes).map_err(|_| Error::NoRandomness)?;
    Ok(bytes)
}

/// A key made for one session only.
pub struct Ephemeral(Zeroizing<[u8; 32]>);

impl Ephemeral {
    pub fn new() -> Result<Ephemeral, Error> {
        loop {
            let bytes = random()?;
            // All but about one in 2^128 are keys.
            if SecretKey::from_slice(&*bytes).is_ok() {
                return Ok(Ephemeral(bytes));
            }
        }
    }

    fn with<T>(&self, f: impl FnOnce(&SecretKey) -> T) -> T {
        let mut sk = SecretKey::from_slice(&*self.0).expect("checked when made");
        let out = f(&sk);
        sk.non_secure_erase();
        out
    }

    /// What the card is sent.
    pub fn public(&self) -> [u8; 65] {
        self.with(|sk| PublicKey::from_secret_key(&Secp256k1::signing_only(), sk))
            .serialize_uncompressed()
    }

    /// ECDH with the card's key: the shared point's x.
    pub fn agree(&self, card: &PublicKey) -> Zeroizing<[u8; 32]> {
        let point = Zeroizing::new(self.with(|sk| shared_secret_point(card, sk)));
        let mut x = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(&point[..32]);
        x
    }
}

fn xor(block: &mut Block, with: &[u8]) {
    block.iter_mut().zip(with).for_each(|(b, w)| *b ^= w);
}

/// CBC in place; `data` is whole blocks.
fn cbc_encrypt(aes: &Aes256, iv: &Block, data: &mut [u8]) {
    let mut last = *iv;
    for block in data.as_chunks_mut::<BLOCK>().0 {
        xor(block, &last);
        aes.encrypt_block(block.into());
        last = *block;
    }
}

fn cbc_decrypt(aes: &Aes256, iv: &Block, data: &mut [u8]) {
    let mut last = *iv;
    for block in data.as_chunks_mut::<BLOCK>().0 {
        let sealed = *block;
        aes.decrypt_block(block.into());
        xor(block, &last);
        last = sealed;
    }
}

/// CBC-MAC of whole blocks, from a zero IV. Not safe for messages of
/// different lengths by itself: here the first block holds the length.
fn cbc_mac<C: BlockEncrypt<BlockSize = aes::cipher::consts::U16>>(
    aes: &C,
    parts: &[&[u8]],
) -> Block {
    let mut mac = [0u8; BLOCK];
    for part in parts {
        for block in part.chunks(BLOCK) {
            // CCM's last block may be short: zeros after it.
            xor(&mut mac, block);
            aes.encrypt_block((&mut mac).into());
        }
    }
    mac
}

/// What an applet 3 takes its first PIN in: an IV, then `data` with the
/// shared secret itself as the key.
#[cfg(feature = "emulator")]
pub fn seal_once(secret: &[u8; 32], mut data: Vec<u8>) -> Vec<u8> {
    let iv = random::<BLOCK>().expect("random numbers");
    data.push(0x80);
    data.resize(data.len().next_multiple_of(BLOCK), 0);
    cbc_encrypt(&Aes256::new(secret.into()), &iv, &mut data);
    [&iv[..], &data].concat()
}

/// Whether two tags are the same, in a time that does not tell where they
/// differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

fn ccm_nonce(counter: u64) -> [u8; NONCE] {
    let mut nonce = [0u8; NONCE];
    nonce[NONCE - 8..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// CCM's block of `flags`, the nonce and a count of two bytes.
fn ccm_block(flags: u8, nonce: &[u8; NONCE], n: u16) -> Block {
    let mut b = [0u8; BLOCK];
    b[0] = flags;
    b[1..=NONCE].copy_from_slice(nonce);
    b[NONCE + 1..].copy_from_slice(&n.to_be_bytes());
    b
}

/// CCM's key stream over `data`, from its first block on.
fn ccm_stream(aes: &Aes128, nonce: &[u8; NONCE], data: &mut [u8]) {
    for (n, chunk) in (1u16..).zip(data.chunks_mut(BLOCK)) {
        let mut stream = ccm_block(0x01, nonce, n);
        aes.encrypt_block((&mut stream).into());
        chunk.iter_mut().zip(stream).for_each(|(c, s)| *c ^= s);
    }
}

fn ccm_tag(aes: &Aes128, nonce: &[u8; NONCE], plain: &[u8]) -> [u8; TAG] {
    let len = u16::try_from(plain.len()).expect("an APDU's data");
    // A tag of 8 bytes, a length of 2, no associated data.
    let mut mac = cbc_mac(aes, &[&ccm_block(0x19, nonce, len), plain]);
    let mut first = ccm_block(0x01, nonce, 0);
    aes.encrypt_block((&mut first).into());
    xor(&mut mac, &first);
    *mac.first_chunk().expect("16 bytes")
}

/// AES-128-CCM (RFC 3610) in place, the tag after the data.
fn ccm_seal(key: &[u8; 16], nonce: &[u8; NONCE], mut data: Zeroizing<Vec<u8>>) -> Vec<u8> {
    let aes = Aes128::new(key.into());
    let tag = ccm_tag(&aes, nonce, &data);
    ccm_stream(&aes, nonce, &mut data);
    data.extend_from_slice(&tag);
    std::mem::take(&mut *data)
}

fn ccm_open(key: &[u8; 16], nonce: &[u8; NONCE], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    // The card's replies are short APDUs.
    if sealed.len() > 256 {
        return None;
    }
    let (data, tag) = sealed.split_last_chunk::<TAG>()?;
    let aes = Aes128::new(key.into());
    let mut data = Zeroizing::new(data.to_vec());
    ccm_stream(&aes, nonce, &mut data);
    same(&ccm_tag(&aes, nonce, &data), tag).then_some(data)
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut e = HmacEngine::<sha256::Hash>::new(key);
    parts.iter().for_each(|p| e.input(p));
    Zeroizing::new(Hmac::from_engine(e).to_byte_array())
}

/// An open channel: every command and reply goes through it, in turn.
pub enum Channel {
    First {
        encrypt: Zeroizing<[u8; 32]>,
        mac: Zeroizing<[u8; 32]>,
        /// The last message's MAC.
        iv: Block,
    },
    Second {
        to_card: Zeroizing<[u8; 16]>,
        from_card: Zeroizing<[u8; 16]>,
        /// Commands sent; a reply has its command's.
        count: u64,
    },
}

impl Channel {
    /// The first channel's keys: the shared secret, the pairing's key and
    /// the salt the card sent, with the first IV.
    pub fn first(secret: &[u8; 32], pairing: &[u8; 32], salt: &[u8; 32], iv: &Block) -> Channel {
        let mut e = sha512::Hash::engine();
        e.input(secret);
        e.input(pairing);
        e.input(salt);
        let keys = Zeroizing::new(sha512::Hash::from_engine(e).to_byte_array());
        let (mut encrypt, mut mac) = (Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
        encrypt.copy_from_slice(&keys[..32]);
        mac.copy_from_slice(&keys[32..]);
        Channel::First {
            encrypt,
            mac,
            iv: *iv,
        }
    }

    /// The second channel's keys: HKDF-SHA-256 of the shared secret.
    pub fn second(secret: &[u8; 32], salt: &[u8; 32]) -> Channel {
        let keys = hmac(&*hmac(salt, &[secret]), &[LABEL, &[1]]);
        let (mut to_card, mut from_card) = (Zeroizing::new([0; 16]), Zeroizing::new([0; 16]));
        to_card.copy_from_slice(&keys[..16]);
        from_card.copy_from_slice(&keys[16..]);
        Channel::Second {
            to_card,
            from_card,
            count: 0,
        }
    }

    /// The longest data of a command.
    pub fn room(&self) -> usize {
        match self {
            // 255 less the MAC, in whole blocks with a byte of padding.
            Channel::First { .. } => 223,
            // 255 less the tag and the command's own header.
            Channel::Second { .. } => 242,
        }
    }

    /// The command as sent. `data` is at most [`Channel::room`] long.
    pub fn seal(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= self.room(), "our own commands are short");
        match self {
            Channel::First { encrypt, mac, iv } => {
                // Room for the padding too: growing would leave a copy.
                let mut body = Zeroizing::new(Vec::with_capacity(data.len() + BLOCK));
                body.extend_from_slice(data);
                body.push(0x80);
                let whole = body.len().next_multiple_of(BLOCK);
                body.resize(whole, 0);
                cbc_encrypt(&Aes256::new((&**encrypt).into()), iv, &mut body);
                let mut head = [0u8; BLOCK];
                head[..5].copy_from_slice(&[CLA, ins, p1, p2, (body.len() + BLOCK) as u8]);
                *iv = cbc_mac(&Aes256::new((&**mac).into()), &[&head, &body]);
                apdu(CLA, ins, p1, p2, &[&iv[..], &body].concat(), Some(256))
            }
            Channel::Second { to_card, count, .. } => {
                let mut inner = Zeroizing::new(Vec::with_capacity(5 + data.len() + TAG));
                inner.extend_from_slice(&[CLA, ins, p1, p2, data.len() as u8]);
                inner.extend_from_slice(data);
                let sealed = ccm_seal(to_card, &ccm_nonce(*count), inner);
                apdu(CLA, INS_SECURED, 0, 0, &sealed, Some(256))
            }
        }
    }

    /// The reply to the command last sealed; `None` if it is not from the
    /// card the keys were agreed with, or was changed on its way.
    pub fn open(&mut self, reply: &Reply) -> Option<(Zeroizing<Vec<u8>>, u16)> {
        let mut plain = match self {
            Channel::First { encrypt, mac, iv } => {
                let (tag, body) = reply.data.split_first_chunk::<BLOCK>()?;
                let mut head = [0u8; BLOCK];
                head[0] = u8::try_from(reply.data.len()).ok()?;
                if body.is_empty() || body.len() % BLOCK != 0 {
                    return None;
                }
                if !same(&cbc_mac(&Aes256::new((&**mac).into()), &[&head, body]), tag) {
                    return None;
                }
                let mut body = Zeroizing::new(body.to_vec());
                cbc_decrypt(&Aes256::new((&**encrypt).into()), iv, &mut body);
                *iv = *tag;
                let end = body.iter().rposition(|b| *b != 0)?;
                if body[end] != 0x80 {
                    return None;
                }
                body.truncate(end);
                body
            }
            Channel::Second {
                from_card, count, ..
            } => {
                let plain = ccm_open(from_card, &ccm_nonce(*count), &reply.data)?;
                *count += 1;
                plain
            }
        };
        let sw = u16::from_be_bytes(*plain.last_chunk()?);
        let len = plain.len() - 2;
        plain.truncate(len);
        Some((plain, sw))
    }

    /// The card's side of the same channel, for the mock.
    #[cfg(any(test, feature = "mock"))]
    pub fn turned(self) -> Channel {
        match self {
            Channel::Second {
                to_card, from_card, ..
            } => Channel::Second {
                to_card: from_card,
                from_card: to_card,
                count: 0,
            },
            c => c,
        }
    }

    /// What the card does with a command: its instruction, parameters and
    /// data.
    #[cfg(any(test, feature = "mock"))]
    pub fn unseal(&mut self, command: &[u8]) -> Option<([u8; 3], Vec<u8>)> {
        let n = *command.get(4)? as usize;
        let body = command.get(5..5 + n)?;
        match self {
            Channel::First { encrypt, mac, iv } => {
                let (tag, body) = body.split_first_chunk::<BLOCK>()?;
                let mut head = [0u8; BLOCK];
                head[..5].copy_from_slice(&command[..5]);
                if cbc_mac(&Aes256::new((&**mac).into()), &[&head, body]) != *tag {
                    return None;
                }
                let mut plain = body.to_vec();
                cbc_decrypt(&Aes256::new((&**encrypt).into()), iv, &mut plain);
                *iv = *tag;
                plain.truncate(plain.iter().rposition(|b| *b == 0x80)?);
                Some(([command[1], command[2], command[3]], plain))
            }
            Channel::Second {
                from_card, count, ..
            } => {
                let inner = ccm_open(from_card, &ccm_nonce(*count), body)?;
                Some(([inner[1], inner[2], inner[3]], inner[5..].to_vec()))
            }
        }
    }

    /// The card's reply.
    #[cfg(any(test, feature = "mock"))]
    pub fn answer(&mut self, data: &[u8], sw: u16) -> Reply {
        let mut plain = [data, &sw.to_be_bytes()].concat();
        let data = match self {
            Channel::First { encrypt, mac, iv } => {
                plain.push(0x80);
                plain.resize(plain.len().next_multiple_of(BLOCK), 0);
                cbc_encrypt(&Aes256::new((&**encrypt).into()), iv, &mut plain);
                let mut head = [0u8; BLOCK];
                head[0] = (plain.len() + BLOCK) as u8;
                *iv = cbc_mac(&Aes256::new((&**mac).into()), &[&head, &plain]);
                [&iv[..], &plain].concat()
            }
            Channel::Second { to_card, count, .. } => {
                let sealed = ccm_seal(to_card, &ccm_nonce(*count), Zeroizing::new(plain));
                *count += 1;
                sealed
            }
        };
        Reply { data, sw: 0x9000 }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hex::{DisplayHex, FromHex};

    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        Vec::from_hex(s).unwrap()
    }

    /// NIST SP 800-38A, F.2.5 and F.2.6.
    #[test]
    fn cbc_vectors() {
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let aes = Aes256::new(&key.into());
        let iv: Block = std::array::from_fn(|i| i as u8);
        let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let mut data = plain.clone();
        cbc_encrypt(&aes, &iv, &mut data);
        assert_eq!(
            data.to_lower_hex_string(),
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
        );
        // The MAC from a zero IV is the last block of the same.
        let mut folded = plain.clone();
        folded.iter_mut().zip(iv).for_each(|(p, i)| *p ^= i);
        assert_eq!(cbc_mac(&aes, &[&folded]), data[16..]);
        cbc_decrypt(&aes, &iv, &mut data);
        assert_eq!(data, plain);
    }

    /// RFC 3610's packet vectors have associated data, which the card does
    /// not use: this one is from Python's `cryptography` (AESCCM, a tag of
    /// 8 bytes).
    #[test]
    fn ccm_sealed_and_changed() {
        let key: [u8; 16] = std::array::from_fn(|i| 0x40 + i as u8);
        let nonce: [u8; NONCE] = std::array::from_fn(|i| 0x10 + i as u8);
        for n in [0usize, 1, 15, 16, 17, 32, 247] {
            let plain: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let sealed = ccm_seal(&key, &nonce, Zeroizing::new(plain.clone()));
            assert_eq!(sealed.len(), n + TAG);
            assert_eq!(*ccm_open(&key, &nonce, &sealed).unwrap(), plain);
            for at in 0..sealed.len() {
                let mut bad = sealed.clone();
                bad[at] ^= 1;
                assert!(ccm_open(&key, &nonce, &bad).is_none());
            }
            assert!(ccm_open(&key, &[0; NONCE], &sealed).is_none());
        }
        assert!(ccm_open(&key, &nonce, &[0; TAG - 1]).is_none());
        assert!(ccm_open(&key, &nonce, &[0; 257]).is_none());
        let sealed = ccm_seal(&key, &nonce, Zeroizing::new((0x20..0x38).collect()));
        assert_eq!(sealed.to_lower_hex_string(), CCM_VECTOR);
    }

    const CCM_VECTOR: &str = "69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc40af6595ac5a16325";

    /// RFC 5869's first test: its extract and the first block of expand.
    #[test]
    fn hkdf_vector() {
        let prk = hmac(&hex("000102030405060708090a0b0c"), &[&[0x0b; 22]]);
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        assert_eq!(
            hmac(&*prk, &[&info, &[1]]).to_lower_hex_string(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    /// Both sides of both channels, over several commands; anything
    /// changed is refused.
    #[test]
    fn channels() {
        let pair = |second: bool| {
            let make = || match second {
                true => Channel::second(&[1; 32], &[2; 32]),
                false => Channel::first(&[1; 32], &[3; 32], &[2; 32], &[4; 16]),
            };
            (make(), make().turned())
        };
        for second in [false, true] {
            let (mut us, mut card) = pair(second);
            for n in [0, 1, 15, 16, us.room()] {
                let command = us.seal(0xC0, 1, 2, &vec![7; n]);
                assert!(command.len() <= 5 + 255 + 1, "a short APDU");
                assert_eq!(card.unseal(&command), Some(([0xC0, 1, 2], vec![7; n])));
                let reply = card.answer(&vec![9; n.min(200)], 0x63C2);
                let (data, sw) = us.open(&reply).unwrap();
                assert_eq!((data.len(), sw), (n.min(200), 0x63C2));
                // The first channel's MAC does not cover the message before:
                // the same reply again only comes out garbled.
                let again = us.open(&reply);
                assert!(if second {
                    again.is_none()
                } else {
                    again != Some((vec![9; n.min(200)].into(), 0x63C2))
                });
                // The channel is over, as `Card::send` treats it.
                (us, card) = pair(second);
            }
            for at in 0..34 {
                let (mut us, mut card) = pair(second);
                card.unseal(&us.seal(1, 0, 0, &[])).unwrap();
                let mut reply = card.answer(&[5; 24], 0x9000);
                reply.data[at] ^= 0x80;
                assert!(us.open(&reply).is_none());
            }
            let (mut us, _) = pair(second);
            for data in [vec![], vec![0; 15], vec![0; 16], vec![0; 33], vec![0; 300]] {
                assert!(us.open(&Reply { data, sw: 0x9000 }).is_none());
            }
        }
    }

    /// ECDH's secret is the shared point's x: here of 1 * G.
    #[test]
    fn agreement() {
        let mut one = Zeroizing::new([0; 32]);
        one[31] = 1;
        let one = Ephemeral(one);
        let g = PublicKey::from_slice(&one.public()).unwrap();
        assert_eq!(
            one.agree(&g).to_lower_hex_string(),
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        let (a, b) = (Ephemeral::new().unwrap(), Ephemeral::new().unwrap());
        let key = |e: &Ephemeral| PublicKey::from_slice(&e.public()).unwrap();
        assert_eq!(a.agree(&key(&b)), b.agree(&key(&a)));
    }
}
