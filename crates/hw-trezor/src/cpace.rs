//! CPace (draft-irtf-cfrg-cpace, the X25519 instance "CPace255"), as THP's
//! code-entry pairing uses it: the 6-digit code shown on the Trezor is the
//! shared password; the channel's handshake hash binds it to this channel.
//! Elligator 2 (RFC 9380, `map_to_curve_elligator2_curve25519`) turns the
//! hashed code into the generator.
//!
//! Field arithmetic is constant-time (`crypto-bigint`); the scalar
//! multiplications are X25519 (`x25519-dalek`).

use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::{Encoding, U256, impl_modulus};
use sha2::{Digest, Sha256, Sha512};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

impl_modulus!(
    P25519,
    U256,
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
);

type Fe = ConstMontyForm<P25519, { U256::LIMBS }>;

const DSI: &[u8] = b"CPace255";
const SHA512_BLOCK: usize = 128;

fn fe(n: u64) -> Fe {
    Fe::new(&U256::from_u64(n))
}

/// `decodeUCoordinate` (RFC 7748): little-endian, top bit cleared.
fn decode(u: &[u8; 32]) -> Fe {
    let mut b = *u;
    b[31] &= 0x7f;
    Fe::new(&U256::from_le_bytes(b))
}

fn encode(x: &Fe) -> [u8; 32] {
    x.retrieve().to_le_bytes()
}

/// Elligator 2 onto Curve25519 (the u-coordinate), RFC 9380 appendix G.2.1.
pub fn elligator2(r: &[u8; 32]) -> [u8; 32] {
    // sqrt(-1) and (p - 5) / 8.
    let c3 = Fe::new(&U256::from_be_hex(
        "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0",
    ));
    let c4 = U256::from_be_hex("0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd");
    let j = fe(486662);

    let u = decode(r);
    let tv1 = u.square().double();
    let xd = tv1 + Fe::ONE;
    let x1n = -j;
    let tv2 = xd.square();
    let gxd = tv2 * xd;
    let mut gx1 = j * tv1;
    gx1 *= x1n;
    gx1 += tv2;
    gx1 *= x1n;
    let mut tv3 = gxd.square();
    let mut tv2 = tv3.square();
    tv3 *= gxd;
    tv3 *= gx1;
    tv2 *= tv3;
    let mut y11 = tv2.pow(&c4);
    y11 *= tv3;
    let y12 = y11 * c3;
    let tv2 = y11.square() * gxd;
    let e1 = tv2.ct_eq(&gx1);
    let y1 = Fe::conditional_select(&y12, &y11, e1);
    let x2n = x1n * tv1;
    let tv2 = y1.square() * gxd;
    let e3 = tv2.ct_eq(&gx1);
    let xn = Fe::conditional_select(&x2n, &x1n, e3);
    let x = xn * xd.pow(&P25519::MODULUS.as_ref().wrapping_sub(&U256::from_u8(2)));
    encode(&x)
}

fn leb128(n: usize) -> u8 {
    // Every field here is shorter than 128 bytes.
    assert!(n < 0x80, "CPace field too long");
    n as u8
}

fn lv(out: &mut Vec<u8>, data: &[u8]) {
    out.push(leb128(data.len()));
    out.extend_from_slice(data);
}

/// The generator for password `prs` on channel `ci` (no session id).
fn generator(prs: &[u8], ci: &[u8]) -> [u8; 32] {
    let mut s = Zeroizing::new(Vec::with_capacity(SHA512_BLOCK + 2 * 34));
    lv(&mut s, DSI);
    lv(&mut s, prs);
    let zpad = SHA512_BLOCK.saturating_sub(DSI.len() + 1 + prs.len() + 1 + 1);
    lv(&mut s, &vec![0u8; zpad]);
    lv(&mut s, ci);
    lv(&mut s, &[]);
    let h: Zeroizing<[u8; 64]> = Zeroizing::new(Sha512::digest(&s[..]).into());
    let mut r = Zeroizing::new([0u8; 32]);
    r.copy_from_slice(&h[..32]);
    elligator2(&r)
}

/// The host's side of CPace: its public key, to send, and the shared
/// secret. `None` if the Trezor's key is of low order (the secret would
/// be all zeros, known to anyone).
pub fn cpace(
    prs: &[u8],
    ci: &[u8],
    trezor_public: &[u8; 32],
    private: &[u8; 32],
) -> Option<([u8; 32], Zeroizing<[u8; 32]>)> {
    let g = generator(prs, ci);
    let public = x25519_dalek::x25519(*private, g);
    let shared = Zeroizing::new(x25519_dalek::x25519(*private, *trezor_public));
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return None;
    }
    Some((public, shared))
}

/// What the host sends to prove it knows the code: SHA-256 of the secret.
pub fn tag(shared: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(shared).into()
}

/// The code the Trezor showed, worked out from what it sent after the
/// exchange, so the host can check both agree:
/// SHA-256(method 2 ‖ handshake hash ‖ secret ‖ challenge) mod 10⁶.
pub fn code(handshake_hash: &[u8], secret: &[u8], challenge: &[u8]) -> u32 {
    let h = Sha256::new()
        .chain_update([crate::proto::PAIRING_CODE_ENTRY as u8])
        .chain_update(handshake_hash)
        .chain_update(secret)
        .chain_update(challenge)
        .finalize();
    // The 256-bit number mod 10⁶, a byte at a time.
    h.iter()
        .fold(0u64, |acc, &b| (acc * 256 + u64::from(b)) % 1_000_000) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    #[test]
    fn elligator2_vectors() {
        // https://elligator.org/vectors/curve25519_direct.vec (also in
        // trezor-firmware's core/tests/test_trezor.crypto.elligator2.py).
        let vectors = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "66665895c5bc6e44ba8d65fd9307092e3244bf2c18877832bd568cb3a2d38a12",
                "04d44290d13100b2c25290c9343d70c12ed4813487a07ac1176daa5925e7975e",
            ),
            (
                "673a505e107189ee54ca93310ac42e4545e9e59050aaac6f8b5f64295c8ec02f",
                "242ae39ef158ed60f20b89396d7d7eef5374aba15dc312a6aea6d1e57cacf85e",
            ),
            (
                "990b30e04e1c3620b4162b91a33429bddb9f1b70f1da6e5f76385ed3f98ab131",
                "998e98021eb4ee653effaa992f3fae4b834de777a953271baaa1fa3fef6b776e",
            ),
            (
                "341a60725b482dd0de2e25a585b208433044bc0a1ba762442df3a0e888ca063c",
                "683a71d7fca4fc6ad3d4690108be808c2e50a5af3174486741d0a83af52aeb01",
            ),
            (
                "922688fa428d42bc1fa8806998fbc5959ae801817e85a42a45e8ec25a0d7541a",
                "696f341266c64bcfa7afa834f8c34b2730be11c932e08474d1a22f26ed82410b",
            ),
            (
                "0d3b0eb88b74ed13d5f6a130e03c4ad607817057dc227152827c0506a538bb3a",
                "0b00df174d9fb0b6ee584d2cf05613130bad18875268c38b377e86dfefef177f",
            ),
            (
                "01a3ea5658f4e00622eeacf724e0bd82068992fae66ed2b04a8599be16662e35",
                "7ae4c58bc647b5646c9f5ae4c2554ccbf7c6e428e7b242a574a5a9c293c21f7e",
            ),
            (
                "1d991dff82a84afe97874c0f03a60a56616a15212fbe10d6c099aa3afcfabe35",
                "f81f235696f81df90ac2fc861ceee517bff611a394b5be5faaee45584642fb0a",
            ),
            (
                "185435d2b005a3b63f3187e64a1ef3582533e1958d30e4e4747b4d1d3376c728",
                "f938b1b320abb0635930bd5d7ced45ae97fa8b5f71cc21d87b4c60905c125d34",
            ),
        ];
        for (input, output) in vectors {
            assert_eq!(elligator2(&h32(input)), h32(output), "input {input}");
        }
    }

    #[test]
    fn both_sides_agree() {
        let ci = [7u8; 32];
        let code = b"123456";
        let g = generator(code, &ci);
        let trezor_private = [9u8; 32];
        let trezor_public = x25519_dalek::x25519(trezor_private, g);
        let (host_public, host_shared) = cpace(code, &ci, &trezor_public, &[5u8; 32]).unwrap();
        let trezor_shared = x25519_dalek::x25519(trezor_private, host_public);
        assert_eq!(*host_shared, trezor_shared);
        // With a wrong code the host's public key is off, so the Trezor
        // works out another secret (and the host's tag does not fit).
        let (wrong_public, wrong_shared) =
            cpace(b"123457", &ci, &trezor_public, &[5u8; 32]).unwrap();
        assert_ne!(
            x25519_dalek::x25519(trezor_private, wrong_public),
            *wrong_shared
        );
    }

    #[test]
    fn refuses_low_order_keys() {
        assert!(cpace(b"123456", &[0; 32], &[0; 32], &[5; 32]).is_none());
    }

    #[test]
    fn generator_string_layout() {
        // lv(DSI) lv(prs) lv(zpad) lv(ci) lv(""), padded to one SHA-512
        // block before the channel id (as trezorlib's _generator_string).
        let prs = b"123456";
        let zpad = SHA512_BLOCK - (DSI.len() + 1 + prs.len() + 1 + 1);
        assert_eq!(zpad, 111);
        assert_eq!(1 + DSI.len() + 1 + prs.len() + 1 + zpad, SHA512_BLOCK);
    }

    #[test]
    fn code_is_six_digits() {
        let c = code(&[1; 32], &[2; 32], &[3; 32]);
        assert!(c < 1_000_000);
        assert_ne!(c, code(&[1; 32], &[2; 32], &[4; 32]));
    }
}
