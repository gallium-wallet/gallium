//! A Tangem card in memory, for tests: the card's side of what
//! [`crate::card`] sends, written from the same reading of Tangem's SDK.
//! It checks the plumbing (paging, sessions, codes, delays), not that the
//! SDK was read right: only a real card does that.

use bitcoin::Network;
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey, ecdh};
use gallium_nfc::{Error, Link, Reply};

use crate::card::{AID, access_code_hash};
use crate::crypto;
use crate::tlv::{Items, put};

pub struct Mock {
    pub id: Vec<u8>,
    pub firmware: String,
    pub settings: u32,
    pub code: [u8; 32],
    pub passcode: [u8; 32],
    /// 0 none, 1 Fast or 2 Strong: the least the card takes.
    pub needs: u8,
    /// `NeedPause` answers before each `Sign`.
    pub pauses: u32,
    pub room: u8,
    /// Most steps of a path taken; deeper ones answer 6A88.
    pub deepest: usize,
    /// Wallets by index (secp256k1 master keys).
    pub wallets: Vec<(u8, Xpriv)>,
    /// Wallets listed per reply.
    pub page: usize,
    card_key: SecretKey,
    session: Option<(u8, [u8; 32])>,
    paused: u32,
    pub log: Vec<u8>,
}

impl Mock {
    pub fn new() -> Mock {
        let x = |s: u8| Xpriv::new_master(Network::Bitcoin, &[s; 32]).unwrap();
        Mock {
            id: vec![0xCB, 0, 0, 0, 0, 0, 0, 0x01],
            firmware: "6.33r".into(),
            settings: crate::card::ALLOW_HD_WALLETS,
            code: access_code_hash("000000"),
            passcode: access_code_hash("000"),
            needs: 0,
            pauses: 0,
            room: 20,
            // As the author's card (6.33r).
            deepest: 5,
            wallets: vec![(0, x(1)), (3, x(2))],
            page: 1,
            card_key: SecretKey::from_slice(&[9; 32]).unwrap(),
            session: None,
            paused: 0,
            log: Vec::new(),
        }
    }

    /// A new card with this one's codes.
    pub fn clone_codes(&self) -> Mock {
        Mock {
            code: self.code,
            passcode: self.passcode,
            ..Mock::new()
        }
    }

    pub fn issuer_key(&self) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[8; 32]).unwrap())
    }

    pub fn card_key(&self) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &self.card_key)
    }

    pub fn master(&self, index: u8) -> Xpriv {
        self.wallets.iter().find(|w| w.0 == index).unwrap().1
    }

    fn sw(sw: u16) -> Result<Reply, Error> {
        Ok(Reply {
            data: Vec::new(),
            sw,
        })
    }

    fn handle(&mut self, ins: u8, p2: u8, t: &Items) -> Result<Vec<u8>, u16> {
        let secp = Secp256k1::new();
        let pin_ok = |tag: u8, want: &[u8; 32], default: &str| match t.get(tag) {
            Some(p) => p == want,
            None => *want == access_code_hash(default),
        };
        let first_read = ins == 0xF2 && t.get(0x23) == Some(&[1][..]);
        if ins != 0xFF && !first_read {
            // Every command after `READ` names the card.
            if t.get(0x01) != Some(&self.id[..]) {
                return Err(0x6A86);
            }
        }
        // From 4.33 `READ` answers with any access code.
        if ins != 0xFF && !first_read && !pin_ok(0x10, &self.code, "000000") {
            // Left out or wrong, as the author's card (6.33r) answers.
            return Err(0x6AF1);
        }
        let mut out = Vec::new();
        match ins {
            0xF2 => match t.get(0x23) {
                Some([1]) => {
                    put(&mut out, 0x01, &self.id);
                    put(&mut out, 0x20, b"TANGEM");
                    put(&mut out, 0x02, &[2]);
                    put(&mut out, 0x80, self.firmware.as_bytes());
                    put(&mut out, 0x03, &self.card_key().serialize_uncompressed());
                    put(&mut out, 0x30, &self.issuer_key().serialize_uncompressed());
                    put(&mut out, 0x0A, &self.settings.to_be_bytes());
                    put(&mut out, 0x83, b"TANGEM AG\0");
                    put(&mut out, 0x66, &[self.room]);
                    if self.code == access_code_hash("000000") {
                        put(&mut out, 0x5A, &[]);
                    }
                    if self.passcode == access_code_hash("000") {
                        put(&mut out, 0x59, &[]);
                    }
                }
                Some([3]) => {
                    let from = t.get(0x65).map_or(0, |i| i[0]);
                    put(&mut out, 0x01, &self.id);
                    for i in from..self.room.min(from + self.page as u8) {
                        put(&mut out, 0x68, &self.wallet(i, &[]));
                    }
                }
                Some([2]) => {
                    let i = t.get(0x65).ok_or(0x6A86u16)?[0];
                    if !self.wallets.iter().any(|w| w.0 == i) {
                        return Err(0x6A88);
                    }
                    let path = path(t.get(0x6A).unwrap_or_default());
                    if path.len() > self.deepest {
                        return Err(0x6A88);
                    }
                    put(&mut out, 0x01, &self.id);
                    put(&mut out, 0x68, &self.wallet(i, &path));
                }
                _ => return Err(0x6A86),
            },
            0xFB => {
                if !pin_ok(0x11, &self.passcode, "000") {
                    return Err(0x6AF2);
                }
                if self.paused < self.pauses {
                    self.paused += 1;
                    return Err(0x9789);
                }
                self.paused = 0;
                let i = t.get(0x65).ok_or(0x6A86u16)?[0];
                let path = path(t.get(0x6A).unwrap_or_default());
                let k = self
                    .master(i)
                    .derive_priv(&secp, &path)
                    .unwrap()
                    .private_key;
                assert_eq!(t.get(0x51), Some(&[32][..]));
                let mut sigs = Vec::new();
                for h in t.get(0x50).unwrap().chunks(32) {
                    let m = Message::from_digest(h.try_into().unwrap());
                    sigs.extend_from_slice(&secp.sign_ecdsa(&m, &k).serialize_compact());
                }
                put(&mut out, 0x01, &self.id);
                put(&mut out, 0x61, &sigs);
            }
            0xF3 => {
                let salt = [5u8; 16];
                let ch = t.get(0x16).unwrap();
                let d = sha256::Hash::hash(&[ch, &salt[..]].concat()).to_byte_array();
                let sig = secp.sign_ecdsa(&Message::from_digest(d), &self.card_key);
                put(&mut out, 0x01, &self.id);
                put(&mut out, 0x17, &salt);
                put(&mut out, 0x04, &sig.serialize_compact());
            }
            0xFF => {
                let a = t.get(0x1A).unwrap();
                let uid = [0x11u8; 16];
                let (b, secret) = if p2 == 1 {
                    let b = [0x22u8; 16];
                    (b.to_vec(), [a, &b[..]].concat())
                } else {
                    let sk = SecretKey::from_slice(&[3; 32]).unwrap();
                    let pa = PublicKey::from_slice(a).unwrap();
                    let pt = ecdh::shared_secret_point(&pa, &sk);
                    (
                        PublicKey::from_secret_key(&secp, &sk)
                            .serialize_uncompressed()
                            .to_vec(),
                        pt[..32].to_vec(),
                    )
                };
                self.session = Some((p2, *crypto::session_key(&secret, &self.code, &uid)));
                put(&mut out, 0x1B, &b);
                put(&mut out, 0x0B, &uid);
            }
            _ => return Err(0x6D00),
        }
        Ok(out)
    }

    fn wallet(&self, i: u8, path: &[ChildNumber]) -> Vec<u8> {
        let mut w = Vec::new();
        match self.wallets.iter().find(|w| w.0 == i) {
            Some((_, x)) => {
                let secp = Secp256k1::new();
                let d = x.derive_priv(&secp, &path.to_vec()).unwrap();
                put(&mut w, 0x02, &[2]);
                put(&mut w, 0x05, b"secp256k1\0");
                put(&mut w, 0x60, &d.private_key.public_key(&secp).serialize());
                put(&mut w, 0x6B, d.chain_code.as_bytes());
            }
            None => put(&mut w, 0x02, &[1]),
        }
        put(&mut w, 0x65, &[i]);
        w
    }
}

fn path(b: &[u8]) -> Vec<ChildNumber> {
    b.chunks(4)
        .map(|c| ChildNumber::from(u32::from_be_bytes(c.try_into().unwrap())))
        .collect()
}

impl Link for Mock {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        let (ins, p1, p2) = (apdu[1], apdu[2], apdu[3]);
        self.log.push(ins);
        if ins == 0xA4 {
            return Self::sw(if apdu[5..] == AID { 0x9000 } else { 0x6A82 });
        }
        let data = if apdu.len() > 4 { &apdu[7..] } else { &[][..] };
        let plain = if p1 != 0 {
            match self.session {
                // A wrong access code makes another session key.
                Some((m, k)) if m == p1 => match crypto::open(&k, data) {
                    Some(p) => p.to_vec(),
                    None => return Self::sw(0x6AF1),
                },
                _ => return Self::sw(0x6982),
            }
        } else if ins != 0xFF && self.needs > 0 {
            return Self::sw(0x6982);
        } else {
            data.to_vec()
        };
        if ins == 0xFF && p2 < self.needs {
            return Self::sw(0x6982);
        }
        let t = Items::read(&plain).unwrap();
        match self.handle(ins, p2, &t) {
            Ok(out) => Ok(Reply {
                data: match (p1, self.session) {
                    (1.., Some((_, k))) => crypto::seal(&k, &out),
                    _ => out,
                },
                sw: 0x9000,
            }),
            Err(0x9789) => {
                let mut d = Vec::new();
                put(&mut d, 0x1C, &[0, 100]);
                Ok(Reply {
                    data: d,
                    sw: 0x9789,
                })
            }
            Err(sw) => Self::sw(sw),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card::{Error as E, Session};
    use bitcoin::bip32::DerivationPath;
    use std::str::FromStr;

    const ACCOUNT: [u32; 3] = [0x8000_0054, 0x8000_0000, 0x8000_0000];

    fn session(m: Mock) -> Session<'static, Mock> {
        Session::open(m).unwrap().unwrap()
    }

    fn whole(m: Mock) -> (Session<'static, Mock>, Xpriv) {
        let master = m.master(3);
        let card = m.card_key();
        let mut s = session(m);
        let c = s.read("000000").unwrap();
        assert_eq!(c.id, "CB00000000000001");
        assert_eq!(c.firmware, "6.33r");
        assert_eq!(c.issuer.as_deref(), Some("TANGEM AG"));
        assert_eq!(c.public_key, Some(card));
        assert!(c.hd());
        s.attest().unwrap();
        let w = s.wallets().unwrap();
        assert_eq!(w.iter().map(|w| w.index).collect::<Vec<_>>(), [0, 3]);
        assert!(w.iter().all(|w| w.secp256k1() && w.chain_code.is_some()));
        let secp = Secp256k1::new();
        assert_eq!(w[1].public_key, Some(master.private_key.public_key(&secp)));
        let (k, cc) = s.derive(3, &ACCOUNT).unwrap();
        let want = master
            .derive_priv(&secp, &DerivationPath::from_str("m/84'/0'/0'").unwrap())
            .unwrap();
        assert_eq!(k, want.private_key.public_key(&secp));
        assert_eq!(cc, *want.chain_code.as_bytes());
        // Twelve digests: two Sign commands, each signature checked.
        let path = [ACCOUNT.as_slice(), &[0, 5]].concat();
        let key = s.derive(3, &path).unwrap().0;
        let digests: Vec<[u8; 32]> = (0..12u8).map(|i| [i; 32]).collect();
        assert_eq!(s.sign(3, &path, &key, &digests).unwrap().len(), 12);
        // Another key than the one it signs with: refused.
        assert_eq!(s.sign(3, &path, &k, &digests[..1]), Err(E::BadSignature));
        (s, master)
    }

    #[test]
    fn in_the_clear() {
        let (s, _) = whole(Mock::new());
        assert_eq!(s.link_log().iter().filter(|i| **i == 0xFF).count(), 0);
    }

    #[test]
    fn fast_and_strong_sessions() {
        let mut m = Mock::new();
        m.needs = 1;
        let (s, _) = whole(m);
        assert_eq!(s.link_log().iter().filter(|i| **i == 0xFF).count(), 1);
        let mut m = Mock::new();
        m.needs = 2;
        m.page = 7;
        let (s, _) = whole(m);
        // Fast refused, then Strong.
        assert_eq!(s.link_log().iter().filter(|i| **i == 0xFF).count(), 2);
    }

    #[test]
    fn codes() {
        let mut m = Mock::new();
        m.code = access_code_hash("123456");
        m.passcode = access_code_hash("4321");
        // In the clear: `READ` answers and says a code is set; the next
        // command refuses the default one.
        let mut s = session(m.clone_codes());
        let c = s.read("000000").unwrap();
        assert_eq!(
            (c.access_code_set, c.passcode_set),
            (Some(true), Some(true))
        );
        assert_eq!(s.wallets(), Err(E::AccessCode));
        // The owner's code goes in a Strong session only.
        s.encrypt();
        s.read("123456").unwrap();
        assert_eq!(s.wallets().unwrap().len(), 2);
        assert_eq!(s.link_log().iter().filter(|i| **i == 0xFF).count(), 1);
        let c = session(Mock::new()).read("000000").unwrap().clone();
        assert_eq!(
            (c.access_code_set, c.passcode_set),
            (Some(false), Some(false))
        );
        // In a session the key binds the code: a wrong one fails at once.
        m.needs = 1;
        let mut s = session(m);
        assert_eq!(s.read("000000").map(|_| ()), Err(E::AccessCode));
        assert_eq!(s.read("654321").map(|_| ()), Err(E::AccessCode));
        s.read("123456").unwrap();
        let (k, _) = s.derive(0, &ACCOUNT).unwrap();
        assert_eq!(s.sign(0, &ACCOUNT, &k, &[[1; 32]]), Err(E::Passcode));
        s.set_passcode("4321");
        assert_eq!(s.sign(0, &ACCOUNT, &k, &[[1; 32]]).unwrap().len(), 1);
    }

    #[test]
    fn delays_sat_out_or_given_up() {
        let mut m = Mock::new();
        m.pauses = 3;
        let mut s = session(m);
        s.read("000000").unwrap();
        let (k, _) = s.derive(0, &[]).unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        s.on_pause(move |left| {
            seen2.lock().unwrap().push(left);
            true
        });
        s.sign(0, &[], &k, &[[1; 32]]).unwrap();
        assert_eq!(*seen.lock().unwrap(), [100, 100, 100]);
        s.on_pause(|_| false);
        assert_eq!(
            s.sign(0, &[], &k, &[[1; 32]]),
            Err(E::Link(gallium_nfc::Error::Cancelled))
        );
    }

    #[test]
    fn refusals() {
        let mut s = session(Mock::new());
        assert!(matches!(s.wallets(), Err(E::Unsupported(_))));
        s.read("000000").unwrap();
        assert_eq!(s.derive(1, &[]), Err(E::WalletNotFound));
        let mut m = Mock::new();
        m.settings = 0;
        let mut s = session(m);
        s.read("000000").unwrap();
        assert!(matches!(s.derive(0, &ACCOUNT), Err(E::Unsupported(_))));
        let mut m = Mock::new();
        m.firmware = "8.59".into();
        assert!(matches!(session(m).read("000000"), Err(E::Unsupported(_))));
        let mut m = Mock::new();
        m.firmware = "3.29".into();
        assert!(matches!(session(m).read("000000"), Err(E::Unsupported(_))));
        // Not a Tangem card.
        struct Other;
        impl Link for Other {
            fn transmit(&mut self, _: &[u8]) -> Result<Reply, Error> {
                Ok(Reply {
                    data: vec![],
                    sw: 0x6A82,
                })
            }
        }
        assert!(Session::open(Other).unwrap().is_none());
    }
}
