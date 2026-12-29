//! A Coldcard in memory, written from the firmware's source, for what the
//! real firmware in its simulator (`make coldcard-sim`) does not do:
//! replies changed on their way, a device that lies, someone in between.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bitcoin::Psbt;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use gallium_hw::Error;

use crate::link::{BLOCK, REPORT, Stream, Wire, session_key};
use crate::{MAX_KEYS, MAX_PATH, MAX_PSBT, Port, message_problem};

/// Changes a reply before it is encrypted: (command, reply).
type Tamper = Box<dyn FnMut(&[u8; 4], &mut Vec<u8>) + Send>;
/// Changes a report as it is on the cable; emptied, it is lost.
type OnAir = Box<dyn FnMut(&mut Vec<u8>) + Send>;

/// A multisig it keeps.
pub struct Kept {
    pub name: String,
    threshold: u32,
    keys: Vec<(Fingerprint, DerivationPath)>,
}

enum Asked {
    Psbt(Vec<u8>),
    Message { path: DerivationPath, text: Vec<u8> },
    Keep(Kept),
    Address,
}

pub struct Mock {
    pub master: Option<Xpriv>,
    /// "BTC", "XTN" or "XRT".
    pub chain: &'static str,
    pub kept: Vec<Kept>,
    /// The key the user presses: yes, or no.
    pub approves: bool,
    /// Bound to a session of another program.
    pub bound: bool,
    /// The key it proves who it is with, if not the wallet's.
    pub impostor: Option<SecretKey>,
    pub tamper: Option<Tamper>,
    pub air: Option<OnAir>,
    /// The commands understood.
    pub taken: Vec<[u8; 4]>,
    message: Vec<u8>,
    out: VecDeque<Vec<u8>>,
    session: Option<([u8; 32], Stream, Stream)>,
    upload: Vec<u8>,
    result: Vec<u8>,
    asked: Option<Asked>,
}

type Answer = Result<Vec<u8>, String>;

fn number(b: &[u8], at: usize) -> Result<u32, String> {
    let n = b.get(at..).and_then(|b| b.first_chunk::<4>());
    Ok(u32::from_le_bytes(*n.ok_or("badlen")?))
}

fn path(b: &[u8]) -> Result<DerivationPath, String> {
    let s = std::str::from_utf8(b).map_err(|_| "path")?;
    let p: DerivationPath = s.parse().map_err(|_| "path")?;
    if p.len() > MAX_PATH {
        return Err("too deep".into());
    }
    Ok(p)
}

impl Mock {
    pub fn new(master: Xpriv) -> Mock {
        Mock {
            master: Some(master),
            chain: match master.network {
                bitcoin::NetworkKind::Main => "BTC",
                bitcoin::NetworkKind::Test => "XTN",
            },
            kept: Vec::new(),
            approves: true,
            bound: false,
            impostor: None,
            tamper: None,
            air: None,
            taken: Vec::new(),
            message: Vec::new(),
            out: VecDeque::new(),
            session: None,
            upload: Vec::new(),
            result: Vec::new(),
            asked: None,
        }
    }

    fn at(&self, p: &DerivationPath) -> Result<Xpriv, String> {
        let m = self.master.ok_or("no seed")?;
        m.derive_priv(&Secp256k1::new(), p)
            .map_err(|e| e.to_string())
    }

    fn fingerprint(&self) -> [u8; 4] {
        self.master
            .map_or([0; 4], |m| m.fingerprint(&Secp256k1::new()).to_bytes())
    }

    fn agree(&mut self, args: &[u8]) -> Answer {
        if self.bound {
            return Ok(b"framcrypto already set up".to_vec());
        }
        if args.len() != 68 || number(args, 0)? != 1 {
            return Ok(b"frambad ncry version".to_vec());
        }
        let secp = Secp256k1::new();
        let theirs = PublicKey::from_slice(&[&[4], &args[4..]].concat()).map_err(|_| "key")?;
        let own = SecretKey::from_slice(&[0x55; 32]).expect("a key");
        let key = *session_key(&own, &theirs);
        self.session = Some((key, Stream::new(&key), Stream::new(&key)));
        let xpub = self
            .master
            .map_or(String::new(), |m| Xpub::from_priv(&secp, &m).to_string());
        Ok([
            &b"mypb"[..],
            &PublicKey::from_secret_key(&secp, &own).serialize_uncompressed()[1..],
            &self.fingerprint(),
            &(xpub.len() as u32).to_le_bytes(),
            xpub.as_bytes(),
        ]
        .concat())
    }

    /// `enrl`'s text file.
    fn keep(&self) -> Result<Kept, String> {
        let text = std::str::from_utf8(&self.upload).map_err(|_| "text")?;
        if !(101..=4000).contains(&text.len()) {
            return Err("badlen".into());
        }
        let mut kept = Kept {
            name: String::new(),
            threshold: 0,
            keys: Vec::new(),
        };
        let (mut at, mut mine) = (None, 0);
        for line in text.lines() {
            let (label, value) = line.split_once(": ").ok_or("line")?;
            match label {
                "Name" => kept.name = value.into(),
                "Policy" => {
                    let m = value.split(' ').next().ok_or("policy")?;
                    kept.threshold = m.parse().map_err(|_| "policy")?;
                }
                "Format" => assert!(["p2wsh", "p2sh-p2wsh"].contains(&value)),
                "Derivation" => at = Some(path(value.as_bytes())?),
                fp => {
                    let fp: Fingerprint = fp.parse().map_err(|_| "xfp")?;
                    let x: Xpub = value.parse().map_err(|_| "unable to parse xpub")?;
                    let p = at.clone().ok_or("empty deriv")?;
                    if usize::from(x.depth) != p.len() {
                        return Err("xpub depth".into());
                    }
                    if fp.to_bytes() == self.fingerprint() {
                        mine += 1;
                        let own = Xpub::from_priv(&Secp256k1::new(), &self.at(&p)?);
                        if own.public_key != x.public_key {
                            return Err("wrong pubkey".into());
                        }
                    }
                    if kept.keys.iter().any(|k| k.0 == fp) {
                        return Err("dup XFP".into());
                    }
                    kept.keys.push((fp, p));
                }
            }
        }
        if mine != 1 {
            return Err("my key not included".into());
        }
        if !(1..=20).contains(&kept.name.len()) {
            return Err("name must be ascii, 1..20 long".into());
        }
        if kept.keys.len() > MAX_KEYS {
            return Err("M/N range".into());
        }
        Ok(kept)
    }

    fn knows(&self, keys: &[(Fingerprint, DerivationPath)]) -> bool {
        self.kept.iter().any(|k| {
            k.keys.len() == keys.len()
                && keys.iter().all(|(fp, p)| {
                    k.keys
                        .iter()
                        .any(|(f, base)| f == fp && p.as_ref().starts_with(base.as_ref()))
                })
        })
    }

    fn signed(&self, psbt: &[u8]) -> Result<Vec<u8>, String> {
        let mut p = Psbt::deserialize(psbt).map_err(|_| "PSBT parse failed")?;
        for i in &p.inputs {
            let keys: Vec<_> = i.bip32_derivation.values().cloned().collect();
            if i.witness_script.is_some() && !self.knows(&keys) {
                return Err("Unknown multisig wallet".into());
            }
        }
        let spent = p
            .iter_funding_utxos()
            .try_fold(0u64, |sum, o| o.ok()?.value.to_sat().checked_add(sum));
        let spent = spent.ok_or("Missing own UTXO(s)")?;
        let paid: u64 = p.unsigned_tx.output.iter().map(|o| o.value.to_sat()).sum();
        let fee = spent.checked_sub(paid).ok_or("Outputs worth more")?;
        if fee * 10 > paid {
            return Err("Network fee bigger than 10% of total amount".into());
        }
        let mut s = gallium_core::secrets::Secrets::empty();
        s.master = self.master.map(Box::new);
        let net = match self.chain {
            "BTC" => bitcoin::Network::Bitcoin,
            _ => bitcoin::Network::Testnet,
        };
        gallium_core::device::sign(&mut p, &s, net).map_err(|e| e.to_string())?;
        Ok(p.serialize())
    }

    /// A `stok` or `smok`: what the user answered.
    fn answered(&mut self) -> Answer {
        let Some(asked) = self.asked.take() else {
            return Err("No active request".into());
        };
        if !self.approves && !matches!(asked, Asked::Address) {
            return Ok(b"refu".to_vec());
        }
        match asked {
            Asked::Psbt(p) => {
                self.result = self.signed(&p)?;
                let len = (self.result.len() as u32).to_le_bytes();
                let sha = sha256::Hash::hash(&self.result).to_byte_array();
                Ok([&b"strx"[..], &len, &sha].concat())
            }
            Asked::Message { path, text } => {
                let key = self.at(&path)?.private_key;
                let text = String::from_utf8(text).map_err(|_| "text")?;
                let digest = bitcoin::sign_message::signed_msg_hash(&text).to_byte_array();
                let sig = Secp256k1::new()
                    .sign_ecdsa_recoverable(&Message::from_digest(digest), &key)
                    .serialize_compact();
                let head = [39 + sig.0.to_i32() as u8];
                let address = b"an address";
                let len = (address.len() as u32).to_le_bytes();
                Ok([&b"smrx"[..], &len, address, &head, &sig.1].concat())
            }
            Asked::Keep(k) => {
                if self.kept.iter().all(|o| o.name != k.name) {
                    self.kept.push(k);
                }
                Err("No active request".into())
            }
            Asked::Address => Err("No active request".into()),
        }
    }

    fn handle(&mut self, command: &[u8; 4], args: &[u8], sealed: bool) -> Answer {
        let must = || sealed.then_some(()).ok_or("must encrypt".to_string());
        let okay = Ok(b"okay".to_vec());
        match command {
            b"ncry" => self.agree(args),
            b"blkc" => Ok([b"asci", self.chain.as_bytes()].concat()),
            b"xpub" => {
                must()?;
                let k = Xpub::from_priv(&Secp256k1::new(), &self.at(&path(args)?)?);
                Ok([b"asci", k.to_string().as_bytes()].concat())
            }
            b"mitm" => {
                must()?;
                let (key, ..) = self.session.as_ref().ok_or("no key")?;
                let master = self.master.ok_or("no seed")?.private_key;
                let sig = Secp256k1::new().sign_ecdsa_recoverable(
                    &Message::from_digest(*key),
                    &self.impostor.unwrap_or(master),
                );
                let (id, rs) = sig.serialize_compact();
                Ok([&b"biny"[..], &[31 + id.to_i32() as u8], &rs].concat())
            }
            b"upld" => {
                let (offset, total) = (number(args, 0)? as usize, number(args, 4)? as usize);
                let data = &args[8..];
                if offset == 0 {
                    self.upload.clear();
                }
                if offset != self.upload.len() || offset + data.len() > total || total > MAX_PSBT {
                    return Err("offset".into());
                }
                self.upload.extend_from_slice(data);
                Ok([&b"int1"[..], &(offset as u32).to_le_bytes()].concat())
            }
            b"stxn" | b"enrl" => {
                let sha = sha256::Hash::hash(&self.upload).to_byte_array();
                if number(args, 0)? as usize != self.upload.len() || !args.ends_with(&sha) {
                    return Err("Checksum".into());
                }
                self.asked = Some(match command {
                    b"stxn" => Asked::Psbt(self.upload.clone()),
                    _ => Asked::Keep(self.keep()?),
                });
                okay
            }
            b"stok" | b"smok" => self.answered(),
            b"dwld" => {
                must()?;
                let (from, len) = (number(args, 0)? as usize, number(args, 4)? as usize);
                let part = self.result.get(from..from + len.min(BLOCK));
                Ok([&b"biny"[..], part.ok_or("not allowed: out of bounds")?].concat())
            }
            b"msck" => {
                let known = self.kept.iter().any(|k| {
                    let xor = k
                        .keys
                        .iter()
                        .fold(0, |x, k| x ^ u32::from_le_bytes(k.0.to_bytes()));
                    [k.threshold, k.keys.len() as u32, xor]
                        .map(u32::to_le_bytes)
                        .concat()
                        == args
                });
                Ok([&b"int1"[..], &u32::from(known).to_le_bytes()].concat())
            }
            b"show" => {
                let key = self.at(&path(&args[4..])?)?.to_keypair(&Secp256k1::new());
                let key = bitcoin::CompressedPublicKey(key.public_key());
                let net = match self.chain {
                    "BTC" => bitcoin::Network::Bitcoin,
                    _ => bitcoin::Network::Testnet,
                };
                let a = match number(args, 0)? {
                    0x01 => bitcoin::Address::p2pkh(key, net),
                    0x07 => bitcoin::Address::p2wpkh(&key, net),
                    0x13 => bitcoin::Address::p2shwpkh(&key, net),
                    _ => return Err("Unknown/unsupported addr format".into()),
                };
                self.asked = Some(Asked::Address);
                Ok([b"asci", a.to_string().as_bytes()].concat())
            }
            b"p2sh" => self.multisig_address(args),
            b"smsg" => {
                let len = number(args, 4)? as usize;
                let (p, text) = args[12..].split_at_checked(len).ok_or("badlen")?;
                if message_problem(text).is_some() {
                    return Err("msg".into());
                }
                self.asked = Some(Asked::Message {
                    path: path(p)?,
                    text: text.to_vec(),
                });
                okay
            }
            _ => Err("Unknown cmd".into()),
        }
    }

    fn multisig_address(&mut self, args: &[u8]) -> Answer {
        let len = usize::from(u16::from_le_bytes([args[6], args[7]]));
        let (script, mut rest) = args[8..].split_at_checked(len).ok_or("badlen")?;
        let script = bitcoin::Script::from_bytes(script);
        let mut keys = Vec::new();
        while let Some((&n, more)) = rest.split_first() {
            let (this, more) = more.split_at_checked(4 * usize::from(n)).ok_or("badlen")?;
            let (fp, p) = this.split_first_chunk::<4>().ok_or("badlen")?;
            let steps: Vec<ChildNumber> = p
                .chunks(4)
                .map(|c| Ok(number(c, 0)?.into()))
                .collect::<Result<_, String>>()?;
            keys.push((Fingerprint::from(*fp), DerivationPath::from(steps)));
            rest = more;
        }
        if !self.knows(&keys) {
            return Err("Multisig wallet with those fingerprints not found".into());
        }
        // Its own key where the script has the one named for it.
        let own = keys
            .iter()
            .position(|k| k.0.to_bytes() == self.fingerprint());
        let own = own.ok_or("my key")?;
        let key = self.at(&keys[own].1)?.to_keypair(&Secp256k1::new());
        let (_, all) = gallium_core::multisig::parse_script(script).ok_or("script")?;
        if all.get(own).map(|k| k.inner) != Some(key.public_key()) {
            return Err("pk wrong".into());
        }
        let wsh = script.to_p2wsh();
        let spk = match number(args, 0)? {
            0x0e => wsh,
            0x1a => wsh.to_p2sh(),
            _ => return Err("Unknown/unsupported addr format".into()),
        };
        let net = match self.chain {
            "BTC" => bitcoin::Network::Bitcoin,
            _ => bitcoin::Network::Testnet,
        };
        let a = bitcoin::Address::from_script(&spk, net).map_err(|e| e.to_string())?;
        self.asked = Some(Asked::Address);
        Ok([b"asci", a.to_string().as_bytes()].concat())
    }

    fn report(&mut self, report: &[u8; REPORT]) {
        let len = usize::from(report[0] & 0x3f);
        if len == 0 {
            self.message.clear();
            return;
        }
        self.message.extend_from_slice(&report[1..=len]);
        if report[0] & 0x80 == 0 {
            return;
        }
        let mut message = std::mem::take(&mut self.message);
        let sealed = report[0] & 0x40 != 0;
        if sealed && let Some((_, back, _)) = &mut self.session {
            back.apply(&mut message);
        }
        let Some((command, args)) = message.split_first_chunk::<4>() else {
            return;
        };
        self.taken.push(*command);
        let mut reply = match self.handle(command, args, sealed) {
            Ok(r) => r,
            Err(why) => [b"err_", why.as_bytes()].concat(),
        };
        if let Some(t) = &mut self.tamper {
            t(command, &mut reply);
        }
        if sealed && let Some((.., out)) = &mut self.session {
            out.apply(&mut reply);
        }
        let mut parts = reply.chunks(REPORT - 1).peekable();
        while let Some(part) = parts.next() {
            let mut r = vec![0u8; REPORT];
            r[0] = part.len() as u8;
            if parts.peek().is_none() {
                r[0] |= 0x80 | if sealed { 0x40 } else { 0 };
            }
            r[1..=part.len()].copy_from_slice(part);
            if let Some(a) = &mut self.air {
                a(&mut r);
            }
            self.out.push_back(r);
        }
    }
}

/// The cable it is on.
#[derive(Clone)]
pub struct Cable(Arc<Mutex<Mock>>);

impl Cable {
    pub fn new(m: Mock) -> Cable {
        Cable(Arc::new(Mutex::new(m)))
    }

    pub fn device(&self) -> MutexGuard<'_, Mock> {
        self.0.lock().expect("the mock")
    }
}

impl Wire for Cable {
    fn send(&mut self, report: &[u8; REPORT]) -> Result<(), Error> {
        self.device().report(report);
        Ok(())
    }

    /// Never waits: what is not there now never comes.
    fn receive(&mut self, wait: Duration) -> Result<Vec<u8>, Error> {
        match self.device().out.pop_front() {
            Some(r) if !r.is_empty() => Ok(r),
            // The driver waits only this long when it needs none.
            _ if wait < Duration::from_millis(100) => Ok(Vec::new()),
            _ => Err(Error::Device("unplugged".into())),
        }
    }
}

impl Port for Cable {
    fn present(&self) -> bool {
        true
    }

    fn open(&self) -> Result<Option<Box<dyn Wire>>, Error> {
        Ok(Some(Box::new(self.clone())))
    }
}
