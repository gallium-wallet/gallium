//! Tangem Wallet cards and rings on a PC/SC reader, firmware before COS 8,
//! as a hardware wallet (a [`Driver`]): the card protocol ([`card`]) and
//! its session encryption ([`crypto`]), our own code from Tangem's
//! open-source SDK, no vendor library.
//!
//! The card's secp256k1 wallet is a BIP32 master key: the card derives
//! every key (account keys, and the key of each input it signs) and
//! signs digests. It has no screen and signs whatever digest it is given:
//! the signer's own review of the PSBT is all the checking there is. The
//! driver adds that each key it signs with is the one the PSBT names and
//! each signature verifies.
//!
//! Every call is one session: wait for the card, read it, ask its access
//! code on the signer (if its owner set one; sent only in a Strong
//! session), find its Bitcoin wallet, do the work. Cards of one backup
//! set hold the same wallet: any of them will do, as the wallet is known
//! by its master fingerprint.

use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::{Hash, hash160};
use bitcoin::secp256k1::{PublicKey, Secp256k1};
use bitcoin::{Network, NetworkKind, Psbt};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::MultiKey;
use gallium_core::types::ScriptType;
use gallium_hw::{Ask, Driver, Error, Multisig, Prompt, Ui, account_path};
use gallium_nfc::Link;

pub mod card;
pub mod crypto;
pub mod genuine;
#[cfg(test)]
mod mock;
pub mod tlv;

use card::{DEFAULT_ACCESS_CODE, Session, Wallet};

/// Device id of Tangem wallets (`gallium_core::types::DEVICES`).
pub const ID: &str = "tangem";

type Card<'u> = Session<'u, Box<dyn Link>>;

fn err(e: card::Error) -> Error {
    match e {
        card::Error::Link(gallium_nfc::Error::Cancelled) => Error::Cancelled,
        card::Error::Link(gallium_nfc::Error::Removed) => Error::Device(
            "the card was taken off the reader too soon: hold it there until the signer is done, and try again"
                .into(),
        ),
        e => Error::Device(e.to_string()),
    }
}

/// A wallet's master fingerprint: of its key, as BIP32's.
pub fn fingerprint(key: &PublicKey) -> Fingerprint {
    Fingerprint::from(
        <[u8; 4]>::try_from(&hash160::Hash::hash(&key.serialize())[..4]).expect("4 bytes"),
    )
}

/// A path as the card takes it.
fn steps(path: &DerivationPath) -> Result<Vec<u32>, Error> {
    if path.len() > card::MAX_PATH {
        return Err(Error::Device(format!(
            "Tangem cannot sign with a key at {path}"
        )));
    }
    Ok(path.into_iter().map(|c| u32::from(*c)).collect())
}

/// A Tangem card (or ring): a BIP32 wallet on a card, with no screen.
pub struct Tangem {
    /// Cards to hand out instead of waiting on a reader (tests).
    #[cfg(test)]
    fake: std::sync::Mutex<Vec<Box<dyn Link>>>,
}

impl std::fmt::Debug for Tangem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tangem")
    }
}

impl Default for Tangem {
    fn default() -> Self {
        Self::new()
    }
}

/// The card's Bitcoin wallet: on secp256k1, deriving keys.
#[derive(Debug, Clone)]
struct Btc {
    index: u8,
    fp: Fingerprint,
}

impl Tangem {
    pub fn new() -> Tangem {
        Tangem {
            #[cfg(test)]
            fake: Default::default(),
        }
    }

    /// The next card: from a reader, a Tangem card read, others named
    /// and passed over.
    fn find<'u>(&self, ui: &'u dyn Ui) -> Result<Card<'u>, Error> {
        #[cfg(test)]
        if let Some(link) = self.fake.lock().unwrap().pop() {
            let mut s = Session::open(link).map_err(err)?.expect("a Tangem card");
            s.read(DEFAULT_ACCESS_CODE).map_err(err)?;
            return Ok(s);
        }
        let cancelled = || ui.cancelled();
        let mut waiting = |w| {
            ui.prompt(match w {
                gallium_nfc::Waiting::NoService => Prompt::NoReaderService,
                gallium_nfc::Waiting::NoReader => Prompt::NoReader,
                gallium_nfc::Waiting::NoCard => Prompt::Tap,
            })
        };
        let mut pick = |c: gallium_nfc::Card| -> Result<Option<Card<'u>>, gallium_nfc::Error> {
            let link: Box<dyn Link> = Box::new(c);
            let found = match Session::open(link) {
                Ok(Some(mut s)) => match s.read(DEFAULT_ACCESS_CODE) {
                    Ok(_) => return Ok(Some(s)),
                    Err(card::Error::Link(
                        e @ (gallium_nfc::Error::Removed | gallium_nfc::Error::Cancelled),
                    )) => return Err(e),
                    Err(e) => format!("a Tangem card Gallium cannot use ({e})"),
                },
                Err(card::Error::Link(
                    e @ (gallium_nfc::Error::Removed | gallium_nfc::Error::Cancelled),
                )) => return Err(e),
                Ok(None) => "not a Tangem card".into(),
                Err(_) => "a card that does not answer as Tangem's do".into(),
            };
            ui.prompt(Prompt::WrongCard(found));
            Ok(None)
        };
        gallium_nfc::find(&cancelled, &mut waiting, &mut pick)
            .map_err(|e| err(card::Error::Link(e)))
    }

    /// A card on the reader, unlocked, and its wallets.
    fn unlocked<'u>(&self, ui: &'u dyn Ui) -> Result<(Card<'u>, Vec<Wallet>), Error> {
        ui.prompt(Prompt::Tap);
        let mut s = self.find(ui)?;
        ui.prompt(Prompt::Working);
        s.on_pause(move |centis| {
            ui.prompt(Prompt::Delay(centis.div_ceil(100)));
            !ui.cancelled()
        });
        let wallets = Self::unlock(&mut s, ui)?;
        Ok((s, wallets))
    }

    /// The card on the reader for the genuineness check: unlocked, and
    /// its key proven (it signs a fresh challenge, `AttestCardKey`). What
    /// the check needs of it.
    pub fn read_for_check(&self, ui: &dyn Ui) -> Result<genuine::Held, Error> {
        let (mut s, _) = self.unlocked(ui)?;
        s.attest().map_err(|e| match e {
            card::Error::BadSignature => Error::Device(
                "the card could not prove it holds its own key: it is not genuine".into(),
            ),
            e => err(e),
        })?;
        Ok(genuine::Held::of(s.card().expect("read")))
    }

    /// A card on the reader, unlocked, and its Bitcoin wallet.
    fn open<'u>(&self, ui: &'u dyn Ui) -> Result<(Card<'u>, Btc), Error> {
        let (s, wallets) = self.unlocked(ui)?;
        let c = s.card().expect("read").clone();
        if !c.hd() {
            return Err(Error::Device(
                "this card does not derive keys (firmware before 4.39, or HD wallets off on it)"
                    .into(),
            ));
        }
        let w = wallets
            .iter()
            .find(|w| w.secp256k1() && w.chain_code.is_some())
            .and_then(|w: &Wallet| {
                Some(Btc {
                    index: w.index,
                    fp: fingerprint(&w.public_key?),
                })
            })
            .ok_or(Error::Device(
                "this card has no Bitcoin wallet: create one in Tangem's app first".into(),
            ))?;
        ui.prompt(Prompt::Working);
        Ok((s, w))
    }

    /// Its wallets, after the access code if the owner set one: asked on
    /// the signer until the card takes it, sent in a Strong session.
    fn unlock(s: &mut Card, ui: &dyn Ui) -> Result<Vec<Wallet>, Error> {
        let set = s.card().expect("read").access_code_set;
        if set != Some(true) {
            match s.wallets() {
                Ok(w) => return Ok(w),
                // Firmware before 4.33 does not say: the card refuses.
                Err(card::Error::AccessCode) if set.is_none() => {}
                Err(e) => return Err(err(e)),
            }
        }
        let mut again = false;
        loop {
            let code = ui.ask(Ask::AccessCode { again })?;
            if code.is_empty() {
                again = true;
                continue;
            }
            ui.prompt(Prompt::Working);
            s.encrypt();
            match s.read(&code).map(|_| ()).and_then(|()| s.wallets()) {
                Ok(w) => return Ok(w),
                Err(card::Error::AccessCode) => again = true,
                Err(e) => return Err(err(e)),
            }
        }
    }

    /// The extended key at `path`, the card deriving it and its parent
    /// (for the parent fingerprint).
    fn xpub_at(s: &mut Card, w: &Btc, path: &[u32]) -> Result<Xpub, Error> {
        let parent_fingerprint = match path.split_last() {
            Some((_, parent)) => fingerprint(&s.derive(w.index, parent).map_err(err)?.0),
            None => Fingerprint::default(),
        };
        let (key, chain) = s.derive(w.index, path).map_err(err)?;
        Ok(Xpub {
            network: NetworkKind::Main,
            depth: u8::try_from(path.len()).map_err(|_| Error::Device("path too long".into()))?,
            parent_fingerprint,
            child_number: path
                .last()
                .map_or(ChildNumber::from_normal_idx(0).expect("0"), |c| {
                    ChildNumber::from(*c)
                }),
            public_key: key,
            chain_code: ChainCode::from(chain),
        })
    }

    /// Signs `digests` at `path` (a key the card derives first and that
    /// must be `want`), asking the passcode if the owner set one.
    fn sign_at(
        s: &mut Card,
        ui: &dyn Ui,
        w: &Btc,
        path: &[u32],
        want: &PublicKey,
        digests: &[[u8; 32]],
    ) -> Result<Vec<bitcoin::secp256k1::ecdsa::Signature>, Error> {
        let (key, _) = s.derive(w.index, path).map_err(|e| match e {
            // The wallet is there (it was just listed): the path is too
            // deep for the card.
            card::Error::WalletNotFound => Error::Device(format!(
                "this card cannot sign with a key {} steps deep: it takes five at most, so it cannot sign for this wallet",
                path.len()
            )),
            e => err(e),
        })?;
        if key != *want {
            return Err(Error::Device(
                "the card's key is not the one the transaction names".into(),
            ));
        }
        let mut again = false;
        loop {
            match s.sign(w.index, path, &key, digests) {
                Ok(sigs) => return Ok(sigs),
                Err(card::Error::Passcode) => {
                    let code = ui.ask(Ask::Passcode { again })?;
                    again = true;
                    ui.prompt(Prompt::Working);
                    s.encrypt();
                    s.set_passcode(&code);
                }
                Err(e) => return Err(err(e)),
            }
        }
    }

    /// Signs every input of `psbt` whose key (by `bip32_derivation`) is
    /// this card's wallet's: the digest its script needs, at the key's
    /// path, each key checked and each signature verified.
    fn sign_inputs(&self, psbt: &mut Psbt, ui: &dyn Ui) -> Result<(), Error> {
        let (mut s, w) = self.open(ui)?;
        let mut todo = Vec::new();
        for (i, pin) in psbt.inputs.iter().enumerate() {
            for (pk, (f, path)) in &pin.bip32_derivation {
                if *f == w.fp {
                    todo.push((i, *pk, steps(path)?));
                }
            }
        }
        if todo.is_empty() {
            return Err(Error::Device(
                "this card holds none of the transaction's keys".into(),
            ));
        }
        let mut cache = bitcoin::sighash::SighashCache::new(&psbt.unsigned_tx);
        // By path: one derivation and as few `Sign` commands as can be.
        let mut by_path: Vec<Jobs> = Vec::new();
        for (i, pk, path) in todo {
            let (msg, ty) = psbt
                .sighash_ecdsa(i, &mut cache)
                .map_err(|e| Error::Device(format!("input {i}: {e}")))?;
            let job = (i, *msg.as_ref(), ty);
            match by_path.iter_mut().find(|j| j.path == path && j.key == pk) {
                Some(j) => j.jobs.push(job),
                None => by_path.push(Jobs {
                    path,
                    key: pk,
                    jobs: vec![job],
                }),
            }
        }
        let mut sigs = Vec::new();
        for Jobs {
            path,
            key: pk,
            jobs,
        } in by_path
        {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            let digests: Vec<[u8; 32]> = jobs.iter().map(|j| j.1).collect();
            let got = Self::sign_at(&mut s, ui, &w, &path, &pk, &digests)?;
            for ((i, _, ty), sig) in jobs.into_iter().zip(got) {
                sigs.push((i, pk, sig, ty));
            }
        }
        for (i, key, sig, ty) in sigs {
            psbt.inputs[i].partial_sigs.insert(
                bitcoin::PublicKey::new(key),
                bitcoin::ecdsa::Signature {
                    signature: sig,
                    sighash_type: ty,
                },
            );
        }
        gallium_hw::check_signatures(psbt)
            .map_err(|i| Error::Device(format!("input {i}: a signature that does not verify")))
    }
}

/// The inputs signed with one key: (input, digest, sighash type).
struct Jobs {
    path: Vec<u32>,
    key: PublicKey,
    jobs: Vec<(usize, [u8; 32], bitcoin::EcdsaSighashType)>,
}

fn no_screen() -> Error {
    Error::Device("Tangem has no screen: check addresses on the signer".into())
}

impl Driver for Tangem {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "Tangem"
    }

    fn present(&self) -> bool {
        let mut found = false;
        let _ = gallium_nfc::each_card(&mut |c| {
            found |= matches!(Session::open(Box::new(c) as Box<dyn Link>), Ok(Some(_)));
        });
        found
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        let (mut s, w) = self.open(ui)?;
        let mut out = Vec::new();
        for &(script_type, n) in wanted {
            // ECDSA only: the card's Schnorr keys are another wallet.
            if !matches!(
                script_type,
                ScriptType::P2wpkh | ScriptType::P2shP2wpkh | ScriptType::P2pkh
            ) {
                continue;
            }
            let path = account_path(script_type, network, n);
            let xpub = Self::xpub_at(&mut s, &w, &steps(&path)?)?;
            out.push(Account {
                script_type,
                key: AccountXpub {
                    fingerprint: w.fp,
                    path,
                    xpub: Xpub {
                        network: network.into(),
                        ..xpub
                    },
                },
            });
        }
        Ok(out)
    }

    fn blind(&self) -> bool {
        true
    }

    fn sign(&self, psbt: &mut Psbt, _network: Network, ui: &dyn Ui) -> Result<(), Error> {
        self.sign_inputs(psbt, ui)
    }

    fn show_address(
        &self,
        _network: Network,
        _script_type: ScriptType,
        _path: &DerivationPath,
        _ui: &dyn Ui,
    ) -> Result<String, Error> {
        Err(no_screen())
    }

    fn sign_message(
        &self,
        _network: Network,
        _script_type: ScriptType,
        path: &DerivationPath,
        message: &[u8],
        ui: &dyn Ui,
    ) -> Result<(u8, [u8; 64]), Error> {
        let digest = bitcoin::sign_message::signed_msg_hash(
            std::str::from_utf8(message)
                .map_err(|_| Error::Device("the message is not text".into()))?,
        );
        let path = steps(path)?;
        let (mut s, w) = self.open(ui)?;
        let (key, _) = s.derive(w.index, &path).map_err(err)?;
        let sig = Self::sign_at(&mut s, ui, &w, &path, &key, &[digest.to_byte_array()])?
            .pop()
            .ok_or(Error::Device("no signature".into()))?;
        let secp = Secp256k1::verification_only();
        let msg = bitcoin::secp256k1::Message::from_digest(digest.to_byte_array());
        let compact = sig.serialize_compact();
        for id in 0..4 {
            let rid = bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(id).expect("0..4");
            let ok = bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(&compact, rid)
                .and_then(|r| secp.recover_ecdsa(&msg, &r))
                .is_ok_and(|k| k == key);
            if ok {
                return Ok((id as u8, compact));
            }
        }
        Err(Error::Device(
            "the card's signature does not recover its key".into(),
        ))
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        if path.into_iter().any(|c| !c.is_hardened()) {
            return Err(Error::Device(format!("{path} is not a hardened path")));
        }
        let (mut s, w) = self.open(ui)?;
        let mut at = steps(path)?;
        let xpub = Self::xpub_at(&mut s, &w, &at)?;
        // The multisig signs with keys two steps below. A card that gives
        // this key but not those (seen on 6.33r) would leave coins that it
        // cannot spend: have it derive the first one now.
        at.extend([0, 0]);
        let first = [ChildNumber::Normal { index: 0 }; 2];
        let want = xpub
            .derive_pub(&Secp256k1::verification_only(), &first)
            .map_err(|e| Error::Device(e.to_string()))?
            .public_key;
        match s.derive(w.index, &at) {
            Ok((k, _)) if k == want => {}
            Err(e @ card::Error::Link(_)) => return Err(err(e)),
            _ => {
                return Err(Error::Device(format!(
                    "this card gives the key at {path}, but cannot sign with the keys below it: it cannot be a key of this multisig"
                )));
            }
        }
        Ok(MultiKey {
            fingerprint: w.fp,
            path: path.clone(),
            xpub: Xpub {
                network: network.into(),
                ..xpub
            },
        })
    }

    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        _network: Network,
        _ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        self.sign_inputs(psbt, ui)
    }

    fn show_multisig_address(
        &self,
        _network: Network,
        _ms: Multisig,
        _change: bool,
        _index: u32,
        _ui: &dyn Ui,
    ) -> Result<String, Error> {
        Err(no_screen())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::bip32::Xpriv;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
    use gallium_core::multisig::{bip48_path, device_path};
    use std::str::FromStr;
    use std::sync::Mutex;

    /// The signer, scripted: codes typed in order, what was asked kept.
    #[derive(Default)]
    struct Script {
        codes: Mutex<Vec<&'static str>>,
        asked: Mutex<Vec<Ask>>,
    }

    impl Ui for Script {
        fn prompt(&self, _: Prompt) {}
        fn cancelled(&self) -> bool {
            false
        }
        fn ask(&self, what: Ask) -> Result<gallium_hw::Zeroizing<String>, Error> {
            self.asked.lock().unwrap().push(what);
            let mut c = self.codes.lock().unwrap();
            if c.is_empty() {
                return Err(Error::Cancelled);
            }
            Ok(gallium_hw::Zeroizing::new(c.remove(0).into()))
        }
    }

    fn script(codes: &[&'static str]) -> Script {
        Script {
            codes: Mutex::new(codes.to_vec()),
            ..Default::default()
        }
    }

    fn with(m: mock::Mock) -> Tangem {
        let t = Tangem::new();
        t.fake.lock().unwrap().push(Box::new(m));
        t
    }

    fn locked() -> mock::Mock {
        let mut m = mock::Mock::new();
        m.code = card::access_code_hash("123456");
        m
    }

    fn master() -> Xpriv {
        mock::Mock::new().master(0)
    }

    /// Two P2WPKH coins of the card's wallet at m/84'/0'/0'/0/0 and /1.
    fn psbt(fp: Fingerprint) -> Psbt {
        let secp = Secp256k1::new();
        let mut inputs = Vec::new();
        let mut txin = Vec::new();
        for n in 0..2u32 {
            let path = DerivationPath::from_str(&format!("m/84'/0'/0'/0/{n}")).unwrap();
            let k = master()
                .derive_priv(&secp, &path)
                .unwrap()
                .private_key
                .public_key(&secp);
            let spk = ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(k).wpubkey_hash());
            txin.push(TxIn {
                previous_output: OutPoint {
                    txid: Txid::all_zeros(),
                    vout: n,
                },
                ..Default::default()
            });
            let mut i = bitcoin::psbt::Input {
                witness_utxo: Some(TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: spk,
                }),
                ..Default::default()
            };
            i.bip32_derivation.insert(k, (fp, path));
            inputs.push(i);
        }
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: txin,
            output: vec![TxOut {
                value: Amount::from_sat(15_000),
                script_pubkey: ScriptBuf::new_op_return([]),
            }],
        };
        let mut p = Psbt::from_unsigned_tx(tx).unwrap();
        p.inputs = inputs;
        p
    }

    #[test]
    fn accounts_after_a_wrong_access_code() {
        let ui = script(&["1111", "123456"]);
        let got = with(locked())
            .accounts(
                Network::Bitcoin,
                &[
                    (ScriptType::P2wpkh, 0),
                    (ScriptType::P2tr, 0),
                    (ScriptType::P2shP2wpkh, 1),
                ],
                &ui,
            )
            .unwrap();
        assert_eq!(
            *ui.asked.lock().unwrap(),
            [
                Ask::AccessCode { again: false },
                Ask::AccessCode { again: true }
            ]
        );
        let secp = Secp256k1::new();
        let m = master();
        // Taproot left out; each key as BIP32 gives it, origin and all.
        assert_eq!(got.len(), 2);
        for (a, path) in got.iter().zip(["m/84'/0'/0'", "m/49'/0'/1'"]) {
            let path = DerivationPath::from_str(path).unwrap();
            assert_eq!(a.key.fingerprint, m.fingerprint(&secp));
            assert_eq!(a.key.path, path);
            assert_eq!(
                a.key.xpub,
                Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).unwrap())
            );
        }
    }

    #[test]
    fn signs_a_psbt_each_signature_checked() {
        let fp = master().fingerprint(&Secp256k1::new());
        let mut p = psbt(fp);
        with(mock::Mock::new())
            .sign(&mut p, Network::Bitcoin, &script(&[]))
            .unwrap();
        assert!(p.inputs.iter().all(|i| i.partial_sigs.len() == 1));
        gallium_hw::check_signatures(&p).unwrap();
        // A passcode set: asked, wrong first.
        let mut m = locked();
        m.passcode = card::access_code_hash("4321");
        let ui = script(&["123456", "0000", "4321"]);
        let mut p = psbt(fp);
        with(m).sign(&mut p, Network::Bitcoin, &ui).unwrap();
        assert_eq!(
            ui.asked.lock().unwrap()[1..],
            [
                Ask::Passcode { again: false },
                Ask::Passcode { again: true }
            ]
        );
        gallium_hw::check_signatures(&p).unwrap();
    }

    /// The card signs any digest: signatures that leave the outputs open
    /// are not passed on.
    #[test]
    fn no_signature_for_part_of_a_transaction() {
        let fp = master().fingerprint(&Secp256k1::new());
        for t in [
            bitcoin::EcdsaSighashType::None,
            bitcoin::EcdsaSighashType::Single,
            bitcoin::EcdsaSighashType::AllPlusAnyoneCanPay,
        ] {
            let mut p = psbt(fp);
            p.inputs[1].sighash_type = Some(t.into());
            let e = with(mock::Mock::new()).sign(&mut p, Network::Bitcoin, &script(&[]));
            assert!(matches!(e, Err(Error::Device(m)) if m.contains("does not verify")));
        }
    }

    #[test]
    fn refusals() {
        // Another wallet's transaction.
        let mut p = psbt(Fingerprint::from([1, 2, 3, 4]));
        let e = with(mock::Mock::new()).sign(&mut p, Network::Bitcoin, &script(&[]));
        assert!(matches!(e, Err(Error::Device(m)) if m.contains("none of")));
        // A key the PSBT names that the card does not give at that path.
        let fp = master().fingerprint(&Secp256k1::new());
        let mut p = psbt(fp);
        let (k, v) = p.inputs[0].bip32_derivation.pop_first().unwrap();
        p.inputs[0].bip32_derivation.insert(
            k,
            (v.0, DerivationPath::from_str("m/84'/0'/0'/0/9").unwrap()),
        );
        let e = with(mock::Mock::new()).sign(&mut p, Network::Bitcoin, &script(&[]));
        assert!(matches!(e, Err(Error::Device(m)) if m.contains("not the one")));
        // HD off; the access code given up.
        let mut m = mock::Mock::new();
        m.settings = 0;
        let e = with(m).accounts(Network::Bitcoin, &[(ScriptType::P2wpkh, 0)], &script(&[]));
        assert!(matches!(e, Err(Error::Device(m)) if m.contains("derive")));
        let e = with(locked()).accounts(Network::Bitcoin, &[(ScriptType::P2wpkh, 0)], &script(&[]));
        assert_eq!(e, Err(Error::Cancelled));
        // No screen.
        assert!(
            Tangem::new()
                .show_address(
                    Network::Bitcoin,
                    ScriptType::P2wpkh,
                    &DerivationPath::master(),
                    &script(&[])
                )
                .is_err()
        );
    }

    #[test]
    fn read_for_the_genuineness_check() {
        let m = locked();
        let (card, issuer) = (m.card_key(), m.issuer_key());
        let ui = script(&["123456"]);
        let h = with(m).read_for_check(&ui).unwrap();
        assert_eq!(h.card_id, "CB00000000000001");
        assert_eq!(h.public_key, card.serialize_uncompressed());
        assert_eq!(h.public_key_hex().len(), 130);
        assert_eq!(h.issuer_key, Some(issuer));
        assert_eq!(h.manufacturer.as_deref(), Some("TANGEM"));
        assert_eq!(
            *ui.asked.lock().unwrap(),
            [Ask::AccessCode { again: false }]
        );
    }

    #[test]
    fn message_and_multisig_key() {
        let secp = Secp256k1::new();
        let path = DerivationPath::from_str("m/84'/0'/0'/0/3").unwrap();
        let (id, sig) = with(mock::Mock::new())
            .sign_message(
                Network::Bitcoin,
                ScriptType::P2wpkh,
                &path,
                b"hello",
                &script(&[]),
            )
            .unwrap();
        let digest = bitcoin::sign_message::signed_msg_hash("hello");
        let rs = bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(
            &sig,
            bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(id as i32).unwrap(),
        )
        .unwrap();
        let k = secp
            .recover_ecdsa(
                &bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()),
                &rs,
            )
            .unwrap();
        assert_eq!(
            k,
            master()
                .derive_priv(&secp, &path)
                .unwrap()
                .private_key
                .public_key(&secp)
        );
        let st = ScriptType::P2wshMulti;
        let ms = device_path(ID, 0, 0, st).unwrap();
        assert_eq!(ms, DerivationPath::from_str("m/87'/0'/0'").unwrap());
        let key = with(mock::Mock::new())
            .key(Network::Bitcoin, &ms, &script(&[]))
            .unwrap();
        assert_eq!(key.fingerprint, master().fingerprint(&secp));
        assert_eq!(
            key.xpub,
            Xpub::from_priv(&secp, &master().derive_priv(&secp, &ms).unwrap())
        );
        assert!(
            with(mock::Mock::new())
                .key(Network::Bitcoin, &path, &script(&[]))
                .is_err()
        );
        // The card derives five steps: it gives a BIP48 key but could not
        // sign with the addresses' keys, so that one is refused.
        let bip48 = bip48_path(0, 0, st).unwrap();
        let e = with(mock::Mock::new())
            .key(Network::Bitcoin, &bip48, &script(&[]))
            .unwrap_err();
        assert!(e.to_string().contains("cannot sign"), "{e}");
    }

    /// Spends a 2-of-3 with the key the card gives for a multisig, native
    /// and nested; a multisig with its BIP48 key says why it cannot.
    #[test]
    fn signs_for_a_multisig() {
        use gallium_hw::testing;
        let net = Network::Bitcoin;
        for st in [ScriptType::P2wshMulti, ScriptType::P2shP2wshMulti] {
            let path = device_path(ID, 0, 0, st).unwrap();
            let key = with(mock::Mock::new())
                .key(net, &path, &script(&[]))
                .unwrap();
            let policy = testing::policy_with(key, net, st);
            let mut p = testing::psbt(&policy, net);
            with(mock::Mock::new())
                .sign_multisig(
                    &mut p,
                    net,
                    Multisig {
                        name: "Vault",
                        policy: &policy,
                    },
                    &script(&[]),
                )
                .unwrap();
            assert!(p.inputs.iter().all(|i| i.partial_sigs.len() == 1));
            gallium_hw::check_signatures(&p).unwrap();

            let old = testing::policy_with(testing::key_of(&master(), net, st), net, st);
            let mut p = testing::psbt(&old, net);
            let e = with(mock::Mock::new())
                .sign_multisig(
                    &mut p,
                    net,
                    Multisig {
                        name: "Vault",
                        policy: &old,
                    },
                    &script(&[]),
                )
                .unwrap_err();
            assert!(e.to_string().contains("6 steps deep"), "{e}");
        }
    }

    /// The signing test a new wallet goes through: a single-key wallet and
    /// a multisig at the card's own path pass; a multisig at BIP48's path,
    /// one step too deep for the card, is found out before it is made.
    #[test]
    fn signing_test() {
        use gallium_core::types::Chain;
        use gallium_core::wallet::Wallet;
        use gallium_hw::proof::{Proof, on_device};
        use gallium_hw::testing;
        let net = Network::Bitcoin;
        let fp = master().fingerprint(&Secp256k1::new());
        let run = |w: &Wallet, holder| {
            let card = with(mock::Mock::new());
            let proofs = Proof::all(w, holder, card.blind()).unwrap();
            assert_eq!(proofs.len(), 1);
            on_device(&card, &proofs, "Vault", &script(&[]))
        };

        let accounts = with(mock::Mock::new())
            .accounts(
                net,
                &[(ScriptType::P2wpkh, 0), (ScriptType::P2shP2wpkh, 0)],
                &script(&[]),
            )
            .unwrap();
        assert_eq!(accounts.len(), 2);
        let mut w = Wallet::watch_only("Card", Chain::Mainnet);
        for a in accounts {
            w.add_account_xpub(
                "a",
                a.key.xpub,
                a.key.path,
                a.key.fingerprint,
                a.script_type,
            );
        }
        w.recompute();
        run(&w, None).unwrap();

        for st in ScriptType::MULTI {
            let path = device_path(ID, 0, 0, st).unwrap();
            let key = with(mock::Mock::new())
                .key(net, &path, &script(&[]))
                .unwrap();
            let vault = |key| {
                let mut w = Wallet::watch_only("Vault", Chain::Mainnet);
                w.add_multisig(testing::policy_with(key, net, st)).unwrap();
                w
            };
            run(&vault(key), Some(fp)).unwrap();
            let e = run(&vault(testing::key_of(&master(), net, st)), Some(fp)).unwrap_err();
            assert!(e.to_string().contains("6 steps deep"), "{e}");
        }
    }
}
