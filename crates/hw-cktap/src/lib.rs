//! Coinkite's NFC cards on a PC/SC reader: TAPSIGNER and SATSCHIP as a
//! hardware wallet (a [`Driver`]), SATSCARD as keys to sweep
//! ([`Satscard`]). The protocol is ours, from Coinkite's `protocol.md`
//! ([`card`]); no vendor library.
//!
//! A TAPSIGNER has no screen: it signs whatever digest it is given. The
//! signer's own review of the PSBT (from its copy of the account keys) is
//! all the checking there is; the driver only adds that each signature is
//! by the key the PSBT names and verifies.
//!
//! Every call is one session: wait for the card on a reader, check its
//! certificates lead to Coinkite's factory root, ask its code (CVC) on the
//! signer, do the work. The card has to stay on the reader meanwhile.

use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1};
use bitcoin::{Network, NetworkKind, Psbt};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::MultiKey;
use gallium_core::types::ScriptType;
use gallium_hw::{Ask, Driver, Error, Multisig, Prompt, Ui, Zeroizing, account_path};
use gallium_nfc::Link;

pub mod card;
mod cbor;
#[cfg(feature = "emulator")]
pub mod emulator;

pub use card::SecretKeyBytes;
use card::{Product, Session, Slot};

/// Device id of TAPSIGNER and SATSCHIP wallets (`gallium_core::types::DEVICES`).
pub const ID: &str = "tapsigner";

type Card = Session<Box<dyn Link>>;

/// Where cards come from: a reader, or (tests) Coinkite's emulator.
#[derive(Debug, Clone)]
enum Source {
    Nfc,
    #[cfg(feature = "emulator")]
    Emulator(std::path::PathBuf),
}

/// What both kinds share: finding the card, its certificates, its code.
#[derive(Debug, Clone)]
struct Cards {
    source: Source,
    /// Keys a card's certificate chain may end at.
    roots: Vec<PublicKey>,
}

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

impl Cards {
    fn nfc() -> Cards {
        Cards {
            source: Source::Nfc,
            roots: vec![Session::<Box<dyn Link>>::factory_root()],
        }
    }

    /// Waits for a card that `want` takes, checks its certificates (with
    /// the slot key `slot` gives, for a SATSCARD) and returns it.
    fn open(&self, ui: &dyn Ui, want: &dyn Fn(&card::Status) -> bool) -> Result<Card, Error> {
        ui.prompt(Prompt::Tap);
        let s = match &self.source {
            Source::Nfc => {
                let cancelled = || ui.cancelled();
                let mut waiting = |w| {
                    ui.prompt(match w {
                        gallium_nfc::Waiting::NoService => Prompt::NoReaderService,
                        gallium_nfc::Waiting::NoReader => Prompt::NoReader,
                        gallium_nfc::Waiting::NoCard => Prompt::Tap,
                    })
                };
                let mut pick = |c: gallium_nfc::Card| -> Result<Option<Card>, gallium_nfc::Error> {
                    let link: Box<dyn Link> = Box::new(c);
                    let held = link.contactless();
                    let found = match Session::open(link) {
                        Ok(Some(s)) if want(s.status()) => return Ok(Some(s)),
                        Ok(Some(s)) => format!("a {}", s.status().product.name()),
                        // Taken off, or ✕: the search goes on, or stops.
                        Err(card::Error::Link(
                            e @ (gallium_nfc::Error::Removed | gallium_nfc::Error::Cancelled),
                        )) => return Err(e),
                        // Another applet, or a card that answers oddly:
                        // someone else's card.
                        Ok(None) => "not a Coinkite card".into(),
                        Err(card::Error::Link(_)) => {
                            "a card that does not answer as Coinkite's do".into()
                        }
                        Err(e) => format!("a card that could not be read ({e})"),
                    };
                    if held {
                        ui.prompt(Prompt::WrongCard(found));
                    }
                    Ok(None)
                };
                gallium_nfc::find(&cancelled, &mut waiting, &mut pick)
                    .map_err(|e| err(card::Error::Link(e)))?
            }
            #[cfg(feature = "emulator")]
            Source::Emulator(path) => {
                let link: Box<dyn Link> = Box::new(emulator::Emulator::connect(path).map_err(err)?);
                match Session::open(link).map_err(err)? {
                    Some(mut s) if want(s.status()) => {
                        s.emulated();
                        s
                    }
                    _ => return Err(Error::Device("the emulator is another kind of card".into())),
                }
            }
        };
        ui.prompt(Prompt::Working);
        Ok(s)
    }

    /// Asks the card's code until `f` (the first command that needs it)
    /// takes it: wrong codes ask again, and the card's waits after too many
    /// are sat out (`wait`, a second at a time). The code, for the
    /// session's further commands.
    fn code<T>(
        &self,
        s: &mut Card,
        ui: &dyn Ui,
        mut f: impl FnMut(&mut Card, &[u8]) -> Result<T, card::Error>,
    ) -> Result<(T, Zeroizing<String>), Error> {
        let mut again = false;
        loop {
            while s.status().auth_delay > 0 {
                ui.prompt(Prompt::Delay(s.status().auth_delay as u32));
                if ui.cancelled() {
                    return Err(Error::Cancelled);
                }
                s.wait().map_err(err)?;
            }
            let code = ui.ask(Ask::CardCode { again })?;
            if !(6..=32).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_digit()) {
                again = true;
                continue;
            }
            ui.prompt(Prompt::Working);
            match f(s, code.as_bytes()) {
                Ok(t) => return Ok((t, code)),
                Err(card::Error::Card {
                    code: card::BAD_AUTH | card::RATE_LIMITED,
                    ..
                }) => {
                    again = true;
                    s.refresh().map_err(err)?;
                }
                Err(e) => return Err(err(e)),
            }
        }
    }
}

/// A TAPSIGNER or SATSCHIP: a BIP32 key on a card, with no screen.
#[derive(Debug, Clone)]
pub struct Tapsigner {
    cards: Cards,
}

impl Default for Tapsigner {
    fn default() -> Self {
        Self::new()
    }
}

/// A path from the master split as the card takes it: the hardened part
/// it derives to, and at most two normal steps below it to sign with.
fn split(path: &DerivationPath) -> Result<(Vec<u32>, Vec<u32>), Error> {
    let c: Vec<ChildNumber> = path.into_iter().copied().collect();
    let hard = c.iter().take_while(|c| c.is_hardened()).count();
    let (h, n) = c.split_at(hard);
    if n.iter().any(|c| c.is_hardened()) || n.len() > 2 || h.len() > card::MAX_PATH {
        return Err(Error::Device(format!(
            "TAPSIGNER cannot sign with a key at {path}"
        )));
    }
    Ok((
        h.iter().map(|c| u32::from(*c)).collect(),
        n.iter().map(|c| u32::from(*c)).collect(),
    ))
}

impl Tapsigner {
    pub fn new() -> Tapsigner {
        Tapsigner {
            cards: Cards::nfc(),
        }
    }

    /// Talks to Coinkite's emulator at the Unix socket `path` instead,
    /// trusting `root` as the factory (tests only).
    #[cfg(feature = "emulator")]
    pub fn emulator(path: std::path::PathBuf, root: PublicKey) -> Tapsigner {
        Tapsigner {
            cards: Cards {
                source: Source::Emulator(path),
                roots: vec![root],
            },
        }
    }

    /// A set-up TAPSIGNER on the reader, its certificates checked.
    fn open(&self, ui: &dyn Ui) -> Result<Card, Error> {
        let mut s = self.cards.open(ui, &|st| st.product != Product::Satscard)?;
        if s.status().path.is_none() {
            return Err(Error::Device(format!(
                "this {} has no key yet: set it up first (and keep its backup)",
                s.status().product.name()
            )));
        }
        s.check_certs(None, &self.cards.roots).map_err(err)?;
        Ok(s)
    }

    /// The extended key at `path` (hardened steps only), with the master
    /// fingerprint: the card derives to it and to its parent (for the
    /// parent fingerprint, kept in `parents` for the next account) and
    /// proves it holds both.
    fn xpub_at(
        s: &mut Card,
        cvc: &[u8],
        path: &[u32],
        parents: &mut Vec<(Vec<u32>, Fingerprint)>,
    ) -> Result<(Fingerprint, Xpub), Error> {
        let parent_fp = match path.split_last() {
            Some((_, parent)) => match parents.iter().find(|(p, _)| p == parent) {
                Some((_, fp)) => *fp,
                None => {
                    let p = s.derive(cvc, parent).map_err(err)?;
                    let fp = bitcoin::bip32::Xpub {
                        network: NetworkKind::Main,
                        depth: 0,
                        parent_fingerprint: Default::default(),
                        child_number: ChildNumber::from_normal_idx(0).expect("0"),
                        public_key: p.pubkey,
                        chain_code: ChainCode::from(p.chain_code),
                    }
                    .fingerprint();
                    parents.push((parent.to_vec(), fp));
                    fp
                }
            },
            None => Default::default(),
        };
        let d = s.derive(cvc, path).map_err(err)?;
        let xpub = Xpub {
            network: NetworkKind::Main,
            depth: u8::try_from(path.len()).map_err(|_| Error::Device("path too long".into()))?,
            parent_fingerprint: parent_fp,
            child_number: path
                .last()
                .map_or(ChildNumber::from_normal_idx(0).expect("0"), |c| {
                    ChildNumber::from(*c)
                }),
            public_key: d.pubkey,
            chain_code: ChainCode::from(d.chain_code),
        };
        Ok((d.fingerprint(), xpub))
    }

    /// The master fingerprint (the first command with the code).
    fn fingerprint(s: &mut Card, cvc: &[u8]) -> Result<Fingerprint, card::Error> {
        s.derive(cvc, &[]).map(|d| d.fingerprint())
    }

    /// Signs every input of `psbt` whose key (by `bip32_derivation`) is
    /// this card's: the digest the input's script needs, signed under the
    /// key's path, the signature kept only if it is by that key.
    fn sign_inputs(&self, psbt: &mut Psbt, ui: &dyn Ui) -> Result<(), Error> {
        let mut s = self.open(ui)?;
        let (fp, cvc) = self.cards.code(&mut s, ui, Self::fingerprint)?;
        // (input, key, hardened part, normal part)
        let mut todo = Vec::new();
        for (i, pin) in psbt.inputs.iter().enumerate() {
            for (pk, (f, path)) in &pin.bip32_derivation {
                if *f == fp {
                    let (h, n) = split(path)?;
                    todo.push((i, *pk, h, n));
                }
            }
        }
        if todo.is_empty() {
            return Err(Error::Device(
                "this card holds none of the transaction's keys".into(),
            ));
        }
        let mut cache = bitcoin::sighash::SighashCache::new(&psbt.unsigned_tx);
        let mut jobs = Vec::new();
        for (i, pk, h, n) in todo {
            let (msg, ty) = psbt
                .sighash_ecdsa(i, &mut cache)
                .map_err(|e| Error::Device(format!("input {i}: {e}")))?;
            jobs.push((i, pk, h, n, msg, ty));
        }
        // One derivation per account.
        jobs.sort_by(|a, b| a.2.cmp(&b.2));
        let mut derived: Option<Vec<u32>> = None;
        let mut sigs = Vec::new();
        for (i, pk, h, n, msg, ty) in jobs {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            if derived.as_ref() != Some(&h) {
                let d = s.derive(cvc.as_bytes(), &h).map_err(err)?;
                if d.fingerprint() != fp {
                    return Err(Error::Device("the card changed its master key".into()));
                }
                derived = Some(h.clone());
            }
            let (key, sig) = s.sign(cvc.as_bytes(), &n, msg.as_ref()).map_err(err)?;
            if key != pk {
                return Err(Error::Device(format!(
                    "input {i}: the card signed with another key than the transaction's"
                )));
            }
            sigs.push((i, key, sig, ty));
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

fn no_screen() -> Error {
    Error::Device("TAPSIGNER has no screen: check addresses on the signer".into())
}

impl Driver for Tapsigner {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "TAPSIGNER"
    }

    fn present(&self) -> bool {
        // A TAPSIGNER or SATSCHIP on a reader now (each card is selected).
        let mut found = false;
        let _ = gallium_nfc::each_card(&mut |c| {
            if let Ok(Some(s)) = Session::open(Box::new(c) as Box<dyn Link>) {
                found |= s.status().product != Product::Satscard;
            }
        });
        found
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        let mut s = self.open(ui)?;
        let (fp, cvc) = self.cards.code(&mut s, ui, Self::fingerprint)?;
        let mut out = Vec::new();
        let mut parents = Vec::new();
        for &(script_type, n) in wanted {
            // ECDSA only: no taproot.
            if !matches!(
                script_type,
                ScriptType::P2wpkh | ScriptType::P2shP2wpkh | ScriptType::P2pkh
            ) {
                continue;
            }
            let path = account_path(script_type, network, n);
            let (h, _) = split(&path)?;
            let (f, xpub) = Self::xpub_at(&mut s, cvc.as_bytes(), &h, &mut parents)?;
            if f != fp {
                return Err(Error::Device("the card changed its master key".into()));
            }
            out.push(Account {
                script_type,
                key: AccountXpub {
                    fingerprint: fp,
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
        let (h, n) = split(path)?;
        let digest = bitcoin::sign_message::signed_msg_hash(
            std::str::from_utf8(message)
                .map_err(|_| Error::Device("the message is not text".into()))?,
        );
        let mut s = self.open(ui)?;
        let (_, cvc) = self.cards.code(&mut s, ui, |s, cvc| s.derive(cvc, &h))?;
        let (key, sig) = s.sign(cvc.as_bytes(), &n, digest.as_ref()).map_err(err)?;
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
        let (h, n) = split(path)?;
        if !n.is_empty() {
            return Err(Error::Device(format!("{path} is not a hardened path")));
        }
        let mut s = self.open(ui)?;
        let (fp, cvc) = self.cards.code(&mut s, ui, Self::fingerprint)?;
        let (f, xpub) = Self::xpub_at(&mut s, cvc.as_bytes(), &h, &mut Vec::new())?;
        if f != fp {
            return Err(Error::Device("the card changed its master key".into()));
        }
        Ok(MultiKey {
            fingerprint: fp,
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

/// What a card is, if it is one of Coinkite's (diagnostics): product,
/// ident, firmware, and its state.
pub fn identify(mut card: gallium_nfc::Card) -> Option<String> {
    // Coinkite's cards say so in their ATR ("Coinkite"): for those, say
    // why reading them failed instead of nothing.
    let ours = card.atr().windows(8).any(|w| w == b"Coinkite");
    let sel = card.transmit(&gallium_nfc::apdu(
        0x00,
        0xA4,
        0x04,
        0x00,
        card::APP_ID,
        None,
    ));
    let reply = match sel {
        Ok(r) if r.ok() => r,
        Ok(r) if ours => return Some(format!("Coinkite card; selecting it answered {:04X}", r.sw)),
        Err(e) if ours => return Some(format!("Coinkite card; selecting it failed: {e}")),
        _ => return None,
    };
    let s = match card::status_of(&reply.data) {
        Ok(s) => s,
        Err(e) => {
            // Its status holds only public values: shown whole, to find out.
            let hex: String = reply.data.iter().map(|b| format!("{b:02x}")).collect();
            return Some(format!(
                "Coinkite card; its status is unreadable: {e}; status {hex}"
            ));
        }
    };
    let st = &s;
    let state = match (st.product, &st.path, st.slots) {
        (Product::Satscard, _, Some((a, n))) => format!("slot {a} of {n}"),
        (_, Some(p), _) => format!(
            "set up, path m/{}",
            p.iter()
                .map(|c| format!("{}'", c & 0x7fff_ffff))
                .collect::<Vec<_>>()
                .join("/")
        ),
        _ => "not set up".into(),
    };
    Some(format!(
        "{} {} (firmware {}{}), {state}",
        st.product.name(),
        st.ident(),
        st.version,
        if st.testnet { ", testnet" } else { "" }
    ))
}

/// A SATSCARD's slot as read without its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotView {
    Unused,
    /// Its key is still secret; the address, checked against the card's
    /// own signature (the active slot) or with its middle left out (the
    /// card gives no more).
    Sealed {
        addr: String,
        checked: bool,
    },
    /// Its key was revealed: anyone who had the card may know it.
    Unsealed {
        addr: String,
    },
}

/// A SATSCARD as read without its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SatscardInfo {
    /// The card's name for people (`ABCDE-FGHIJ-…`).
    pub ident: String,
    pub version: String,
    pub network: Network,
    /// The active slot (the one to unseal next), and every slot.
    pub active: u32,
    pub slots: Vec<SlotView>,
}

/// SATSCARD: bearer cards whose slots are unsealed to spend.
#[derive(Debug, Clone)]
pub struct Satscard {
    cards: Cards,
}

impl Default for Satscard {
    fn default() -> Self {
        Self::new()
    }
}

impl Satscard {
    pub fn new() -> Satscard {
        Satscard {
            cards: Cards::nfc(),
        }
    }

    #[cfg(feature = "emulator")]
    pub fn emulator(path: std::path::PathBuf, root: PublicKey) -> Satscard {
        Satscard {
            cards: Cards {
                source: Source::Emulator(path),
                roots: vec![root],
            },
        }
    }

    /// The SATSCARD on the reader (`ident` if given), checked: genuine,
    /// and its active slot's key both signs for it and comes from the
    /// slot's chain code. That key, if the slot has one.
    fn open(&self, ui: &dyn Ui, ident: Option<&str>) -> Result<(Card, Option<PublicKey>), Error> {
        let mut s = self.cards.open(ui, &|st| {
            st.product == Product::Satscard && ident.is_none_or(|i| st.ident() == i)
        })?;
        let key = if s.status().addr.is_some() {
            let k = s.read_slot().map_err(err)?;
            s.check_derivation(&k).map_err(err)?;
            Some(k)
        } else {
            None
        };
        s.check_certs(key.as_ref(), &self.cards.roots)
            .map_err(err)?;
        Ok((s, key))
    }

    /// Reads the card on the reader: every slot's state and address.
    pub fn read(&self, ui: &dyn Ui) -> Result<SatscardInfo, Error> {
        let (mut s, key) = self.open(ui, None)?;
        let st = s.status().clone();
        let (active, num) = st.slots.ok_or(Error::Device("no slots".into()))?;
        let mut slots = Vec::new();
        for i in 0..num {
            let v = if i == active
                && let Some(k) = &key
            {
                SlotView::Sealed {
                    addr: card::address(k, st.network()),
                    checked: true,
                }
            } else {
                match s.dump(i, None).map_err(err)? {
                    Slot::Unused => SlotView::Unused,
                    Slot::Sealed { addr } => SlotView::Sealed {
                        addr: addr.unwrap_or_default(),
                        checked: false,
                    },
                    Slot::Unsealed { addr, .. } => SlotView::Unsealed { addr },
                }
            };
            slots.push(v);
        }
        Ok(SatscardInfo {
            ident: st.ident(),
            version: st.version.clone(),
            network: st.network(),
            active,
            slots,
        })
    }

    /// The private keys to sweep from card `ident`, by slot: with
    /// `unseal`, the active slot is unsealed first (cannot be undone; the
    /// user agreed on the signer); then every unsealed slot's key. The
    /// code is asked on the signer.
    pub fn keys(
        &self,
        ui: &dyn Ui,
        ident: &str,
        unseal: bool,
    ) -> Result<Vec<(u32, SecretKeyBytes)>, Error> {
        let (mut s, key) = self.open(ui, Some(ident))?;
        let (active, num) = s.status().slots.ok_or(Error::Device("no slots".into()))?;
        let mut out = Vec::new();
        let cvc = if unseal {
            let expected =
                key.ok_or(Error::Device("the active slot has no key to unseal".into()))?;
            let (k, cvc) = self
                .cards
                .code(&mut s, ui, |s, cvc| s.unseal(cvc, &expected))?;
            out.push((active, k));
            cvc
        } else {
            // A harmless first command to check the code with.
            self.cards
                .code(&mut s, ui, |s, cvc| s.dump(0, Some(cvc)))?
                .1
        };
        for i in 0..num {
            if out.iter().any(|(j, _)| *j == i) {
                continue;
            }
            if let Slot::Unsealed { key: Some(k), .. } =
                s.dump(i, Some(cvc.as_bytes())).map_err(err)?
            {
                out.push((i, k));
            }
        }
        out.sort_by_key(|(i, _)| *i);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn paths_as_the_card_takes_them() {
        let p = DerivationPath::from_str("m/84'/0'/0'/1/7").unwrap();
        assert_eq!(
            split(&p).unwrap(),
            (vec![0x8000_0054, 0x8000_0000, 0x8000_0000], vec![1, 7])
        );
        assert!(split(&DerivationPath::from_str("m/84'/0'/0'/0/1/2").unwrap()).is_err());
        assert!(split(&DerivationPath::from_str("m/84'/0/0'").unwrap()).is_err());
        assert_eq!(split(&DerivationPath::master()).unwrap(), (vec![], vec![]));
    }
}
