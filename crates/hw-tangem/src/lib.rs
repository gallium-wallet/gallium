//! Tangem cards on a PC/SC reader as a hardware wallet (a [`Driver`]). The
//! code is ours, the protocol's facts are from Tangem's Android SDK as last
//! released under the MIT license: `SOURCES.md` says where each is from.
//!
//! A card has no screen: it signs whatever hash it is given. The signer's
//! own review of the PSBT is all the checking there is; the driver only
//! adds that each signature is by the key the PSBT names and verifies.
//!
//! Every call is one session: wait for a card on a reader, read it, ask
//! its access code on the signer if one is set, do the work. The card has
//! to stay on the reader meanwhile. The wallet is the card's first on
//! secp256k1 that derives keys, known by its master fingerprint: the cards
//! of a backup set are one wallet.

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId, Signature};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Network, Psbt};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::MultiKey;
use gallium_core::types::ScriptType;
use gallium_hw::{Ask, Driver, Error, Multisig, Prompt, Ui, account_path};
use gallium_nfc::Link;
use zeroize::Zeroizing;

pub mod card;
mod crypto;
mod data;
#[cfg(test)]
mod mock;
mod session;
#[cfg(test)]
mod tests;
mod tlv;

use data::Node;
use session::{CodeKind, Session};

/// Device id of Tangem wallets (`gallium_core::types::DEVICES`).
pub const ID: &str = "tangem";

/// Looks at a card found: true to take it.
pub type Pick<'a> = &'a mut dyn FnMut(Box<dyn Link>) -> Result<bool, gallium_nfc::Error>;

/// Where cards come from: a reader ([`Nfc`]), or something made up in
/// tests and the fuzz target.
pub trait Cards: Send + Sync {
    /// Waits until `pick` takes a card.
    fn find(&self, ui: &dyn Ui, pick: Pick) -> Result<(), gallium_nfc::Error>;
    /// Hands over each card there is now.
    fn each(&self, f: &mut dyn FnMut(Box<dyn Link>));
}

/// The cards on this computer's readers.
#[derive(Debug, Clone, Copy, Default)]
pub struct Nfc;

impl Cards for Nfc {
    fn find(&self, ui: &dyn Ui, pick: Pick) -> Result<(), gallium_nfc::Error> {
        let mut waiting = |w| {
            ui.prompt(match w {
                gallium_nfc::Waiting::NoService => Prompt::NoReaderService,
                gallium_nfc::Waiting::NoReader => Prompt::NoReader,
                gallium_nfc::Waiting::NoCard => Prompt::Tap,
            })
        };
        gallium_nfc::find(&|| ui.cancelled(), &mut waiting, &mut |c| {
            Ok(pick(Box::new(c))?.then_some(()))
        })
    }

    fn each(&self, f: &mut dyn FnMut(Box<dyn Link>)) {
        // No reader or no service: no card either.
        let _ = gallium_nfc::each_card(&mut |c| f(Box::new(c)));
    }
}

/// A Tangem card: a BIP32 key on a card, with no screen.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tangem<C = Nfc> {
    cards: C,
}

impl Tangem {
    pub fn new() -> Tangem {
        Tangem { cards: Nfc }
    }
}

impl From<session::Error> for Error {
    fn from(e: session::Error) -> Error {
        match e {
            session::Error::Cancelled => Error::Cancelled,
            e => Error::Device(e.to_string()),
        }
    }
}

/// Asks for a card's code on the signer.
fn asking(
    ui: &dyn Ui,
    what: fn(bool) -> Ask,
) -> impl FnMut(bool) -> Result<Zeroizing<String>, session::Error> {
    move |again| {
        ui.ask(what(again)).map_err(|e| match e {
            Error::Device(_) => session::Error::Unusable("the card's code cannot be typed here"),
            Error::Cancelled | Error::Declined => session::Error::Cancelled,
        })
    }
}

/// The wallet on a card, ready to work with.
struct Wallet<'a> {
    session: Session<'a>,
    ui: &'a dyn Ui,
    index: u8,
    master: Node,
    fingerprint: Fingerprint,
}

/// What to sign with one key: (input, digest).
struct Job {
    path: DerivationPath,
    key: PublicKey,
    inputs: Vec<(usize, Message)>,
}

/// One [`Job`] for each key of `fingerprint` the PSBT names.
fn jobs(psbt: &Psbt, fingerprint: Fingerprint) -> Result<Vec<Job>, Error> {
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let mut jobs: Vec<Job> = Vec::new();
    for (i, input) in psbt.inputs.iter().enumerate() {
        for (key, (fp, path)) in &input.bip32_derivation {
            if *fp != fingerprint {
                continue;
            }
            let (digest, kind) = psbt
                .sighash_ecdsa(i, &mut cache)
                .map_err(|e| Error::Device(format!("input {i}: {e}")))?;
            if kind != EcdsaSighashType::All {
                return Err(Error::Device(format!(
                    "input {i} asks for a signature that covers only part of the transaction"
                )));
            }
            match jobs.iter_mut().find(|j| j.key == *key && j.path == *path) {
                Some(j) => j.inputs.push((i, digest)),
                None => jobs.push(Job {
                    path: path.clone(),
                    key: *key,
                    inputs: vec![(i, digest)],
                }),
            }
        }
    }
    if jobs.is_empty() {
        return Err(Error::Device(
            "this card holds none of the transaction's keys".into(),
        ));
    }
    Ok(jobs)
}

impl Wallet<'_> {
    fn derive(&mut self, path: &DerivationPath) -> Result<Node, Error> {
        Ok(self.session.derive(self.index, &self.master, path)?)
    }

    fn xpub(&mut self, network: Network, path: &DerivationPath) -> Result<Xpub, Error> {
        let xpub = self.session.xpub(self.index, &self.master, path)?;
        Ok(Xpub {
            network: network.into(),
            ..xpub
        })
    }

    fn sign(
        &mut self,
        path: &DerivationPath,
        key: &Node,
        digests: &[Message],
    ) -> Result<Vec<Signature>, Error> {
        let mut ask = asking(self.ui, |again| Ask::Passcode { again });
        Ok(self
            .session
            .sign(self.index, path, key, digests, &mut ask)?)
    }

    /// Signs every input with a key of this wallet. The PSBT is changed
    /// only once all signatures are there and good.
    fn sign_psbt(&mut self, psbt: &mut Psbt) -> Result<(), Error> {
        // Every key is checked before the first signature is asked for.
        let mut checked = Vec::new();
        for job in jobs(psbt, self.fingerprint)? {
            let node = self.derive(&job.path)?;
            if node.key != job.key {
                return Err(Error::Device(format!(
                    "input {}: the card's key at {} is not the transaction's",
                    job.inputs[0].0, job.path
                )));
            }
            checked.push((job, node));
        }
        let mut signed = psbt.clone();
        for (job, node) in checked {
            let digests: Vec<Message> = job.inputs.iter().map(|(_, d)| *d).collect();
            let signatures = self.sign(&job.path, &node, &digests)?;
            for ((i, _), signature) in job.inputs.iter().zip(signatures) {
                signed.inputs[*i].partial_sigs.insert(
                    bitcoin::PublicKey::new(job.key),
                    bitcoin::ecdsa::Signature {
                        signature,
                        sighash_type: EcdsaSighashType::All,
                    },
                );
            }
        }
        gallium_hw::check_signatures(&signed)
            .map_err(|i| Error::Device(format!("input {i}: a signature that does not verify")))?;
        *psbt = signed;
        Ok(())
    }
}

impl<C: Cards> Tangem<C> {
    /// Cards from elsewhere than a reader: tests and the fuzz target.
    pub fn with(cards: C) -> Tangem<C> {
        Tangem { cards }
    }

    /// Waits for a Tangem card and reads it.
    fn tap<'a>(&self, ui: &'a dyn Ui) -> Result<Session<'a>, Error> {
        ui.prompt(Prompt::Tap);
        let mut found = None;
        let mut pick = |link: Box<dyn Link>| {
            let held = link.contactless();
            let wrong = match Session::select(link, ui, None) {
                Ok(Some(mut s)) => {
                    ui.prompt(Prompt::Working);
                    found = Some(match s.read_card() {
                        // An older card wants its access code first.
                        Ok(_) | Err(session::Error::AccessCode) => Ok(s),
                        // Taken off, or ✕: the search goes on, or stops.
                        Err(session::Error::Removed) => {
                            ui.prompt(Prompt::Tap);
                            return Err(gallium_nfc::Error::Removed);
                        }
                        Err(session::Error::Cancelled) => {
                            return Err(gallium_nfc::Error::Cancelled);
                        }
                        Err(e) => Err(e),
                    });
                    return Ok(true);
                }
                Ok(None) => "not a Tangem card",
                Err(e @ (gallium_nfc::Error::Removed | gallium_nfc::Error::Cancelled)) => {
                    return Err(e);
                }
                Err(_) => "a card that does not answer as Tangem's do",
            };
            if held {
                ui.prompt(Prompt::WrongCard(wrong.into()));
            }
            Ok(false)
        };
        self.cards
            .find(ui, &mut pick)
            .map_err(session::Error::from)?;
        match found {
            Some(s) => Ok(s?),
            None => Err(Error::Cancelled),
        }
    }

    /// The wallet of the card on the reader, its access code typed if one
    /// is set.
    fn open<'a>(&self, ui: &'a dyn Ui) -> Result<Wallet<'a>, Error> {
        let mut session = self.tap(ui)?;
        let mut ask = asking(ui, |again| Ask::AccessCode { again });
        match session.card() {
            // Before the owner is asked for anything.
            Some(c) => c.usable()?,
            None => {
                session.with_code(CodeKind::Access, &mut ask, &mut |s| s.read_card()?.usable())?
            }
        }
        let wallets = session.wallets_asking(&mut ask)?;
        let (index, master) = wallets
            .iter()
            .find_map(|w| Some((w.index, w.master?)))
            .ok_or_else(|| {
                Error::Device(
                    "this card has no Bitcoin wallet: make one in Tangem's app first".into(),
                )
            })?;
        let fingerprint = master.master().fingerprint();
        if let Some(wanted) = ui.wallet()
            && wanted != fingerprint
        {
            return Err(Error::Device(format!(
                "this card holds another wallet ({fingerprint}), not {wanted}"
            )));
        }
        Ok(Wallet {
            session,
            ui,
            index,
            master,
            fingerprint,
        })
    }
}

fn no_screen() -> Error {
    Error::Device("a Tangem card has no screen: check addresses on the signer".into())
}

impl<C: Cards> Driver for Tangem<C> {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "Tangem"
    }

    fn present(&self) -> bool {
        let mut found = false;
        self.cards
            .each(&mut |link| found = found || card::is_tangem(link));
        found
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        let mut w = self.open(ui)?;
        let mut out = Vec::new();
        for &(script_type, n) in wanted {
            // The card signs with ECDSA here: no taproot.
            if !matches!(
                script_type,
                ScriptType::P2wpkh | ScriptType::P2shP2wpkh | ScriptType::P2pkh
            ) {
                continue;
            }
            let path = account_path(script_type, network, n);
            out.push(Account {
                script_type,
                key: AccountXpub {
                    fingerprint: w.fingerprint,
                    xpub: w.xpub(network, &path)?,
                    path,
                },
            });
        }
        Ok(out)
    }

    fn blind(&self) -> bool {
        true
    }

    fn sign(&self, psbt: &mut Psbt, _network: Network, ui: &dyn Ui) -> Result<(), Error> {
        self.open(ui)?.sign_psbt(psbt)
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
        let text = std::str::from_utf8(message)
            .map_err(|_| Error::Device("the message is not text".into()))?;
        let digest = bitcoin::sign_message::signed_msg_hash(text);
        let digest = Message::from_digest(digest.to_byte_array());
        let mut w = self.open(ui)?;
        let node = w.derive(path)?;
        let signature = w.sign(path, &node, &[digest])?[0].serialize_compact();
        let secp = Secp256k1::verification_only();
        (0..4u8)
            .find(|id| {
                RecoveryId::from_i32((*id).into())
                    .and_then(|id| RecoverableSignature::from_compact(&signature, id))
                    .and_then(|s| secp.recover_ecdsa(&digest, &s))
                    .is_ok_and(|k| k == node.key)
            })
            .map(|id| (id, signature))
            .ok_or_else(|| Error::Device("the card's signature does not recover its key".into()))
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        if path.is_empty() || path.into_iter().any(|c| c.is_normal()) {
            return Err(Error::Device(format!("{path} is not a hardened path")));
        }
        let mut w = self.open(ui)?;
        let xpub = w.xpub(network, path)?;
        // Signing happens two steps below: a card that cannot reach them
        // would make a multisig that cannot be spent from.
        let below = [ChildNumber::Normal { index: 0 }; 2];
        let child = w.derive(&path.extend(below))?;
        let expected = xpub
            .derive_pub(&Secp256k1::verification_only(), &below)
            .map_err(|e| Error::Device(e.to_string()))?;
        if (child.key, child.chain_code) != (expected.public_key, expected.chain_code) {
            return Err(Error::Device(format!(
                "the card's keys below {path} are not those of its public key there: it cannot be a multisig key"
            )));
        }
        Ok(MultiKey {
            fingerprint: w.fingerprint,
            path: path.clone(),
            xpub,
        })
    }

    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        _network: Network,
        _ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        self.open(ui)?.sign_psbt(psbt)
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

/// The parsers behind the encryption, which made-up replies seldom reach.
#[doc(hidden)]
pub fn fuzz_reply(key: &[u8; 32], data: &[u8]) {
    let _ = crypto::unseal(&Zeroizing::new(*key), data);
    let _ = data::Card::parse(data);
    if let Ok(f) = tlv::Fields::parse(data) {
        let _ = data::Wallet::parse(&f);
    }
}
