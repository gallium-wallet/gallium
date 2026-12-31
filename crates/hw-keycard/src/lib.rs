//! Keycard, the smart card, on a PC/SC reader as a hardware wallet (a
//! [`Driver`]). The code is ours, the protocol is from the applet's own
//! source: `SOURCES.md` says where each part is from. Keycard Shell, the
//! device that reads such a card, is another thing: see `gallium-hw-qr`.
//!
//! A card has no screen: it signs whatever hash it is given. The signer's
//! own review of the PSBT is all the checking there is; the driver only
//! adds that each signature is by the key the PSBT names and verifies.
//!
//! Every call is one session: wait for the card on a reader, check that
//! its maker certified it, ask its PIN on the signer, do the work. The
//! card has to stay on the reader meanwhile.

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Network, Psbt, XOnlyPublicKey};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::MultiKey;
use gallium_core::types::ScriptType;
use gallium_hw::{Ask, Driver, Error, Multisig, Prompt, Ui, account_path};
use gallium_nfc::Link;

pub mod card;
mod channel;
#[cfg(feature = "emulator")]
pub mod emulator;
#[cfg(any(test, feature = "mock"))]
#[doc(hidden)]
pub mod mock;
#[cfg(test)]
mod tests;

use card::{Card, Pin, Selected};

/// Device id of Keycard wallets (`gallium_core::types::DEVICES`).
pub const ID: &str = "keycard";

/// Why a card of applet 3.x is turned away.
const VERSION_3_OFF: &str = "this Keycard is of version 3, which cannot prove that it is the card taking your PIN. To use it anyway: Gallium Signer's Settings, Device quirks";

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

/// A Keycard: a BIP32 key on a card, with no screen.
#[derive(Debug, Clone)]
pub struct Keycard<C = Nfc> {
    cards: C,
    /// Keys a card's certificate may be signed by.
    makers: Vec<PublicKey>,
    /// Whether the user accepts cards of applet 3.x, asked at each card:
    /// their genuineness check is not tied to the channel the PIN goes
    /// through.
    version_3: fn() -> bool,
}

impl Keycard {
    pub fn new() -> Keycard {
        let maker = PublicKey::from_slice(&card::MAKER).expect("tested");
        Keycard::with(Nfc, vec![maker])
    }
}

impl Default for Keycard {
    fn default() -> Self {
        Self::new()
    }
}

impl From<card::Error> for Error {
    fn from(e: card::Error) -> Error {
        match e {
            card::Error::Cancelled => Error::Cancelled,
            e => Error::Device(e.to_string()),
        }
    }
}

/// The wallet on a card, its PIN given.
struct Wallet {
    card: Card,
    fingerprint: Fingerprint,
}

/// One signature to ask for.
struct Job {
    input: usize,
    path: DerivationPath,
    digest: Message,
    kind: Kind,
}

enum Kind {
    Ecdsa(PublicKey),
    /// Its internal key.
    Taproot(XOnlyPublicKey),
}

/// Every signature the keys of `fingerprint` are to give.
fn jobs(psbt: &Psbt, fingerprint: Fingerprint) -> Result<Vec<Job>, Error> {
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let partly = |i| {
        Error::Device(format!(
            "input {i} asks for a signature that covers only part of the transaction"
        ))
    };
    let mut jobs = Vec::new();
    for (i, input) in psbt.inputs.iter().enumerate() {
        for (key, (fp, path)) in &input.bip32_derivation {
            if *fp != fingerprint {
                continue;
            }
            let (digest, ty) = psbt
                .sighash_ecdsa(i, &mut cache)
                .map_err(|e| Error::Device(format!("input {i}: {e}")))?;
            if ty != EcdsaSighashType::All {
                return Err(partly(i));
            }
            jobs.push(Job {
                input: i,
                path: path.clone(),
                digest,
                kind: Kind::Ecdsa(*key),
            });
        }
        // Spent by its key alone, as Gallium's own wallets are.
        let Some(internal) = input.tap_internal_key else {
            continue;
        };
        let Some((leaves, (fp, path))) = input.tap_key_origins.get(&internal) else {
            continue;
        };
        if *fp != fingerprint {
            continue;
        }
        if !leaves.is_empty() || input.tap_merkle_root.is_some() {
            return Err(Error::Device(format!(
                "input {i} is a taproot output with scripts, which is not supported"
            )));
        }
        if input.taproot_hash_ty() != Ok(TapSighashType::Default) {
            return Err(partly(i));
        }
        // Every input's coin is signed for, not only this one's.
        let coins = (0..psbt.inputs.len())
            .map(|i| psbt.spend_utxo(i))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Error::Device(format!("the coins spent: {e}")))?;
        let digest = cache
            .taproot_key_spend_signature_hash(i, &Prevouts::All(&coins), TapSighashType::Default)
            .map_err(|e| Error::Device(format!("input {i}: {e}")))?;
        let digest = Message::from_digest(digest.to_byte_array());
        jobs.push(Job {
            input: i,
            path: path.clone(),
            digest,
            kind: Kind::Taproot(internal),
        });
    }
    if jobs.is_empty() {
        return Err(Error::Device(
            "this card holds none of the transaction's keys".into(),
        ));
    }
    Ok(jobs)
}

impl Wallet {
    /// Signs every input with a key of this wallet. The PSBT is changed
    /// only once all signatures are there and good.
    fn sign_psbt(&mut self, psbt: &mut Psbt, ui: &dyn Ui) -> Result<(), Error> {
        let mut signed = psbt.clone();
        let jobs = jobs(psbt, self.fingerprint)?;
        let taproot = |j: &Job| matches!(j.kind, Kind::Taproot(_));
        if !self.card.info().taproot() && jobs.iter().any(taproot) {
            return Err(Error::Device(
                "this Keycard cannot sign for taproot: that takes one with applet 4.0 or later"
                    .into(),
            ));
        }
        for job in jobs {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            let i = job.input;
            // A card has two PINs, each with keys of its own under the same
            // master fingerprint: this is where the other one shows.
            let other = || {
                Error::Device(format!(
                    "input {i}: the card's key at {} is not the transaction's (was the wallet made with another PIN?)",
                    job.path
                ))
            };
            let input = &mut signed.inputs[i];
            match job.kind {
                Kind::Ecdsa(expected) => {
                    let (key, signature) = self.card.sign_ecdsa(&job.path, &job.digest)?;
                    if key != expected {
                        return Err(other());
                    }
                    input.partial_sigs.insert(
                        bitcoin::PublicKey::new(key),
                        bitcoin::ecdsa::Signature {
                            signature,
                            sighash_type: EcdsaSighashType::All,
                        },
                    );
                }
                Kind::Taproot(internal) => {
                    let (key, signature) =
                        self.card.sign_taproot(&job.path, &internal, &job.digest)?;
                    if key.x_only_public_key().0 != internal {
                        return Err(other());
                    }
                    input.tap_key_sig = Some(bitcoin::taproot::Signature {
                        signature,
                        sighash_type: TapSighashType::Default,
                    });
                }
            }
        }
        gallium_hw::check_signatures(&signed)
            .map_err(|i| Error::Device(format!("input {i}: a signature that does not verify")))?;
        *psbt = signed;
        Ok(())
    }
}

impl<C: Cards> Keycard<C> {
    /// Cards from elsewhere than a reader, certified by one of `makers`:
    /// tests and the fuzz target.
    pub fn with(cards: C, makers: Vec<PublicKey>) -> Keycard<C> {
        Keycard {
            cards,
            makers,
            version_3: || false,
        }
    }

    /// Takes cards of applet 3.x where `accepted` says so.
    pub fn accept_version_3(mut self, accepted: fn() -> bool) -> Keycard<C> {
        self.version_3 = accepted;
        self
    }

    /// Waits for a Keycard and checks it.
    fn tap(&self, ui: &dyn Ui) -> Result<Card, Error> {
        ui.prompt(Prompt::Tap);
        let mut found = None;
        let mut pick = |mut link: Box<dyn Link>| {
            let held = link.contactless();
            let wrong = match card::select(&mut *link) {
                Ok(Some(reply)) => match Selected::parse(&reply) {
                    Ok(selected) => {
                        ui.prompt(Prompt::Working);
                        if let Selected::Known(info) = &selected
                            && info.version.0 < 4
                            && !(self.version_3)()
                        {
                            found = Some(Err(card::Error::Unusable(VERSION_3_OFF.into())));
                            return Ok(true);
                        }
                        found = Some(match Card::new(link, selected, &self.makers) {
                            // Taken off, or ✕: the search goes on, or stops.
                            Err(card::Error::Removed) => {
                                ui.prompt(Prompt::Tap);
                                return Err(gallium_nfc::Error::Removed);
                            }
                            Err(card::Error::Cancelled) => {
                                return Err(gallium_nfc::Error::Cancelled);
                            }
                            r => r,
                        });
                        return Ok(true);
                    }
                    Err(_) => "a card that does not answer as Keycards do",
                },
                Ok(None) => "not a Keycard",
                Err(e @ (gallium_nfc::Error::Removed | gallium_nfc::Error::Cancelled)) => {
                    return Err(e);
                }
                Err(_) => "a card that does not answer as Keycards do",
            };
            if held {
                ui.prompt(Prompt::WrongCard(wrong.into()));
            }
            Ok(false)
        };
        self.cards.find(ui, &mut pick).map_err(card::Error::from)?;
        Ok(found.ok_or(Error::Cancelled)??)
    }

    /// The wallet of the card on the reader, its PIN typed on the signer.
    fn open(&self, ui: &dyn Ui) -> Result<Wallet, Error> {
        let mut card = self.tap(ui)?;
        let (mut left, mut again) = (card.tries(), false);
        loop {
            let pin = ui.ask(Ask::Pin {
                left,
                again,
                unproven: card.info().version.0 < 4,
            })?;
            // The card counts no such PIN, so it is not told of it.
            let well_formed =
                pin.len() == card::PIN_LENGTH && pin.bytes().all(|b| b.is_ascii_digit());
            ui.prompt(Prompt::Working);
            match well_formed.then(|| card.pin(&pin)).transpose()? {
                Some(Pin::Right) => break,
                Some(Pin::Wrong(n)) => left = Some(n),
                None => {}
            }
            again = true;
        }
        let fingerprint = card.fingerprint(&DerivationPath::master())?;
        if let Some(wanted) = ui.wallet()
            && wanted != fingerprint
        {
            return Err(Error::Device(format!(
                "this card holds another wallet ({fingerprint}), not {wanted}"
            )));
        }
        Ok(Wallet { card, fingerprint })
    }
}

fn no_screen() -> Error {
    Error::Device("a Keycard has no screen: check addresses on the signer".into())
}

impl<C: Cards> Driver for Keycard<C> {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "Keycard"
    }

    fn present(&self) -> bool {
        let mut found = false;
        self.cards.each(&mut |mut link| {
            found = found
                || matches!(card::select(&mut *link), Ok(Some(r)) if Selected::parse(&r).is_ok());
        });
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
            match script_type {
                ScriptType::P2wpkh | ScriptType::P2shP2wpkh | ScriptType::P2pkh => {}
                ScriptType::P2tr if w.card.info().taproot() => {}
                _ => continue,
            }
            let path = account_path(script_type, network, n);
            let xpub = w.card.xpub(&path)?;
            out.push(Account {
                script_type,
                key: AccountXpub {
                    fingerprint: w.fingerprint,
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
        self.open(ui)?.sign_psbt(psbt, ui)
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
        let (key, signature) = self.open(ui)?.card.sign_ecdsa(path, &digest)?;
        let signature = signature.serialize_compact();
        let secp = Secp256k1::verification_only();
        (0..4u8)
            .find(|id| {
                RecoveryId::from_i32((*id).into())
                    .and_then(|id| RecoverableSignature::from_compact(&signature, id))
                    .and_then(|s| secp.recover_ecdsa(&digest, &s))
                    .is_ok_and(|k| k == key)
            })
            .map(|id| (id, signature))
            .ok_or_else(|| Error::Device("the card's signature does not recover its key".into()))
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        if path.is_empty() || path.into_iter().any(|c| c.is_normal()) {
            return Err(Error::Device(format!("{path} is not a hardened path")));
        }
        // The addresses' keys are two steps below: they must not turn out
        // to be out of the card's reach once coins are there.
        if path.len() + 2 > card::MAX_STEPS {
            return Err(Error::Device(format!(
                "a Keycard derives at most {} steps: it could not sign with the keys below {path}",
                card::MAX_STEPS
            )));
        }
        let mut w = self.open(ui)?;
        let xpub = w.card.xpub(path)?;
        Ok(MultiKey {
            fingerprint: w.fingerprint,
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
        self.open(ui)?.sign_psbt(psbt, ui)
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

/// What a card is, if it is a Keycard (diagnostics): its applet's version
/// and its state. `None` for any other card.
pub fn identify(link: &mut dyn Link) -> Option<String> {
    let reply = card::select(link).ok()??;
    Some(match Selected::parse(&reply) {
        Ok(Selected::Fresh) => "Keycard, not set up".into(),
        Ok(Selected::Known(i)) => format!(
            "Keycard (applet {}.{}), {}",
            i.version.0,
            i.version.1,
            match (i.set_up, i.has_key) {
                (false, _) => "not set up",
                (true, false) => "no key yet",
                (true, true) => "with a key",
            }
        ),
        Err(e) => format!("Keycard; {e}"),
    })
}
