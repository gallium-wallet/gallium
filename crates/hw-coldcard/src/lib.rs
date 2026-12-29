//! Coldcard (Mk4, Mk5, Q) over USB as a hardware wallet (a [`Driver`]).
//! The code is ours, the protocol is from the device's own firmware,
//! which was read, not copied: `SOURCES.md` says where each part is from.
//!
//! Its USB is off until its owner turns it on, and then only there once
//! its PIN is entered. A Coldcard shows what it signs and the addresses it
//! owns on its screen, and signs nothing without its keys being pressed.
//!
//! Every call is one session ([`Session`]): find it, agree on a key, have
//! its master key sign that, do the work.

use std::time::Duration;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::{Network, NetworkKind, Psbt};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::{MultiKey, Policy};
use gallium_core::types::ScriptType;
use gallium_hw::{Driver, Error, Multisig, Prompt, Ui, account_path};

#[cfg(feature = "emulator")]
pub mod emulator;
pub mod link;
#[cfg(any(test, feature = "mock"))]
#[doc(hidden)]
pub mod mock;
#[cfg(test)]
mod tests;

use link::{BLOCK, Link, REPORT, Reply, Wire, unexpected};

/// Device id of Coldcard wallets (`gallium_core::types::DEVICES`).
pub const ID: &str = "coldcard";

const VENDOR: u16 = 0xd13e;
const PRODUCT: u16 = 0xcc10;

/// Largest transaction a Mk4, Mk5 or Q takes.
pub const MAX_PSBT: usize = 2 * 1024 * 1024;
/// Steps of a path it takes.
pub const MAX_PATH: usize = 12;
/// Keys of a multisig it takes.
pub const MAX_KEYS: usize = 15;
/// Characters of a message it signs.
pub const MESSAGE: std::ops::RangeInclusive<usize> = 2..=240;
/// Characters of a multisig's name it takes, less a space and the four
/// [`setup`] adds.
const MAX_NAME: usize = 20 - 5;
/// Bytes of a multisig's description.
const MAX_SETUP: usize = 4000;

/// How often to look for one that is not plugged in.
const LOOK: Duration = Duration::from_millis(700);
/// How often to ask whether the user has decided.
const POLL: Duration = Duration::from_millis(if cfg!(feature = "mock") { 1 } else { 300 });

/// Where a Coldcard is: on USB ([`Usb`]), or something made up in tests
/// and the fuzz target.
pub trait Port: Send + Sync {
    fn present(&self) -> bool;
    /// `None`: there is none now.
    fn open(&self) -> Result<Option<Box<dyn Wire>>, Error>;
}

/// The first Coldcard plugged into this computer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Usb;

struct Hid(gallium_usb::Hid);

fn device(text: impl Into<String>) -> Error {
    Error::Device(text.into())
}

fn usb(e: gallium_usb::Error) -> Error {
    device(e.to_string())
}

impl Wire for Hid {
    fn send(&mut self, report: &[u8; REPORT]) -> Result<(), Error> {
        self.0.write(report).map(|_| ()).map_err(usb)
    }

    fn receive(&mut self, wait: Duration) -> Result<Vec<u8>, Error> {
        self.0.read(wait).map_err(usb)
    }
}

impl Port for Usb {
    fn present(&self) -> bool {
        gallium_usb::list(VENDOR, PRODUCT).is_ok_and(|l| !l.is_empty())
    }

    fn open(&self) -> Result<Option<Box<dyn Wire>>, Error> {
        let Some(info) = gallium_usb::list(VENDOR, PRODUCT)
            .map_err(usb)?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        let hid = gallium_usb::Hid::open(&info)
            .map_err(|_| device("the Coldcard is in use by another program (close it)"))?;
        Ok(Some(Box::new(Hid(hid))))
    }
}

/// The Coldcard driver.
#[derive(Debug, Clone, Default)]
pub struct Coldcard<P = Usb> {
    port: P,
}

impl Coldcard {
    pub fn new() -> Coldcard {
        Coldcard::with(Usb)
    }
}

/// Coldcard's number for a kind of address.
fn format(t: ScriptType) -> Option<u32> {
    Some(match t {
        ScriptType::P2pkh => 0x01,
        ScriptType::P2wpkh => 0x07,
        ScriptType::P2shP2wpkh => 0x13,
        ScriptType::P2wshMulti => 0x0e,
        ScriptType::P2shP2wshMulti => 0x1a,
        // Its firmware shows such addresses and refuses to spend them.
        ScriptType::P2tr => return None,
    })
}

/// The kinds of single-key account it can spend from.
fn single(t: ScriptType) -> Option<u32> {
    format(t).filter(|_| !ScriptType::MULTI.contains(&t))
}

fn steps(path: &DerivationPath) -> Result<String, Error> {
    if path.len() > MAX_PATH {
        return Err(device(format!(
            "a Coldcard takes paths of at most {MAX_PATH} steps, not {path}"
        )));
    }
    Ok(match path.is_empty() {
        true => "m".into(),
        false => format!("m/{path:#}"),
    })
}

/// Why it would not sign this text, checked here to say so plainly.
pub fn message_problem(message: &[u8]) -> Option<&'static str> {
    if !message.iter().all(|b| matches!(b, b' '..=b'~')) {
        return Some("one line of plain English letters, digits and signs only");
    }
    if !MESSAGE.contains(&message.len()) {
        return Some("from 2 to 240 characters");
    }
    if message.starts_with(b" ") || message.ends_with(b" ") {
        return Some("no space at the start or the end");
    }
    if message.windows(3).any(|w| w == b"   ") {
        return Some("no more than two spaces in a row");
    }
    None
}

/// A multisig as Coldcard's own text file describes it.
fn setup(ms: Multisig) -> Result<String, Error> {
    let kind = match ms.policy.script_type {
        ScriptType::P2wshMulti => "p2wsh",
        ScriptType::P2shP2wshMulti => "p2sh-p2wsh",
        _ => return Err(device("not a multisig")),
    };
    let n = ms.policy.keys.len();
    if n > MAX_KEYS {
        return Err(device(format!(
            "a Coldcard takes multisigs of at most {MAX_KEYS} keys, not {n}"
        )));
    }
    let whose: std::collections::BTreeSet<_> =
        ms.policy.keys.iter().map(|k| k.fingerprint).collect();
    if whose.len() != n {
        return Err(device(
            "a Coldcard takes no multisig with two keys of the same wallet",
        ));
    }
    // It does not keep a second one of the same name, and nothing over USB
    // tells: a few characters that go with the keys keep names apart. A #
    // would start a comment.
    let name = gallium_hw::device_name(ms.name, MAX_NAME).replace('#', "_");
    let tag = sha256::Hash::hash(ms.policy.descriptor().as_bytes()).to_string();
    let name = format!("{name} {}", &tag[..4]);
    let mut text = format!(
        "Name: {name}\nPolicy: {} of {n}\nFormat: {kind}\n",
        ms.policy.threshold
    );
    for k in &ms.policy.keys {
        let fp = k.fingerprint.to_string().to_uppercase();
        text += &format!("Derivation: {}\n{fp}: {}\n", steps(&k.path)?, k.xpub);
    }
    if text.len() > MAX_SETUP {
        return Err(device(
            "this multisig's description is too long for a Coldcard",
        ));
    }
    Ok(text)
}

/// A master fingerprint as its messages have it.
fn number(f: Fingerprint) -> u32 {
    u32::from_le_bytes(f.to_bytes())
}

/// An unlocked Coldcard, on the right network and with the wallet wanted.
struct Session<'a> {
    link: Link<'a>,
    ui: &'a dyn Ui,
    fingerprint: Fingerprint,
}

/// What came of asking the user.
enum Outcome {
    Ready(Reply),
    /// It no longer has the request.
    Gone,
    Failed(String),
}

impl<'a> Session<'a> {
    fn open(wire: Box<dyn Wire>, network: Network, ui: &'a dyn Ui) -> Result<Session<'a>, Error> {
        let mut link = Link::new(wire, ui);
        let (key, fingerprint) = link.agree()?;
        let fingerprint = fingerprint
            .map(Fingerprint::from)
            .ok_or_else(|| device("this Coldcard has no wallet yet: make one on it first"))?;
        let mut s = Session {
            link,
            ui,
            fingerprint,
        };
        let (want, on) = match network {
            Network::Bitcoin => ("BTC", "Bitcoin"),
            Network::Regtest => ("XRT", "Regtest"),
            _ => ("XTN", "Testnet"),
        };
        if s.text(b"blkc", &[])? != want {
            return Err(device(format!(
                "this Coldcard is set to another network: on it, choose {on} in Advanced/Tools > Danger Zone > Testnet Mode"
            )));
        }
        // Whoever holds this session's key holds the wallet's: nobody sits
        // between.
        let master = s.xpub(&DerivationPath::default(), network)?;
        let Reply::Bytes(sig) = s.ask(b"mitm", &[])? else {
            return Err(unexpected(Reply::Okay));
        };
        let secp = Secp256k1::verification_only();
        let signer = sig.split_first().and_then(|(header, rs)| {
            let id = RecoveryId::from_i32(i32::from(header.checked_sub(27)? & 3)).ok()?;
            let sig = RecoverableSignature::from_compact(rs, id).ok()?;
            secp.recover_ecdsa(&Message::from_digest(*key), &sig).ok()
        });
        if signer != Some(master.public_key) || master.fingerprint() != fingerprint {
            return Err(device(
                "the Coldcard's proof of who it is does not fit: something may sit between it and this computer",
            ));
        }
        if let Some(wanted) = ui.wallet()
            && wanted != fingerprint
        {
            return Err(device(format!(
                "this Coldcard has another wallet open [{fingerprint}], not this one's [{wanted}]: is it the right one, and its passphrase entered?"
            )));
        }
        Ok(s)
    }

    /// A command that is answered at once; any refusal is an error.
    fn ask(&mut self, command: &[u8; 4], args: &[&[u8]]) -> Result<Reply, Error> {
        match self.link.call(command, args)? {
            r @ (Reply::Refused | Reply::Busy | Reply::Failed(_) | Reply::Broken(_)) => {
                Err(unexpected(r))
            }
            r => Ok(r),
        }
    }

    fn text(&mut self, command: &[u8; 4], args: &[&[u8]]) -> Result<String, Error> {
        match self.ask(command, args)? {
            Reply::Text(t) => Ok(t),
            r => Err(unexpected(r)),
        }
    }

    fn okay(&mut self, command: &[u8; 4], args: &[&[u8]]) -> Result<(), Error> {
        match self.ask(command, args)? {
            Reply::Okay => Ok(()),
            r => Err(unexpected(r)),
        }
    }

    fn xpub(&mut self, path: &DerivationPath, network: Network) -> Result<Xpub, Error> {
        let x: Xpub = self
            .text(b"xpub", &[steps(path)?.as_bytes()])?
            .parse()
            .map_err(|_| device("Coldcard: a bad public key"))?;
        let last = path.as_ref().last().copied();
        if x.network != NetworkKind::from(network)
            || usize::from(x.depth) != path.len()
            || last.is_some_and(|l| l != x.child_number)
        {
            return Err(device(format!(
                "Coldcard: the key for {path} is another one"
            )));
        }
        Ok(x)
    }

    /// Waits for the user's answer to what is on its screen.
    fn wait(&mut self, command: &[u8; 4]) -> Result<Outcome, Error> {
        self.ui.prompt(Prompt::Confirm);
        let reply = loop {
            match self.link.call(command, &[])? {
                Reply::Okay if self.ui.cancelled() => return Err(Error::Cancelled),
                Reply::Okay => std::thread::sleep(POLL),
                r => break r,
            }
        };
        self.ui.prompt(Prompt::Working);
        match reply {
            // Its words for "there is no request (any more)".
            Reply::Failed(why) if why == "No active request" => Ok(Outcome::Gone),
            Reply::Failed(why) => Ok(Outcome::Failed(why)),
            r @ (Reply::Message(_) | Reply::File { .. }) => Ok(Outcome::Ready(r)),
            r => Err(unexpected(r)),
        }
    }

    /// Puts a file into its memory: its hash, by which the next command
    /// names it.
    fn upload(&mut self, file: &[u8]) -> Result<[u8; 32], Error> {
        let total = u32::try_from(file.len()).map_err(|_| device("too long"))?;
        for (i, block) in file.chunks(BLOCK).enumerate() {
            let offset = (i * BLOCK) as u32;
            let (o, t) = (offset.to_le_bytes(), total.to_le_bytes());
            match self.ask(b"upld", &[&o, &t, block])? {
                Reply::Number(n) if n == offset => {}
                r => return Err(unexpected(r)),
            }
        }
        Ok(sha256::Hash::hash(file).to_byte_array())
    }

    fn download(&mut self, len: u32, sha: [u8; 32]) -> Result<Vec<u8>, Error> {
        let len = len as usize;
        if len > MAX_PSBT {
            return Err(device("Coldcard: its result is too long"));
        }
        let mut file = Vec::with_capacity(len);
        while file.len() < len {
            let (offset, want) = (file.len() as u32, (len - file.len()).min(BLOCK));
            let args = [offset, want as u32, 1].map(u32::to_le_bytes).concat();
            match self.ask(b"dwld", &[&args])? {
                Reply::Bytes(b) if b.len() == want => file.extend(b),
                r => return Err(unexpected(r)),
            }
        }
        if sha256::Hash::hash(&file).to_byte_array() != sha {
            return Err(device("the Coldcard's result came over damaged: try again"));
        }
        Ok(file)
    }

    /// Has it sign `psbt`, which is changed only once every signature is
    /// there and good.
    fn sign(&mut self, psbt: &mut Psbt) -> Result<(), SignError> {
        let ours = |f: &Fingerprint| *f == self.fingerprint;
        let taproot = psbt
            .inputs
            .iter()
            .any(|i| i.tap_key_origins.values().any(|(_, (f, _))| ours(f)));
        if taproot {
            return Err(SignError::Other(device(
                "a Coldcard's firmware does not sign for taproot",
            )));
        }
        let mut paths = psbt.inputs.iter().flat_map(|i| i.bip32_derivation.values());
        if !paths.any(|(f, _)| ours(f)) {
            return Err(SignError::Other(device(
                "this Coldcard holds none of the transaction's keys",
            )));
        }
        // Keys of a multisig in there would have it offer to keep them:
        // that is done apart, with the wallet's name.
        let mut sent = psbt.clone();
        sent.xpub.clear();
        let sent = sent.serialize();
        if sent.len() > MAX_PSBT {
            return Err(SignError::Other(device(
                "this transaction is too large for a Coldcard (more than 2 MB)",
            )));
        }
        let sha = self.upload(&sent)?;
        let len = (sent.len() as u32).to_le_bytes();
        // Signatures only: whether it is complete is told here.
        let flags = 0u32.to_le_bytes();
        self.okay(b"stxn", &[&len, &flags, &sha])?;
        let (len, sha) = match self.wait(b"stok")? {
            Outcome::Ready(Reply::File { len, sha }) => (len, sha),
            Outcome::Ready(r) => return Err(unexpected(r).into()),
            Outcome::Gone => return Err(SignError::Other(stopped())),
            Outcome::Failed(why) if why.contains("Unknown multisig wallet") => {
                return Err(SignError::UnknownMultisig);
            }
            Outcome::Failed(why) => return Err(unexpected(Reply::Failed(why)).into()),
        };
        let got = Psbt::deserialize(&self.download(len, sha)?)
            .map_err(|e| device(format!("Coldcard: a bad signed transaction: {e}")))?;
        let mut signed = psbt.clone();
        let gained = gallium_core::device::take_signatures(&mut signed, &got)
            .map_err(|e| device(format!("Coldcard: {e}")))?;
        if gained == 0 {
            return Err(SignError::Other(device("the Coldcard signed nothing")));
        }
        gallium_hw::check_signatures(&signed).map_err(|i| {
            device(format!(
                "the Coldcard's signature for input {i} does not fit: refused"
            ))
        })?;
        *psbt = signed;
        Ok(())
    }

    /// Whether it keeps a multisig of as many of the same keys.
    fn knows(&mut self, p: &Policy) -> Result<bool, Error> {
        let xor = p.keys.iter().fold(0, |x, k| x ^ number(k.fingerprint));
        let args = [p.threshold as u32, p.keys.len() as u32, xor];
        match self.ask(b"msck", &[&args.map(u32::to_le_bytes).concat()])? {
            Reply::Number(n) => Ok(n != 0),
            r => Err(unexpected(r)),
        }
    }

    /// Has it keep multisig `ms`, after the user checks it there.
    fn enroll(&mut self, ms: Multisig) -> Result<(), Error> {
        let text = setup(ms)?;
        let sha = self.upload(text.as_bytes())?;
        self.okay(b"enrl", &[&(text.len() as u32).to_le_bytes(), &sha])?;
        match self.wait(b"stok")? {
            // Kept, and the request with it gone.
            Outcome::Gone if self.knows(ms.policy)? => Ok(()),
            Outcome::Gone => Err(not_kept()),
            Outcome::Ready(r) => Err(unexpected(r)),
            Outcome::Failed(why) => Err(unexpected(Reply::Failed(why))),
        }
    }

    /// Checks that one of the multisig's keys is this Coldcard's.
    fn holds(&mut self, p: &Policy, network: Network) -> Result<(), Error> {
        let fp = self.fingerprint;
        let i = gallium_hw::own_key(p, fp).ok_or_else(|| {
            device(format!(
                "this Coldcard [{fp}] holds none of the multisig's keys (another passphrase?)"
            ))
        })?;
        let k = &p.keys[i];
        if self.xpub(&k.path, network)?.public_key != k.xpub.public_key {
            return Err(device(format!(
                "the multisig's key [{fp}/{}] is not this Coldcard's",
                k.path
            )));
        }
        Ok(())
    }

    /// Does `work`, which needs it to know multisig `ms`: kept first where
    /// it does not. It only tells how many keys the ones it has are of and
    /// whose, so it can turn out later that this one is not among them.
    fn with_multisig<T>(
        &mut self,
        ms: Multisig,
        network: Network,
        mut work: impl FnMut(&mut Self) -> Result<T, SignError>,
    ) -> Result<T, Error> {
        self.holds(ms.policy, network)?;
        let known = self.knows(ms.policy)?;
        if !known {
            self.enroll(ms)?;
        }
        match work(self) {
            Err(SignError::UnknownMultisig) if known => {
                self.enroll(ms)?;
                work(self).map_err(Error::from)
            }
            r => r.map_err(Error::from),
        }
    }
}

enum SignError {
    UnknownMultisig,
    Other(Error),
}

impl From<Error> for SignError {
    fn from(e: Error) -> SignError {
        SignError::Other(e)
    }
}

impl From<SignError> for Error {
    fn from(e: SignError) -> Error {
        match e {
            SignError::UnknownMultisig => not_kept(),
            SignError::Other(e) => e,
        }
    }
}

fn not_kept() -> Error {
    device(
        "the Coldcard did not keep this multisig: it was refused there, or there is no room left",
    )
}

fn stopped() -> Error {
    device("the Coldcard dropped the request: try again")
}

impl<P: Port> Coldcard<P> {
    /// The driver over another port than USB.
    pub fn with(port: P) -> Coldcard<P> {
        Coldcard { port }
    }

    fn session<T>(
        &self,
        network: Network,
        ui: &dyn Ui,
        work: impl FnOnce(&mut Session) -> Result<T, Error>,
    ) -> Result<T, Error> {
        loop {
            if ui.cancelled() {
                return Err(Error::Cancelled);
            }
            if let Some(wire) = self.port.open()? {
                ui.prompt(Prompt::Working);
                return work(&mut Session::open(wire, network, ui)?);
            }
            ui.prompt(Prompt::Connect);
            std::thread::sleep(LOOK);
        }
    }
}

impl<P: Port> Driver for Coldcard<P> {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "Coldcard"
    }

    fn present(&self) -> bool {
        self.port.present()
    }

    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error> {
        self.session(network, ui, |s| {
            wanted
                .iter()
                .filter(|(t, _)| single(*t).is_some())
                .map(|&(script_type, n)| {
                    let path = account_path(script_type, network, n);
                    let xpub = s.xpub(&path, network)?;
                    Ok(Account {
                        script_type,
                        key: AccountXpub {
                            fingerprint: s.fingerprint,
                            path,
                            xpub,
                        },
                    })
                })
                .collect()
        })
    }

    fn sign(&self, psbt: &mut Psbt, network: Network, ui: &dyn Ui) -> Result<(), Error> {
        self.session(network, ui, |s| s.sign(psbt).map_err(Error::from))
    }

    fn show_address(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        let Some(format) = single(script_type) else {
            return Err(device(format!(
                "a Coldcard does not show {} addresses here",
                script_type.short()
            )));
        };
        self.session(network, ui, |s| {
            let path = steps(path)?;
            let address = s.text(b"show", &[&format.to_le_bytes(), path.as_bytes()])?;
            s.shown(address)
        })
    }

    fn sign_message(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        message: &[u8],
        ui: &dyn Ui,
    ) -> Result<(u8, [u8; 64]), Error> {
        let Some(format) = single(script_type) else {
            return Err(device(format!(
                "a Coldcard signs messages with legacy, nested segwit and segwit addresses, not {}",
                script_type.short()
            )));
        };
        if let Some(rule) = message_problem(message) {
            return Err(device(format!("a Coldcard signs messages of {rule}")));
        }
        self.session(network, ui, |s| {
            let path = steps(path)?;
            let head = [format, path.len() as u32, message.len() as u32];
            let head = head.map(u32::to_le_bytes).concat();
            s.okay(b"smsg", &[&head, path.as_bytes(), message])?;
            match s.wait(b"smok")? {
                Outcome::Ready(Reply::Message(sig)) => {
                    let (header, rs) = sig.split_first_chunk::<1>().expect("65 bytes");
                    if !(27..=42).contains(&header[0]) {
                        return Err(device("Coldcard: a bad message signature"));
                    }
                    Ok(((header[0] - 27) & 3, rs.try_into().expect("64 bytes")))
                }
                Outcome::Ready(r) => Err(unexpected(r)),
                Outcome::Gone => Err(stopped()),
                Outcome::Failed(why) => Err(unexpected(Reply::Failed(why))),
            }
        })
    }

    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        self.session(network, ui, |s| {
            Ok(MultiKey {
                fingerprint: s.fingerprint,
                path: path.clone(),
                xpub: s.xpub(path, network)?,
            })
        })
    }

    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        network: Network,
        ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        self.session(network, ui, |s| {
            s.with_multisig(ms, network, |s| s.sign(psbt))
        })
    }

    fn show_multisig_address(
        &self,
        network: Network,
        ms: Multisig,
        change: bool,
        index: u32,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        let p = ms.policy;
        setup(ms)?;
        let request = multisig_address(p, change, index)?;
        self.session(network, ui, |s| {
            s.with_multisig(ms, network, |s| {
                match s.link.call(b"p2sh", &[&request])? {
                    Reply::Text(address) => Ok(s.shown(address)?),
                    Reply::Failed(why) if why.starts_with("Multisig wallet with those") => {
                        Err(SignError::UnknownMultisig)
                    }
                    r => Err(unexpected(r).into()),
                }
            })
        })
    }
}

impl Session<'_> {
    /// The address on its screen, once the user has put that away.
    fn shown(&mut self, address: String) -> Result<String, Error> {
        match self.wait(b"smok")? {
            Outcome::Gone => Ok(address),
            Outcome::Ready(r) => Err(unexpected(r)),
            Outcome::Failed(why) => Err(unexpected(Reply::Failed(why))),
        }
    }
}

/// What it needs to show a multisig's address: the script, and whose key
/// each in it is, in the script's order.
fn multisig_address(p: &Policy, change: bool, index: u32) -> Result<Vec<u8>, Error> {
    let bad = || device("not an address of this multisig");
    let secp = Secp256k1::verification_only();
    let script = p.witness_script(&secp, change, index).ok_or_else(bad)?;
    let format = format(p.script_type).ok_or_else(bad)?;
    let mut keys = p.derive(&secp, change, index).ok_or_else(bad)?;
    keys.sort_by_key(|(key, ..)| key.to_bytes());
    let mut out = format.to_le_bytes().to_vec();
    out.extend([p.threshold as u8, p.keys.len() as u8]);
    out.extend((script.len() as u16).to_le_bytes());
    out.extend(script.as_bytes());
    for (_, fp, path) in keys {
        steps(&path)?;
        out.push(1 + path.len() as u8);
        out.extend(number(fp).to_le_bytes());
        for c in &path {
            out.extend(u32::from(*c).to_le_bytes());
        }
    }
    Ok(out)
}
