//! The interface between Gallium Signer and a connected hardware wallet
//! (BitBox02, Trezor, Ledger over USB, the Trezor Safe 7 over Bluetooth too; TAPSIGNER and Tangem over NFC). Each device's
//! driver is a crate of its own (`gallium-hw-bitbox`, …) holding its
//! vendor library or protocol; the signer only sees this. Air-gapped QR devices are not drivers: see
//! `gallium-hw-qr`.
//!
//! A driver call is one whole session, run on a worker thread: find the
//! device, wait for it to be unlocked, pair if needed, do the work. On the
//! way it tells the signer what the device waits for ([`Prompt`]), and it
//! gives up soon after the user does ([`Ui::cancelled`]).
//!
//! The device's own screen is the trust anchor: it shows what it signs and
//! the addresses it owns. The signer still reviews every transaction from
//! the PSBT and its own copy of the accounts' public keys, and keeps only
//! signatures for exactly the transaction it reviewed.

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use bitcoin::{Network, Psbt};
use gallium_core::device::Account;
use gallium_core::multisig::{MultiKey, Policy};
use gallium_core::types::ScriptType;
pub use zeroize::Zeroizing;

pub mod proof;
pub mod radio;
pub mod testing;

/// A multisig wallet as a device sees it: its policy and the name it is
/// registered under on devices that keep a list (BitBox02, Ledger; at
/// most 16 plain ASCII characters there).
#[derive(Clone, Copy, Debug)]
pub struct Multisig<'a> {
    pub name: &'a str,
    pub policy: &'a Policy,
}

/// The name a device registers a multisig under: printable ASCII, at
/// most `max` characters (BitBox02 takes 30, Ledger 16).
pub fn device_name(name: &str, max: usize) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .take(max)
        .collect();
    let s = s.trim().to_string();
    if s.is_empty() { "Multisig".into() } else { s }
}

/// What the device waits for; the signer shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    /// None plugged in (yet); the driver keeps looking.
    Connect,
    /// Plugged in and locked: its password or PIN goes in on the device.
    Unlock,
    /// First time on this computer: both screens show this code; the user
    /// confirms on the device if they match.
    Pairing(String),
    /// Talking to the device.
    Working,
    /// The device shows something to check and confirm on its screen.
    Confirm,
    /// The wallet's passphrase goes in on the device.
    Passphrase,
    /// The device asks whether to let this computer connect (or pair):
    /// the user allows it there.
    Allow,
    /// The device's app of this name must be opened on it (Ledger).
    OpenApp(String),
    /// NFC: no reader is plugged in.
    NoReader,
    /// NFC: the system's smart card service is not running (Linux:
    /// pcscd).
    NoReaderService,
    /// NFC: the card goes on the reader (and stays there until done).
    Tap,
    /// NFC: after wrong codes the card makes us wait this many seconds.
    Delay(u32),
    /// NFC: the card on the reader is another kind (what it is, as far as
    /// the driver can tell); the driver keeps waiting for its own.
    WrongCard(String),
    /// Bluetooth: looking for the device; `problem` is why that cannot
    /// work now, if so. `cable`: one plugged in is used too.
    Searching {
        problem: Option<String>,
        cable: bool,
    },
    /// Bluetooth: connecting to the device of this name. The first time
    /// the computer and the device ask the user to pair them.
    Linking(String),
}

/// How a device that can be reached in two ways is connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Usb,
    Bluetooth,
}

/// Something to choose from (see [`Ui::choose`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choice {
    pub title: String,
    pub detail: String,
}

/// A question with several answers, for the user to pick one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Question {
    pub title: String,
    pub choices: Vec<Choice>,
    /// Below the choices.
    pub note: String,
}

/// What a driver needs typed on the signer (see [`Ui::ask`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// Trezor Model One: the device shows its digits scrambled on a 3×3
    /// grid; the answer is the positions clicked on a blank grid, as the
    /// digits of a numpad (7 8 9 top row, 1 2 3 bottom), so this computer
    /// never learns the PIN.
    PinGrid,
    /// The wallet's passphrase, for a device that cannot take it itself
    /// (empty: the standard wallet).
    Passphrase,
    /// First connection to this computer: the 6-digit code the device
    /// shows.
    PairingCode,
    /// An NFC card's code (a SATSCARD's or TAPSIGNER's CVC); `again`
    /// after a wrong one.
    CardCode { again: bool },
    /// A Tangem card's access code (any text its owner chose); `again`
    /// after a wrong one.
    AccessCode { again: bool },
    /// A Tangem card's passcode for signing, if its owner set one;
    /// `again` after a wrong one.
    Passcode { again: bool },
}

/// The signer's side of a driver call.
pub trait Ui: Send + Sync {
    /// The device now waits for this.
    fn prompt(&self, p: Prompt);
    /// The user gave up (✕); the driver stops at the next chance.
    fn cancelled(&self) -> bool;
    /// What [`Ui::cancelled`] reads, for a wait that has no `Ui` at hand.
    fn stop(&self) -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        None
    }
    /// The wallet this call is for, by its master fingerprint (a
    /// multisig's: of the key used); None: one to be read from the
    /// device, any it opens. For devices that hold several, one for each
    /// passphrase.
    fn wallet(&self) -> Option<Fingerprint> {
        None
    }
    /// The way the user chose for this call: no other is used. None: the
    /// driver finds the device, or asks.
    fn via(&self) -> Option<Via> {
        None
    }
    /// Asks the user to type `what` on the signer and waits for it.
    /// [`Error::Cancelled`] when they give up.
    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        let _ = what;
        Err(Error::Device("nothing can be typed here".into()))
    }
    /// Has the user pick one of the question's choices: its place. `None`
    /// once `moot` (asked again and again) says the question no longer
    /// stands; [`Error::Cancelled`] when they give up.
    fn choose(
        &self,
        what: Question,
        moot: &mut dyn FnMut() -> bool,
    ) -> Result<Option<usize>, Error> {
        let _ = (what, moot);
        Err(Error::Device("nothing can be chosen here".into()))
    }
    /// What the driver does from now on, in a few words, for the list
    /// shown while it works; the one before is done.
    fn step(&self, what: &'static str) {
        let _ = what;
    }
    /// The device is used over Bluetooth from now on, or no longer.
    fn bluetooth(&self, on: bool) {
        let _ = on;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("cancelled")]
    Cancelled,
    #[error("declined on the device")]
    Declined,
    #[error("{0}")]
    Device(String),
}

/// Firmware the user should update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldFirmware {
    /// The device's version, as "1.12.1".
    pub version: String,
    /// What updates it.
    pub app: &'static str,
}

/// A kind of hardware wallet (USB or NFC).
pub trait Driver: Send + Sync {
    /// Kept in the wallet file (see `gallium_core::types::DEVICES`).
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    /// Whether one is plugged in (without opening it).
    fn present(&self) -> bool;
    /// Its firmware, if the last call found it old enough to need an
    /// update.
    fn old_firmware(&self) -> Option<OldFirmware> {
        None
    }
    /// Forgets the open wallet with this master fingerprint, if the
    /// driver keeps one open between calls: its passphrase is asked again.
    fn forget(&self, wallet: Fingerprint) {
        let _ = wallet;
    }
    /// The single-key accounts `wanted` (type, number) on `network`, with
    /// their origin (master fingerprint, path). Types the device does not
    /// do are left out.
    fn accounts(
        &self,
        network: Network,
        wanted: &[(ScriptType, u32)],
        ui: &dyn Ui,
    ) -> Result<Vec<Account>, Error>;
    /// Signs the inputs whose keys the device holds, after the user checks
    /// the transaction on the device's screen.
    fn sign(&self, psbt: &mut Psbt, network: Network, ui: &dyn Ui) -> Result<(), Error>;
    /// Whether it signs without showing what (a card): then one
    /// transaction can test all of a wallet's accounts (see [`proof`]).
    fn blind(&self) -> bool {
        false
    }
    /// Shows the address at `path` (full path from the master) on the
    /// device's screen, and returns it as the device worked it out.
    fn show_address(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        ui: &dyn Ui,
    ) -> Result<String, Error>;
    /// Signs `message` ("Bitcoin Signed Message") with the key at `path`
    /// after the user checks it on the device's screen: the recovery id
    /// and the 64-byte compact signature (the signer checks both and makes
    /// the BIP-137 text).
    fn sign_message(
        &self,
        network: Network,
        script_type: ScriptType,
        path: &DerivationPath,
        message: &[u8],
        ui: &dyn Ui,
    ) -> Result<(u8, [u8; 64]), Error> {
        let _ = (network, script_type, path, message, ui);
        Err(Error::Device(format!(
            "{} cannot sign messages here yet",
            self.name()
        )))
    }
    /// The extended public key at `path` (full path from the master; a
    /// BIP48 multisig key), with the master fingerprint: one key of a
    /// multisig.
    fn key(&self, network: Network, path: &DerivationPath, ui: &dyn Ui) -> Result<MultiKey, Error> {
        let _ = (network, path, ui);
        Err(Error::Device(format!(
            "{} cannot be a multisig key here yet",
            self.name()
        )))
    }
    /// Signs the inputs of multisig `ms` the device holds a key of, after
    /// the user checks the transaction there. Devices that keep a list of
    /// multisigs register it first (the user checks its keys there once).
    fn sign_multisig(
        &self,
        psbt: &mut Psbt,
        network: Network,
        ms: Multisig,
        ui: &dyn Ui,
    ) -> Result<(), Error> {
        let _ = (psbt, network, ms, ui);
        Err(Error::Device(format!(
            "{} cannot sign multisig here yet",
            self.name()
        )))
    }
    /// Shows multisig `ms`'s address at `change`/`index` on the device's
    /// screen (registering the multisig first where needed) and returns it.
    fn show_multisig_address(
        &self,
        network: Network,
        ms: Multisig,
        change: bool,
        index: u32,
        ui: &dyn Ui,
    ) -> Result<String, Error> {
        let _ = (network, ms, change, index, ui);
        Err(Error::Device(format!(
            "{} cannot show multisig addresses here yet",
            self.name()
        )))
    }
}

/// The key of a multisig's keys that a device with master fingerprint
/// `fp` holds, by position.
pub fn own_key(policy: &Policy, fp: Fingerprint) -> Option<usize> {
    policy.keys.iter().position(|k| k.fingerprint == fp)
}

/// The standard path of a single-key account: purpose' / coin' / account'.
pub fn account_path(script_type: ScriptType, network: Network, account: u32) -> DerivationPath {
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    let h = |index| ChildNumber::Hardened { index };
    DerivationPath::from(vec![h(script_type.purpose()), h(coin), h(account)])
}

fn p2wsh_of(ws: &bitcoin::Script) -> bitcoin::ScriptBuf {
    bitcoin::ScriptBuf::new_p2wsh(&ws.wscript_hash())
}

/// Checks every signature in the PSBT (ECDSA in `partial_sigs` for
/// P2PKH, P2WPKH, P2SH-P2WPKH and multisig P2WSH / P2SH-P2WSH inputs, taproot key-path in
/// `tap_key_sig`) against the PSBT's own transaction, so a device cannot
/// slip in a signature for anything else, and that it covers all of it
/// (`ALL`, or taproot's `DEFAULT`): any other sighash type would let the
/// outputs or inputs change after the review. Inputs of other kinds are
/// left to the finalizer. The index of the first bad input on failure.
pub fn check_signatures(psbt: &Psbt) -> Result<(), usize> {
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
    let secp = Secp256k1::verification_only();
    let tx = &psbt.unsigned_tx;
    let utxo = |i: usize| -> Option<bitcoin::TxOut> {
        let pin = psbt.inputs.get(i)?;
        pin.witness_utxo.clone().or_else(|| {
            let op = tx.input.get(i)?.previous_output;
            pin.non_witness_utxo
                .as_ref()
                .and_then(|t| t.output.get(op.vout as usize).cloned())
        })
    };
    let utxos: Option<Vec<bitcoin::TxOut>> = (0..tx.input.len()).map(utxo).collect();
    let mut cache = SighashCache::new(tx);
    for (i, pin) in psbt.inputs.iter().enumerate() {
        let Some(spent) = utxo(i) else {
            if pin.partial_sigs.is_empty() && pin.tap_key_sig.is_none() {
                continue;
            }
            return Err(i);
        };
        let spk = &spent.script_pubkey;
        for (pk, sig) in &pin.partial_sigs {
            if sig.sighash_type != EcdsaSighashType::All {
                return Err(i);
            }
            let wpkh_program = if spk.is_p2wpkh() {
                Some(spk.clone())
            } else if spk.is_p2sh() {
                pin.redeem_script.clone().filter(|r| r.is_p2wpkh())
            } else {
                None
            };
            let wsh = if spk.is_p2wsh() {
                pin.witness_script.clone().filter(|w| p2wsh_of(w) == *spk)
            } else if spk.is_p2sh() {
                pin.witness_script.clone().filter(|w| {
                    pin.redeem_script.as_ref().is_some_and(|r| {
                        *r == p2wsh_of(w) && bitcoin::ScriptBuf::new_p2sh(&r.script_hash()) == *spk
                    })
                })
            } else {
                None
            };
            let hash: Option<[u8; 32]> = if let Some(ws) = wsh {
                cache
                    .p2wsh_signature_hash(i, &ws, spent.value, sig.sighash_type)
                    .ok()
                    .map(|h| h.to_byte_array())
            } else if let Some(program) = wpkh_program {
                cache
                    .p2wpkh_signature_hash(i, &program, spent.value, sig.sighash_type)
                    .ok()
                    .map(|h| h.to_byte_array())
            } else if spk.is_p2pkh() {
                cache
                    .legacy_signature_hash(i, spk, sig.sighash_type.to_u32())
                    .ok()
                    .map(|h| h.to_byte_array())
            } else {
                continue;
            };
            let msg = Message::from_digest(hash.ok_or(i)?);
            if secp.verify_ecdsa(&msg, &sig.signature, &pk.inner).is_err() {
                return Err(i);
            }
        }
        if let Some(sig) = &pin.tap_key_sig {
            if !matches!(
                sig.sighash_type,
                TapSighashType::Default | TapSighashType::All
            ) {
                return Err(i);
            }
            let Some(all) = &utxos else { return Err(i) };
            let b = spk.as_bytes();
            let key = (spk.is_p2tr() && b.len() == 34)
                .then(|| XOnlyPublicKey::from_slice(&b[2..]).ok())
                .flatten()
                .ok_or(i)?;
            let hash = cache
                .taproot_key_spend_signature_hash(i, &Prevouts::All(all), sig.sighash_type)
                .map_err(|_| i)?;
            let msg = Message::from_digest(hash.to_byte_array());
            if secp.verify_schnorr(&sig.signature, &msg, &key).is_err() {
                return Err(i);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_paths() {
        assert_eq!(
            account_path(ScriptType::P2wpkh, Network::Bitcoin, 2).to_string(),
            "84'/0'/2'"
        );
        assert_eq!(
            account_path(ScriptType::P2tr, Network::Testnet, 0).to_string(),
            "86'/1'/0'"
        );
    }
}
