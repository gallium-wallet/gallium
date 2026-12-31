//! A Keycard whose replies are changed or made up, both on the air and
//! behind the encrypted channel, fed to all of the Keycard driver: nothing
//! a card sends may panic, hang or get a bad signature into a PSBT.
//! Compiled and run in Gallium.
//!
//! The input: one byte of choices, then one record for each reply: what to
//! do with it, and a length and data where that needs some. When they are
//! used up the replies are the card's own.
#![no_main]

use std::sync::{Arc, Mutex};

use bitcoin::bip32::{DerivationPath, Fingerprint};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{Network, Psbt};
use gallium_core::types::ScriptType;
use gallium_hw::{Ask, Driver, Error, Prompt, Ui, Zeroizing};
use gallium_hw_keycard::mock::{Mock, Reader};
use gallium_hw_keycard::{Keycard, card, identify};
use libfuzzer_sys::fuzz_target;

const WORDS: &str = "all all all all all all all all all all all all";
const STATUS: [u16; 8] = [
    0x9000, 0x6982, 0x6984, 0x6985, 0x63C1, 0x63C0, 0x6A84, 0x6D00,
];

/// The records left.
struct Changes(Vec<u8>, usize);

impl Changes {
    fn take(&mut self, n: usize) -> &[u8] {
        let from = self.1.min(self.0.len());
        self.1 = (from + n).min(self.0.len());
        &self.0[from..self.1]
    }

    fn apply(&mut self, data: &mut Vec<u8>, sw: &mut u16) {
        let &[what, n] = self.take(2) else { return };
        match what % 8 {
            // Its own data, a byte of it changed.
            1 => {
                let at = usize::from(n) % data.len().max(1);
                let by = self.take(1).first().copied().unwrap_or(1);
                if let Some(b) = data.get_mut(at) {
                    *b ^= by;
                }
            }
            2 => data.truncate(n.into()),
            3 => *sw = STATUS[usize::from(n) % STATUS.len()],
            4 => *data = self.take(n.into()).to_vec(),
            5 => {
                let more = self.take(n.into()).to_vec();
                data.extend(more);
            }
            // As the card sent it.
            _ => {}
        }
    }
}

/// Types a few PINs, the right one last, then gives up.
struct User(Mutex<u8>);

impl Ui for User {
    fn prompt(&self, _: Prompt) {}

    fn cancelled(&self) -> bool {
        false
    }

    fn ask(&self, _: Ask) -> Result<Zeroizing<String>, Error> {
        let mut left = self.0.lock().unwrap();
        *left = left.checked_sub(1).ok_or(Error::Cancelled)?;
        let pin = if *left == 0 { "123456" } else { "000000" };
        Ok(Zeroizing::new(pin.into()))
    }
}

/// A transaction with an input for the key at m/84'/0'/0'/0/0 of whichever
/// wallet has this fingerprint.
fn psbt(fingerprint: Fingerprint, key: bitcoin::secp256k1::PublicKey) -> Psbt {
    use bitcoin::{Amount, ScriptBuf, Transaction, TxIn, TxOut, absolute, transaction};
    let to = ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(key).wpubkey_hash());
    let out = TxOut {
        value: Amount::from_sat(1000),
        script_pubkey: to,
    };
    let mut p = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![out.clone()],
    })
    .unwrap();
    p.inputs[0].witness_utxo = Some(out);
    p.inputs[0]
        .bip32_derivation
        .insert(key, (fingerprint, "84'/0'/0'/0/0".parse().unwrap()));
    p
}

fuzz_target!(|input: &[u8]| {
    let Some((&choice, records)) = input.split_first() else {
        return;
    };
    card::fuzz_reply(records);
    let secp = Secp256k1::new();
    let maker = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let version = [(3, 1), (3, 2), (4, 0), (4, 0)][usize::from(choice >> 6)];
    let reader = |changed: bool| {
        let mut m = Mock::new(version, WORDS, maker);
        if changed {
            let changes = Arc::new(Mutex::new(Changes(records.to_vec(), 0)));
            let air = changes.clone();
            m.tamper = Some(Box::new(move |_, data, sw| {
                changes.lock().unwrap().apply(data, sw);
            }));
            m.air = Some(Box::new(move |_, r| {
                air.lock().unwrap().apply(&mut r.data, &mut r.sw);
            }));
        }
        Reader::new(m)
    };
    let makers = vec![PublicKey::from_secret_key(&secp, &maker)];
    let user = || User(Mutex::new(1 + (choice >> 3 & 7)));
    let k = Keycard::with(reader(true), makers.clone()).accept_version_3(|| true);
    let net = Network::Bitcoin;
    let path = |s: &str| s.parse::<DerivationPath>().unwrap();
    match choice & 7 {
        0 => {
            if let Some(line) = identify(&mut reader(true)) {
                assert!(line.chars().count() <= 200);
            }
        }
        1 => {
            let wanted = ScriptType::ALL.map(|t| (t, 0));
            let _ = k.accounts(net, &wanted, &user());
        }
        2 => {
            let _ = k.key(net, &path("48'/0'/0'/2'"), &user());
        }
        3 => {
            let p = path("84'/0'/0'/0/0");
            let _ = k.sign_message(net, ScriptType::P2wpkh, &p, b"message", &user());
        }
        4 => {
            k.present();
        }
        _ => {
            // What it is to sign, from the card as it is.
            let good = Keycard::with(reader(false), makers).accept_version_3(|| true);
            let at = path("84'/0'/0'/0/0");
            let master = gallium_hw::testing::master(WORDS, net);
            let key = master.derive_priv(&secp, &at).unwrap();
            let fp = master.fingerprint(&secp);
            let before = psbt(fp, key.to_keypair(&secp).public_key());
            let mut p = before.clone();
            match k.sign(&mut p, net, &user()) {
                Ok(()) => gallium_hw::check_signatures(&p).unwrap(),
                Err(_) => assert_eq!(p, before),
            }
            let mut p = before.clone();
            good.sign(&mut p, net, &User(Mutex::new(1))).unwrap();
        }
    }
});
