//! Made-up replies fed to all of the Tangem driver: nothing a card sends
//! may panic, hang or get a bad signature into a PSBT. Compiled and run in
//! Gallium.
//!
//! The input: 32 bytes of key for the parsers behind the encryption, one
//! byte of choices, then the replies, each a status, a length of two bytes
//! and its data. When they are used up the card is gone.
#![no_main]

use std::sync::Mutex;

use bitcoin::bip32::{DerivationPath, Fingerprint};
use bitcoin::{Network, Psbt};
use gallium_core::types::ScriptType;
use gallium_hw::{Ask, Driver, Error, Prompt, Ui, Zeroizing};
use gallium_hw_tangem::{Cards, Pick, Tangem, card};
use gallium_nfc::{Link, Reply};
use libfuzzer_sys::fuzz_target;

const STATUS: [u16; 9] = [
    0x9000, 0x9789, 0x6982, 0x6A86, 0x6A88, 0x6AF1, 0x6AF2, 0x6985, 0x6D00,
];

#[derive(Clone)]
struct MadeUp {
    replies: Vec<u8>,
    at: usize,
    selected: bool,
}

impl MadeUp {
    fn take(&mut self, n: usize) -> &[u8] {
        let from = self.at.min(self.replies.len());
        let to = (from + n).min(self.replies.len());
        self.at = to;
        &self.replies[from..to]
    }
}

impl Link for MadeUp {
    fn transmit(&mut self, _: &[u8]) -> Result<Reply, gallium_nfc::Error> {
        // SELECT works: everything interesting comes after it.
        if !std::mem::replace(&mut self.selected, true) {
            return Ok(Reply {
                data: Vec::new(),
                sw: 0x9000,
            });
        }
        let &[status, hi, lo] = self.take(3) else {
            return Err(gallium_nfc::Error::Removed);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]) % 2048);
        // Mostly successes: refusals end most calls.
        let sw = STATUS.get(usize::from(status)).copied().unwrap_or(0x9000);
        Ok(Reply {
            data: self.take(len).to_vec(),
            sw,
        })
    }
}

/// One card, once: it is not put back.
struct Once(MadeUp);

impl Cards for Once {
    fn find(&self, _: &dyn Ui, pick: Pick) -> Result<(), gallium_nfc::Error> {
        match pick(Box::new(self.0.clone())) {
            Ok(true) => Ok(()),
            Ok(false) => Err(gallium_nfc::Error::Cancelled),
            Err(e) => Err(e),
        }
    }

    fn each(&self, f: &mut dyn FnMut(Box<dyn Link>)) {
        f(Box::new(self.0.clone()));
    }
}

/// Types a few codes, then gives up.
struct User(Mutex<u8>);

impl Ui for User {
    fn prompt(&self, _: Prompt) {}

    fn cancelled(&self) -> bool {
        false
    }

    fn ask(&self, _: Ask) -> Result<Zeroizing<String>, Error> {
        let mut left = self.0.lock().unwrap();
        *left = left.checked_sub(1).ok_or(Error::Cancelled)?;
        Ok(Zeroizing::new(format!("code {left}")))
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
    let Some((key, rest)) = input.split_first_chunk::<32>() else {
        return;
    };
    let Some((&choice, replies)) = rest.split_first() else {
        return;
    };
    gallium_hw_tangem::fuzz_reply(key, replies);
    let link = MadeUp {
        replies: replies.to_vec(),
        at: 0,
        selected: false,
    };
    let user = || User(Mutex::new(choice >> 4));
    let t = Tangem::with(Once(link.clone()));
    let net = Network::Bitcoin;
    let path = |s: &str| s.parse::<DerivationPath>().unwrap();
    match choice & 7 {
        0 => {
            let line = card::identify(&mut link.clone()).unwrap();
            assert!(line.chars().count() <= 200);
        }
        1 => {
            let mut left = choice >> 4;
            let mut ask = || {
                left = left.checked_sub(1)?;
                Some(Zeroizing::new(format!("code {left}")))
            };
            for line in card::inspect(&mut link.clone(), &mut ask).unwrap() {
                assert!(line.len() <= 200 && line.chars().all(|c| (' '..='~').contains(&c)));
            }
        }
        2 => {
            let wanted = [(ScriptType::P2wpkh, 0), (ScriptType::P2pkh, 1)];
            let _ = t.accounts(net, &wanted, &user());
        }
        3 => {
            let _ = t.key(net, &path("87'/0'/0'"), &user());
        }
        4 => {
            let p = path("84'/0'/0'/0/0");
            let _ = t.sign_message(net, ScriptType::P2wpkh, &p, b"message", &user());
        }
        5 => assert!(t.present()),
        _ => {
            // The wallet the same replies show, so that signing is reached.
            let Ok(a) = t.accounts(net, &[(ScriptType::P2wpkh, 0)], &user()) else {
                return;
            };
            let Some(a) = a.first() else { return };
            let before = psbt(a.key.fingerprint, a.key.xpub.public_key);
            let mut p = before.clone();
            match t.sign(&mut p, net, &user()) {
                Ok(()) => gallium_hw::check_signatures(&p).unwrap(),
                Err(_) => assert_eq!(p, before),
            }
        }
    }
});
