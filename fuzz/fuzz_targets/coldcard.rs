//! A Coldcard whose replies are changed or made up, both on the cable and
//! behind the encryption, fed to all of the Coldcard driver: nothing a
//! device sends may panic, hang or get a bad signature into a PSBT.
//! Compiled and run in Gallium.
//!
//! The input: one byte of choices, then one record for each reply (or
//! report): what to do with it, and a length and data where that needs
//! some. When they are used up the replies are the device's own.
#![no_main]

use std::sync::{Arc, Mutex};

use bitcoin::Network;
use bitcoin::bip32::DerivationPath;
use gallium_core::types::ScriptType;
use gallium_hw::testing::{master, policy, psbt};
use gallium_hw::{Driver, Multisig, Prompt, Ui};
use gallium_hw_coldcard::Coldcard;
use gallium_hw_coldcard::link::Reply;
use gallium_hw_coldcard::mock::{Cable, Mock};
use libfuzzer_sys::fuzz_target;

const WORDS: &str = "all all all all all all all all all all all all";
const NET: Network = Network::Bitcoin;
const KINDS: [&[u8]; 8] = [
    b"okay", b"refu", b"busy", b"err_No active request", b"framauth", b"biny", b"asci",
    b"err_Unknown multisig wallet",
];

/// The records left.
struct Changes(Vec<u8>, usize);

impl Changes {
    fn take(&mut self, n: usize) -> &[u8] {
        let from = self.1.min(self.0.len());
        self.1 = (from + n).min(self.0.len());
        &self.0[from..self.1]
    }

    fn apply(&mut self, data: &mut Vec<u8>) {
        let &[what, n] = self.take(2) else { return };
        match what % 8 {
            // Its own, a byte of it changed.
            1 => {
                let at = usize::from(n) % data.len().max(1);
                let by = self.take(1).first().copied().unwrap_or(1);
                if let Some(b) = data.get_mut(at) {
                    *b ^= by;
                }
            }
            2 => data.truncate(n.into()),
            3 => *data = KINDS[usize::from(n) % KINDS.len()].to_vec(),
            4 => *data = self.take(n.into()).to_vec(),
            5 => {
                let more = self.take(n.into()).to_vec();
                data.extend(more);
            }
            // As the device sent it.
            _ => {}
        }
    }
}

struct User;

impl Ui for User {
    fn prompt(&self, _: Prompt) {}
    fn cancelled(&self) -> bool {
        false
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&choice, records)) = input.split_first() else {
        return;
    };
    let _ = Reply::parse(records);
    let mut m = Mock::new(master(WORDS, NET));
    m.approves = choice & 0x80 == 0;
    let changes = Arc::new(Mutex::new(Changes(records.to_vec(), 0)));
    if choice & 0x40 == 0 {
        m.tamper = Some(Box::new(move |_, r| changes.lock().unwrap().apply(r)));
    } else {
        m.air = Some(Box::new(move |r| changes.lock().unwrap().apply(r)));
    }
    let c = Coldcard::with(Cable::new(m));
    let path = |s: &str| s.parse::<DerivationPath>().unwrap();
    let st = ScriptType::P2wshMulti;
    match choice & 7 {
        0 => {
            let _ = c.accounts(NET, &ScriptType::ALL.map(|t| (t, 0)), &User);
        }
        1 => {
            let _ = c.key(NET, &path("48'/0'/0'/2'"), &User);
        }
        2 => {
            let p = path("84'/0'/0'/0/0");
            let _ = c.sign_message(NET, ScriptType::P2wpkh, &p, b"message", &User);
        }
        3 => {
            let p = path("84'/0'/0'/0/0");
            let _ = c.show_address(NET, ScriptType::P2wpkh, &p, &User);
        }
        n => {
            let policy = policy(WORDS, NET, st);
            let ms = Multisig {
                name: "Vault",
                policy: &policy,
            };
            if n == 4 {
                let _ = c.show_multisig_address(NET, ms, false, 0, &User);
                return;
            }
            let before = psbt(&policy, NET);
            let mut p = before.clone();
            match c.sign_multisig(&mut p, NET, ms, &User) {
                Ok(()) => gallium_hw::check_signatures(&p).unwrap(),
                Err(_) => assert_eq!(p, before),
            }
        }
    }
});
