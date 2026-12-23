//! The Ledger driver against the Speculos emulator (`make
//! ledger-sim`), running the Bitcoin Test app with the standard test seed:
//! reads the accounts, shows an address, signs a message and a
//! transaction with one input of each kind, and checks every answer
//! against keys worked out here from the same seed. Screens are read and
//! confirmed through Speculos's HTTP API (right button until a screen to
//! approve, then both).
//!
//!     speculos [APDU_PORT] [API_PORT]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness, absolute, transaction,
};
use gallium_core::types::ScriptType;
use gallium_hw::{Driver, Prompt, Ui, account_path};
use gallium_hw_ledger::Ledger;

const SEED: &str = "all all all all all all all all all all all all";
const NET: Network = Network::Testnet;

/// One HTTP request to Speculos's API; the body of the answer.
fn http(port: u16, method: &str, path: &str, body: &str) -> String {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return String::new();
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(req.as_bytes());
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default()
}

/// The texts on the emulator's screen now.
fn screen(api: u16) -> Vec<String> {
    let b = http(api, "GET", "/events?currentscreenonly=true", "");
    b.split("\"text\": \"")
        .skip(1)
        .filter_map(|t| t.split('"').next())
        .map(str::to_string)
        .collect()
}

fn press(api: u16, button: &str) {
    http(
        api,
        "POST",
        &format!("/button/{button}"),
        "{\"action\":\"press-and-release\"}",
    );
}

/// Screens that end a review: both buttons on them approve.
fn approves(texts: &[String]) -> bool {
    let t = texts.join(" ");
    [
        "Approve",
        "Accept",
        "Sign transaction",
        "Sign message",
        "Confirm",
        "Allow",
        "Register account",
    ]
    .iter()
    .any(|w| t.starts_with(w) || t.contains(&format!(" {w}")))
        && !t.contains("Reject")
}

struct TestUi {
    pressing: Arc<AtomicBool>,
}

impl Ui for TestUi {
    fn prompt(&self, p: Prompt) {
        println!("  prompt: {p:?}");
        self.pressing.store(p == Prompt::Confirm, Ordering::Relaxed);
    }

    fn cancelled(&self) -> bool {
        false
    }
}

struct Keys {
    secp: Secp256k1<All>,
    master: Xpriv,
}

impl Keys {
    fn new() -> Keys {
        let seed = bip39::Mnemonic::parse(SEED).unwrap().to_seed("");
        Keys {
            secp: Secp256k1::new(),
            master: Xpriv::new_master(NET, &seed).unwrap(),
        }
    }

    fn path(t: ScriptType, rest: &str) -> DerivationPath {
        DerivationPath::from_str(&format!("m/{}/{rest}", account_path(t, NET, 0))).unwrap()
    }

    fn xpub(&self, path: &DerivationPath) -> Xpub {
        Xpub::from_priv(
            &self.secp,
            &self.master.derive_priv(&self.secp, path).unwrap(),
        )
    }

    fn pubkey(&self, path: &DerivationPath) -> CompressedPublicKey {
        CompressedPublicKey(self.xpub(path).public_key)
    }

    fn address(&self, t: ScriptType, path: &DerivationPath) -> Address {
        let pk = self.pubkey(path);
        match t {
            ScriptType::P2pkh => Address::p2pkh(pk, NET),
            ScriptType::P2shP2wpkh => Address::p2shwpkh(&pk, NET),
            ScriptType::P2wpkh => Address::p2wpkh(&pk, NET),
            ScriptType::P2tr => Address::p2tr(&self.secp, pk.0.x_only_public_key().0, None, NET),
            _ => unreachable!(),
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let apdu: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(9999);
    let api: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(5000);
    let until = Instant::now() + Duration::from_secs(60);
    while screen(api).is_empty() {
        assert!(Instant::now() < until, "Speculos did not start");
        std::thread::sleep(Duration::from_millis(500));
    }

    let ui = TestUi {
        pressing: Arc::new(AtomicBool::new(false)),
    };
    // Walks through each review: right until a screen that approves.
    let pressing = ui.pressing.clone();
    std::thread::spawn(move || {
        let mut last = Vec::new();
        loop {
            std::thread::sleep(Duration::from_millis(300));
            if !pressing.load(Ordering::Relaxed) {
                continue;
            }
            let s = screen(api);
            if s.is_empty() {
                continue;
            }
            if s != last {
                println!("    screen: {}", s.join(" | "));
                last = s.clone();
            }
            if approves(&s) {
                press(api, "both");
            } else {
                press(api, "right");
            }
        }
    });

    let t0 = Instant::now();
    let ledger = Ledger::emulator(apdu);
    let keys = Keys::new();
    let fp = keys.master.fingerprint(&keys.secp);

    let wanted: Vec<(ScriptType, u32)> = ScriptType::ALL.iter().map(|&t| (t, 0)).collect();
    let accounts = ledger.accounts(NET, &wanted, &ui).expect("accounts");
    assert_eq!(accounts.len(), wanted.len(), "every single-key type");
    for a in &accounts {
        assert_eq!(a.key.fingerprint, fp, "fingerprint");
        assert_eq!(
            a.key.xpub,
            keys.xpub(&a.key.path),
            "{:?} key",
            a.script_type
        );
        println!("account {} {}", a.script_type.short(), a.key.xpub);
    }

    for t in ScriptType::ALL {
        let path = Keys::path(t, "0/3");
        let shown = ledger
            .show_address(NET, t, &path, &ui)
            .expect("show address");
        assert_eq!(shown, keys.address(t, &path).to_string(), "{t:?} address");
        println!("address {shown}");
    }

    let path = Keys::path(ScriptType::P2wpkh, "0/0");
    let message = "Gallium test";
    let (recid, compact) = ledger
        .sign_message(NET, ScriptType::P2wpkh, &path, message.as_bytes(), &ui)
        .expect("sign message");
    let hash = bitcoin::sign_message::signed_msg_hash(message);
    let sig = bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(
        &compact,
        bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(i32::from(recid)).unwrap(),
    )
    .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(hash.to_byte_array());
    assert_eq!(
        keys.secp.recover_ecdsa(&msg, &sig).unwrap(),
        keys.pubkey(&path).0,
        "message signature key"
    );
    println!("message signed");

    // One transaction per account type (the Ledger app signs one account
    // per request: inputs of other accounts would be "external").
    for t in ScriptType::ALL {
        let mut psbt = test_psbt(&keys, t);
        ledger.sign(&mut psbt, NET, &ui).expect("sign");
        assert!(
            gallium_core::device::finalize(&mut psbt),
            "every input final"
        );
        println!(
            "signed {} {}",
            t.short(),
            psbt.extract_tx_unchecked_fee_rate().compute_txid()
        );
    }
    // A 2-of-3 with the Ledger as one key, both multisig kinds: its key,
    // registration (on first use), an address on its screen, a
    // transaction with multisig change that it signs and another key
    // completes.
    for st in ScriptType::MULTI {
        use gallium_hw::{Multisig, testing};
        let p = testing::policy(SEED, NET, st);
        let k = ledger.key(NET, &p.keys[0].path, &ui).expect("multisig key");
        assert_eq!(k, p.keys[0], "{} key", st.short());
        let ms = Multisig {
            name: "Gallium test",
            policy: &p,
        };
        let shown = ledger
            .show_multisig_address(NET, ms, false, 3, &ui)
            .expect("multisig address");
        let secp = Secp256k1::verification_only();
        assert_eq!(shown, p.address(&secp, false, 3, NET).unwrap().to_string());
        let mut psbt = testing::psbt(&p, NET);
        ledger
            .sign_multisig(&mut psbt, NET, ms, &ui)
            .expect("sign multisig");
        assert!(psbt.inputs.iter().all(|i| i.partial_sigs.len() == 1));
        assert!(
            testing::cosign(&mut psbt, testing::OTHERS[0], NET),
            "complete"
        );
        println!("multisig {} {shown} signed", st.short());
    }
    gallium_hw::testing::signing_test(&ledger, NET, &wanted, &ui);
    println!("OK Ledger ({:.1}s)", t0.elapsed().as_secs_f32());
    std::process::exit(0);
}

/// Two coins of account type `t` to someone else, change back to `t`.
fn test_psbt(keys: &Keys, t: ScriptType) -> Psbt {
    let paths = [Keys::path(t, "0/0"), Keys::path(t, "0/1")];
    let parent = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([7; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: paths
            .iter()
            .map(|p| TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: keys.address(t, p).script_pubkey(),
            })
            .collect(),
    };
    let ptxid = parent.compute_txid();
    let change = Keys::path(t, "1/0");
    let other = Keys::path(ScriptType::P2wpkh, "0/5");
    let spend = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: (0..2)
            .map(|vout| TxIn {
                previous_output: OutPoint { txid: ptxid, vout },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![
            TxOut {
                value: Amount::from_sat(150_000),
                script_pubkey: keys.address(ScriptType::P2wpkh, &other).script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: keys.address(t, &change).script_pubkey(),
            },
        ],
    };
    let fp = keys.master.fingerprint(&keys.secp);
    let mut psbt = Psbt::from_unsigned_tx(spend).unwrap();
    for (i, p) in paths.iter().enumerate() {
        let input = &mut psbt.inputs[i];
        // As Gallium's builder: the coin for segwit, the parent for all but taproot.
        if t != ScriptType::P2pkh {
            input.witness_utxo = Some(parent.output[i].clone());
        }
        if t != ScriptType::P2tr {
            input.non_witness_utxo = Some(parent.clone());
        }
        let pk = keys.pubkey(p);
        match t {
            ScriptType::P2tr => {
                let x = pk.0.x_only_public_key().0;
                input.tap_internal_key = Some(x);
                input.tap_key_origins.insert(x, (vec![], (fp, p.clone())));
            }
            _ => {
                input.bip32_derivation.insert(pk.0, (fp, p.clone()));
                if t == ScriptType::P2shP2wpkh {
                    input.redeem_script = Some(ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()));
                }
            }
        }
    }
    let pk = keys.pubkey(&change);
    let out = &mut psbt.outputs[1];
    match t {
        ScriptType::P2tr => {
            let x = pk.0.x_only_public_key().0;
            out.tap_internal_key = Some(x);
            out.tap_key_origins.insert(x, (vec![], (fp, change)));
        }
        _ => {
            out.bip32_derivation.insert(pk.0, (fp, change));
            if t == ScriptType::P2shP2wpkh {
                out.redeem_script = Some(ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()));
            }
        }
    }
    psbt
}
