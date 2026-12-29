//! The drivers against Coinkite's card emulator (`ecard.py`), end to end.
//! `make cktap-sim` starts the emulator, as a TAPSIGNER and then as a
//! SATSCARD, and runs this against each; its code is 123456.
//!
//!     emulator tapsigner|satscard SOCKET ROOT_PUBKEY_HEX

use std::str::FromStr;
use std::sync::Mutex;

use bitcoin::bip32::{ChildNumber, DerivationPath};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1};
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, Psbt, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness, absolute, transaction,
};
use gallium_core::types::ScriptType;
use gallium_hw::{Ask, Driver, Error, Prompt, Ui, Zeroizing};
use gallium_hw_cktap::{Satscard, SlotView, Tapsigner};

/// Answers each code question with the next of `codes`.
struct Codes {
    codes: Mutex<Vec<&'static str>>,
    asked: Mutex<Vec<bool>>,
}

impl Codes {
    fn new(codes: &[&'static str]) -> Codes {
        Codes {
            codes: Mutex::new(codes.iter().rev().copied().collect()),
            asked: Mutex::new(Vec::new()),
        }
    }
}

impl Ui for Codes {
    fn prompt(&self, p: Prompt) {
        println!("  card: {p:?}");
    }
    fn cancelled(&self) -> bool {
        false
    }
    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        let Ask::CardCode { again } = what else {
            panic!("asked {what:?}");
        };
        self.asked.lock().unwrap().push(again);
        let c = self.codes.lock().unwrap().pop().ok_or(Error::Cancelled)?;
        Ok(Zeroizing::new(c.to_string()))
    }
}

const CODE: &str = "123456";

fn path(s: &str) -> DerivationPath {
    DerivationPath::from_str(s).unwrap()
}

/// A coin of `amount` paying `spk`, as a parent transaction.
fn parent(spk: ScriptBuf, amount: u64) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::all_zeros(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(amount),
            script_pubkey: spk,
        }],
    }
}

fn tapsigner(socket: std::path::PathBuf, root: PublicKey) {
    let net = Network::Bitcoin;
    let secp = Secp256k1::new();
    let ts = Tapsigner::emulator(socket.clone(), root);

    println!("== a wrong root: the card is refused");
    let other = PublicKey::from_secret_key(
        &secp,
        &bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap(),
    );
    let e = Tapsigner::emulator(socket.clone(), other)
        .accounts(net, &[(ScriptType::P2wpkh, 0)], &Codes::new(&[CODE]))
        .unwrap_err();
    assert!(e.to_string().contains("genuine"), "{e}");

    println!("== accounts (a wrong code first; taproot left out)");
    let ui = Codes::new(&["000000", CODE]);
    let accts = ts
        .accounts(
            net,
            &[
                (ScriptType::P2wpkh, 0),
                (ScriptType::P2tr, 0),
                (ScriptType::P2shP2wpkh, 0),
                (ScriptType::P2wpkh, 1),
            ],
            &ui,
        )
        .unwrap();
    assert_eq!(*ui.asked.lock().unwrap(), [false, true]);
    assert_eq!(accts.len(), 3);
    // Accounts 0 and 1 share their parent.
    assert_eq!(
        accts[0].key.xpub.parent_fingerprint,
        accts[2].key.xpub.parent_fingerprint
    );
    assert_ne!(accts[0].key.xpub, accts[2].key.xpub);
    for a in &accts {
        println!(
            "  {} [{}/{}]{}",
            a.script_type.short(),
            a.key.fingerprint,
            a.key.path,
            a.key.xpub
        );
        assert_eq!(a.key.xpub.depth, 3);
        assert_ne!(a.key.xpub.parent_fingerprint, Default::default());
    }

    println!("== signing test");
    gallium_hw::testing::signing_test(
        &ts,
        net,
        &[(ScriptType::P2wpkh, 0), (ScriptType::P2shP2wpkh, 0)],
        &Codes::new(&[CODE; 6]),
    );

    println!("== multisig key");
    let mk = ts
        .key(net, &path("m/48'/0'/0'/2'"), &Codes::new(&[CODE]))
        .unwrap();
    assert_eq!(mk.fingerprint, accts[0].key.fingerprint);
    assert_eq!(mk.xpub.depth, 4);

    println!("== signing: two native segwit inputs and one nested");
    let fp = accts[0].key.fingerprint;
    let key_at = |i: usize, change: u32, index: u32| {
        let a = &accts[i];
        let x = a
            .key
            .xpub
            .derive_pub(
                &secp,
                &[
                    ChildNumber::from_normal_idx(change).unwrap(),
                    ChildNumber::from_normal_idx(index).unwrap(),
                ],
            )
            .unwrap();
        let full = a.key.path.extend([
            ChildNumber::from_normal_idx(change).unwrap(),
            ChildNumber::from_normal_idx(index).unwrap(),
        ]);
        (x.public_key, full)
    };
    let coins = [(0usize, 0u32, 0u32), (0, 1, 3), (1, 0, 2)];
    let mut parents = Vec::new();
    let mut keys = Vec::new();
    for &(a, change, index) in &coins {
        let (pk, full) = key_at(a, change, index);
        let c = CompressedPublicKey(pk);
        let spk = match accts[a].script_type {
            ScriptType::P2wpkh => Address::p2wpkh(&c, net).script_pubkey(),
            _ => Address::p2shwpkh(&c, net).script_pubkey(),
        };
        parents.push(parent(spk, 50_000 + parents.len() as u64));
        keys.push((pk, full, c));
    }
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: parents
            .iter()
            .map(|p| TxIn {
                previous_output: OutPoint::new(p.compute_txid(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(140_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    for (i, ((pk, full, c), p)) in keys.iter().zip(&parents).enumerate() {
        let pin = &mut psbt.inputs[i];
        pin.witness_utxo = Some(p.output[0].clone());
        pin.non_witness_utxo = Some(p.clone());
        pin.bip32_derivation.insert(*pk, (fp, full.clone()));
        if coins[i].0 == 1 {
            pin.redeem_script = Some(ScriptBuf::new_p2wpkh(&c.wpubkey_hash()));
        }
    }
    ts.sign(&mut psbt, net, &Codes::new(&[CODE])).unwrap();
    for (i, pin) in psbt.inputs.iter().enumerate() {
        assert_eq!(pin.partial_sigs.len(), 1, "input {i}");
    }
    gallium_hw::check_signatures(&psbt).unwrap();

    println!("== a PSBT of another wallet is refused");
    let mut other = psbt.clone();
    for pin in &mut other.inputs {
        pin.partial_sigs.clear();
        let d: Vec<_> = pin
            .bip32_derivation
            .iter()
            .map(|(k, (_, p))| (*k, p.clone()))
            .collect();
        pin.bip32_derivation.clear();
        for (k, p) in d {
            pin.bip32_derivation
                .insert(k, (bitcoin::bip32::Fingerprint::from([1, 2, 3, 4]), p));
        }
    }
    assert!(ts.sign(&mut other, net, &Codes::new(&[CODE])).is_err());

    println!("== message");
    let (pk, full, _) = &keys[0];
    let (rec, sig) = ts
        .sign_message(
            net,
            ScriptType::P2wpkh,
            full,
            b"hello",
            &Codes::new(&[CODE]),
        )
        .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(
        bitcoin::sign_message::signed_msg_hash("hello").to_byte_array(),
    );
    let rs = bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(
        &sig,
        bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(rec as i32).unwrap(),
    )
    .unwrap();
    assert_eq!(secp.recover_ecdsa(&msg, &rs).unwrap(), *pk);

    println!("== no screen");
    assert!(
        ts.show_address(net, ScriptType::P2wpkh, full, &Codes::new(&[]))
            .is_err()
    );
}

fn satscard(socket: std::path::PathBuf, root: PublicKey) {
    let sc = Satscard::emulator(socket, root);
    let secp = Secp256k1::new();

    println!("== read (no code)");
    let info = sc.read(&Codes::new(&[])).unwrap();
    println!(
        "  {} v{} active {} of {}",
        info.ident,
        info.version,
        info.active,
        info.slots.len()
    );
    let SlotView::Sealed {
        addr,
        checked: true,
    } = &info.slots[info.active as usize]
    else {
        panic!("{:?}", info.slots);
    };
    let addr = addr.clone();
    println!("  sealed: {addr}");

    println!("== unseal and sweep keys (a wrong code first)");
    let ui = Codes::new(&["999999", CODE]);
    let keys = sc.keys(&ui, &info.ident, true).unwrap();
    assert_eq!(keys.len(), 1);
    let (slot, k) = &keys[0];
    assert_eq!(*slot, info.active);
    let pk = PublicKey::from_secret_key(&secp, &k.key());
    assert_eq!(
        Address::p2wpkh(&CompressedPublicKey(pk), info.network).to_string(),
        addr
    );

    println!("== read again: the slot is unsealed, the next one unused");
    let after = sc.read(&Codes::new(&[])).unwrap();
    assert_eq!(after.active, info.active + 1);
    assert_eq!(
        after.slots[info.active as usize],
        SlotView::Unsealed { addr: addr.clone() }
    );
    assert_eq!(after.slots[after.active as usize], SlotView::Unused);

    println!("== unsealed keys again, without unsealing");
    let again = sc.keys(&Codes::new(&[CODE]), &info.ident, false).unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].1.key(), k.key());

    println!("== nothing to unseal now");
    assert!(sc.keys(&Codes::new(&[CODE]), &info.ident, true).is_err());
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let [_, kind, socket, root] = &a[..] else {
        panic!("usage: emulator tapsigner|satscard SOCKET ROOT_PUBKEY_HEX");
    };
    let root = PublicKey::from_str(root).expect("root key");
    let socket = std::path::PathBuf::from(socket);
    match kind.as_str() {
        "tapsigner" => tapsigner(socket, root),
        "satscard" => satscard(socket, root),
        k => panic!("{k}?"),
    }
    println!("all passed");
}
