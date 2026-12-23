//! The driver against the BitBox02 simulator, end to end: accounts, an
//! address on the screen, signing a PSBT. The simulator confirms every
//! screen by itself and uses a fixed test seed.
//!
//!     cargo run -p gallium-hw-bitbox --features simulator --example simulator [HOST:PORT]

use std::str::FromStr;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, Psbt, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness, absolute, transaction,
};
use gallium_core::types::ScriptType;
use gallium_hw::{Driver, Prompt, Ui};
use gallium_hw_bitbox::BitBox02;

/// The simulator's seed (bitbox-api's tests: "boring mistake dish …").
const XPRV: &str = "xprv9s21ZrQH143K2qxpAMxVdyeza5dUBxY11XbJ7eKvRF51sQyhiFXgmn4P4ALi3Nf6bcG8cmPDvMMEFiAVjtXsqeZ47PJfBJif7uSYycMsx9c";

struct Print;

impl Ui for Print {
    fn prompt(&self, p: Prompt) {
        println!("  device: {p:?}");
    }
    fn cancelled(&self) -> bool {
        false
    }
}

fn path(s: &str) -> DerivationPath {
    DerivationPath::from_str(s).unwrap()
}

/// A 2-of-3 with the simulator as one key, both multisig kinds: its key,
/// registration (on first use), an address on its screen, a transaction
/// with multisig change that it signs and another key completes.
fn multisig(bb: &BitBox02, master: &Xpriv, net: Network) {
    use gallium_hw::{Multisig, testing};
    let secp = Secp256k1::verification_only();
    for st in ScriptType::MULTI {
        println!("== multisig {}", st.short());
        let mine = testing::key_of(master, net, st);
        let k = bb.key(net, &mine.path, &Print).unwrap();
        assert_eq!(k.fingerprint, mine.fingerprint);
        assert_eq!(k.xpub.public_key, mine.xpub.public_key);
        let p = testing::policy_with(k, net, st);
        let ms = Multisig {
            name: "Gallium test",
            policy: &p,
        };
        let shown = bb.show_multisig_address(net, ms, false, 3, &Print).unwrap();
        assert_eq!(shown, p.address(&secp, false, 3, net).unwrap().to_string());
        println!("  {shown}");
        let mut psbt = testing::psbt(&p, net);
        bb.sign_multisig(&mut psbt, net, ms, &Print).unwrap();
        assert!(psbt.inputs.iter().all(|i| i.partial_sigs.len() == 1));
        gallium_hw::check_signatures(&psbt).expect("signatures");
        assert!(
            testing::cosign(&mut psbt, testing::OTHERS[0], net),
            "complete"
        );
        println!("  signed and completed");
    }
    // A multisig without its key: said plainly.
    let p = testing::policy(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        net,
        ScriptType::P2wshMulti,
    );
    let ms = Multisig {
        name: "Not mine",
        policy: &p,
    };
    let e = bb
        .show_multisig_address(net, ms, false, 0, &Print)
        .unwrap_err();
    assert!(e.to_string().contains("none of the multisig"), "{e}");
}

fn main() {
    let endpoint = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:15423".into());
    let pairing = std::env::temp_dir().join("gallium-bitbox-sim.json");
    let _ = std::fs::remove_file(&pairing);
    let bb = BitBox02::simulator(pairing.clone(), &endpoint);
    let secp = Secp256k1::new();
    let master = Xpriv::from_str(XPRV).unwrap();
    let fp = master.fingerprint(&secp);
    let net = Network::Testnet;

    println!("== seed the simulator");
    bb.seed_simulator(&Print).unwrap();

    println!("== accounts");
    let wanted = [
        (ScriptType::P2wpkh, 0),
        (ScriptType::P2tr, 0),
        (ScriptType::P2shP2wpkh, 1),
        (ScriptType::P2pkh, 0),
    ];
    let accounts = bb.accounts(net, &wanted, &Print).unwrap();
    assert_eq!(accounts.len(), 3, "legacy is left out");
    for a in &accounts {
        let want = Xpub::from_priv(&secp, &master.derive_priv(&secp, &a.key.path).unwrap());
        assert_eq!(a.key.fingerprint, fp);
        assert_eq!(a.key.xpub.public_key, want.public_key, "{}", a.key.path);
        assert_eq!(a.key.xpub.chain_code, want.chain_code);
        println!("  {} {} {}", a.script_type.short(), a.key.path, a.key.xpub);
    }

    println!("== a second session pairs without a code");
    bb.accounts(net, &wanted[..1], &Print).unwrap();

    let key_at = |p: &str| {
        let k = master.derive_priv(&secp, &path(p)).unwrap();
        CompressedPublicKey(k.private_key.public_key(&secp))
    };

    println!("== show an address");
    let receive = key_at("84'/1'/0'/0/0");
    let want = Address::p2wpkh(&receive, net).to_string();
    let shown = bb
        .show_address(net, ScriptType::P2wpkh, &path("84'/1'/0'/0/0"), &Print)
        .unwrap();
    assert_eq!(shown, want);
    println!("  {shown}");

    println!("== sign a message");
    let text = "Gallium test message";
    let (recid, compact) = bb
        .sign_message(
            net,
            ScriptType::P2wpkh,
            &path("84'/1'/0'/0/0"),
            text.as_bytes(),
            &Print,
        )
        .unwrap();
    let mut raw = vec![39 + recid];
    raw.extend_from_slice(&compact);
    let sig = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(raw)
    };
    let addr = Address::p2wpkh(&receive, net);
    assert!(gallium_core::message::verify_message(&addr, &sig, text, net).unwrap());
    assert!(!gallium_core::message::verify_message(&addr, &sig, "another", net).unwrap());
    println!("  {sig}");
    let taproot = bb.sign_message(net, ScriptType::P2tr, &path("86'/1'/0'/0/0"), b"x", &Print);
    assert!(taproot.is_err(), "taproot needs BIP-322");

    println!("== sign a PSBT");
    let spk = ScriptBuf::new_p2wpkh(&receive.wpubkey_hash());
    let prev = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_str(&"11".repeat(32)).unwrap(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: spk.clone(),
        }],
    };
    let change = key_at("84'/1'/0'/1/0");
    let elsewhere = key_at("84'/1'/9'/0/0");
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(prev.compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&elsewhere.wpubkey_hash()),
            },
            TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&change.wpubkey_hash()),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
    psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());
    psbt.inputs[0].non_witness_utxo = Some(prev);
    psbt.inputs[0]
        .bip32_derivation
        .insert(receive.0, (fp, path("84'/1'/0'/0/0")));
    psbt.outputs[1]
        .bip32_derivation
        .insert(change.0, (fp, path("84'/1'/0'/1/0")));
    let unsigned = psbt.clone();
    bb.sign(&mut psbt, net, &Print).unwrap();
    assert_eq!(psbt.unsigned_tx, unsigned.unsigned_tx);
    let sig = psbt.inputs[0].partial_sigs[&bitcoin::PublicKey::new(receive.0)];
    let sighash = SighashCache::new(&tx)
        .p2wpkh_signature_hash(0, &spk, Amount::from_sat(100_000), EcdsaSighashType::All)
        .unwrap();
    secp.verify_ecdsa(&Message::from(sighash), &sig.signature, &receive.0)
        .expect("a valid signature");
    println!("  signed: {sig}");

    // What the signer does with it: only signatures, only for this tx.
    let mut reviewed = unsigned;
    let n = gallium_core::device::take_signatures(&mut reviewed, &psbt).unwrap();
    assert_eq!(n, 1);

    multisig(&bb, &master, net);
    println!("== signing test");
    gallium_hw::testing::signing_test(&bb, net, &wanted, &Print);
    let _ = std::fs::remove_file(&pairing);
    println!("== all good");
}
