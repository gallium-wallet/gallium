use std::str::FromStr;

use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute,
};

use crate::builder::{BuildError, CoinChoice, Recipient, SendRequest};
use crate::events::{ChainEvent, TxStatus};
use crate::message::{MessageError, verify_message};
use crate::sign::SoftwareSigner;
use crate::types::{Chain, ScriptType};
use crate::wallet::{AddrId, DEFAULT_COMPARTMENT, Wallet};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn test_wallet() -> Wallet {
    Wallet::from_mnemonic(
        "t",
        Chain::Mainnet,
        ABANDON,
        "",
        &[
            ScriptType::P2wpkh,
            ScriptType::P2tr,
            ScriptType::P2shP2wpkh,
            ScriptType::P2pkh,
        ],
    )
    .unwrap()
}

fn first_receive(w: &Wallet, t: ScriptType) -> AddrId {
    let kc = w
        .keychains()
        .iter()
        .find(|k| k.script_type() == Some(t))
        .unwrap()
        .id;
    w.peek_fresh(kc, false).unwrap()
}

/// A confirmed external transaction paying `sats` to `spk`.
fn fund(w: &mut Wallet, spk: &ScriptBuf, sats: u64, n: u8) -> OutPoint {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([n; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: spk.clone(),
        }],
    };
    let txid = tx.compute_txid();
    w.apply(vec![
        ChainEvent::Tip {
            height: 900_010,
            time: 1_700_000_000,
        },
        ChainEvent::Tx {
            tx,
            parents: vec![],
            status: TxStatus::Confirmed {
                height: 900_000,
                time: 1_700_000_000,
            },
            seen: n as u64,
        },
    ]);
    OutPoint::new(txid, 0)
}

#[test]
fn standard_derivation_vectors() {
    let w = test_wallet();
    let a = |t| w.addr(first_receive(&w, t)).address.to_string();
    assert_eq!(
        a(ScriptType::P2wpkh),
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert_eq!(
        a(ScriptType::P2tr),
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );
    assert_eq!(
        a(ScriptType::P2shP2wpkh),
        "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"
    );
    assert_eq!(a(ScriptType::P2pkh), "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA");
}

#[test]
fn message_roundtrip_all_types() {
    let w = test_wallet();
    for t in [
        ScriptType::P2pkh,
        ScriptType::P2shP2wpkh,
        ScriptType::P2wpkh,
    ] {
        let id = first_receive(&w, t);
        let addr = &w.addr(id).address;
        let sig = w.sign_message(id, "hello").unwrap();
        assert_eq!(
            verify_message(addr, &sig, "hello", w.network()),
            Ok(true),
            "{t:?}"
        );
        assert_eq!(
            verify_message(addr, &sig, "hellO", w.network()),
            Ok(false),
            "{t:?}"
        );
    }
    let tr = first_receive(&w, ScriptType::P2tr);
    assert_eq!(w.sign_message(tr, "x"), Err(MessageError::Taproot));
}

#[test]
fn spend_signs_every_script_type() {
    let mut w = test_wallet();
    let mut coins = Vec::new();
    for (n, t) in ScriptType::ALL.into_iter().enumerate() {
        let spk = w.addr(first_receive(&w, t)).spk.clone();
        coins.push(fund(&mut w, &spk, 100_000, n as u8 + 1));
    }
    assert_eq!(w.total_balance().confirmed, 400_000);
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let draft = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(coins.clone()),
            recipients: vec![Recipient {
                address: dest,
                amount: Some(Amount::from_sat(250_000)),
            }],
            fee_rate: 5.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    assert!(draft.change.is_some());
    let tx = w.sign_draft(&draft, &SoftwareSigner).unwrap();

    // Check every input against the consensus script interpreter.
    let spent = |op: &OutPoint| {
        let i = draft
            .psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| &i.previous_output == op)?;
        Some(draft.prevouts[i].clone())
    };
    tx.verify(spent).expect("signatures valid");

    // Our own verifier accepts it too (all four script types) when it comes
    // back from the server as an unconfirmed transaction.
    let txid = tx.compute_txid();
    w.apply(vec![ChainEvent::Tx {
        tx: tx.clone(),
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 99,
    }]);
    assert!(w.alerts().is_empty(), "{:?}", w.alerts());
    assert!(w.summary(&txid).is_some());

    // Fee matches the estimate within a few vbytes.
    let real_vsize = tx.vsize() as f64;
    assert!(
        (real_vsize - draft.vsize).abs() < 4.0,
        "{real_vsize} vs {}",
        draft.vsize
    );
}

#[test]
fn compartments_are_enforced() {
    let mut w = test_wallet();
    let savings = w.add_compartment("Savings");
    let kc = w.keychains()[0].id;
    let a = w.reveal(kc, false, savings).unwrap();
    let b = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
    let sa = w.addr(a).spk.clone();
    let sb = w.addr(b).spk.clone();
    let ca = fund(&mut w, &sa, 50_000, 1);
    let cb = fund(&mut w, &sb, 500_000, 2);
    let dest = Address::from_str("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
        .unwrap()
        .assume_checked();
    let req = |coins, amount, allow_mixing| SendRequest {
        compartment: savings,
        coins,
        recipients: vec![Recipient {
            address: dest.clone(),
            amount: Some(Amount::from_sat(amount)),
        }],
        fee_rate: 2.0,
        rbf: true,
        allow_mixing,
        policy: Default::default(),
    };

    // Auto never reaches into another compartment.
    assert!(matches!(
        w.build(&req(CoinChoice::Auto, 100_000, false)),
        Err(BuildError::Insufficient { .. })
    ));
    // Manual selection of a foreign coin is refused unless overridden.
    assert!(matches!(
        w.build(&req(CoinChoice::Manual(vec![ca, cb]), 100_000, false)),
        Err(BuildError::OtherCompartment(_))
    ));
    let mixed = w
        .build(&req(CoinChoice::Manual(vec![ca, cb]), 100_000, true))
        .unwrap();
    assert!(mixed.mixed && !mixed.warnings.is_empty());

    // Change returns to the source compartment.
    let d = w.build(&req(CoinChoice::Auto, 20_000, false)).unwrap();
    let tx = w.sign_draft(&d, &SoftwareSigner).unwrap();
    let txid = tx.compute_txid();
    w.apply(vec![ChainEvent::Tx {
        tx,
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 10,
    }]);
    let (vout, _) = d.change.unwrap();
    let change = w.utxo(&OutPoint::new(txid, vout as u32)).unwrap();
    assert_eq!(change.compartment, savings);
    assert_eq!(w.balance(savings).unconfirmed, change.txout.value.to_sat());
    assert_eq!(w.balance(DEFAULT_COMPARTMENT).confirmed, 500_000);
}

#[test]
fn unsolicited_dust_is_frozen() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let dust = fund(&mut w, &spk, 546, 1);
    let ok = fund(&mut w, &spk, 10_000, 2);
    assert!(w.utxo(&dust).unwrap().frozen);
    assert!(!w.utxo(&ok).unwrap().frozen);
    w.set_frozen(dust, false);
    w.recompute();
    assert!(!w.utxo(&dust).unwrap().frozen, "unfreezing sticks");
}

#[test]
fn uncompressed_import_only_legacy() {
    let mut w = test_wallet();
    // Uncompressed WIF (starts with 5).
    let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    assert!(
        w.import_wif(wif, &[ScriptType::P2wpkh], DEFAULT_COMPARTMENT)
            .is_err()
    );
    let kc = w
        .import_wif(wif, &[ScriptType::P2pkh], DEFAULT_COMPARTMENT)
        .unwrap();
    let a = w.addresses().iter().find(|a| a.keychain == kc).unwrap();
    assert_eq!(a.address.to_string(), "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S");
}

/// A wallet with one confirmed 100k sat coin; returns (wallet, coin, its txout).
fn funded() -> (Wallet, OutPoint, TxOut) {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let op = fund(&mut w, &spk, 100_000, 7);
    let txout = w.utxo(&op).unwrap().txout.clone();
    (w, op, txout)
}

fn spend_of(op: OutPoint, sats: u64) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20])),
        }],
    }
}

#[test]
fn forged_spend_of_our_coin_is_rejected() {
    let (mut w, op, _) = funded();
    let mut forged = spend_of(op, 90_000);
    forged.input[0].witness = Witness::from_slice(&[vec![0x30; 71], vec![2; 33]]);
    w.apply(vec![ChainEvent::Tx {
        tx: forged,
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 100,
    }]);
    assert!(w.utxo(&op).is_some(), "coin still ours");
    assert_eq!(w.history().len(), 1);
    assert!(w.alerts().iter().any(|a| a.text.contains("Rejected")));
    assert_eq!(w.alerts().len(), 1, "{:?}", w.alerts());
}

#[test]
fn tampered_parent_is_ignored() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    // Someone else's coin of 1 BTC pays us 0.5 BTC; the server inflates the parent.
    let parent = spend_of(
        OutPoint::new(Txid::from_byte_array([3; 32]), 0),
        100_000_000,
    );
    let mut tx = spend_of(OutPoint::new(parent.compute_txid(), 0), 50_000_000);
    tx.output[0].script_pubkey = spk;
    let mut lie = parent.clone();
    lie.output[0].value = Amount::from_sat(50_000_100);
    w.apply(vec![ChainEvent::Tx {
        tx: tx.clone(),
        parents: vec![lie],
        status: TxStatus::Mempool,
        seen: 1,
    }]);
    assert_eq!(
        w.summary(&tx.compute_txid()).unwrap().fee,
        None,
        "no fee from unverified data"
    );
    assert!(w.alerts().iter().any(|a| a.text.contains("do not match")));
    // The honest parent gives the real fee.
    w.apply(vec![ChainEvent::Tx {
        tx: tx.clone(),
        parents: vec![parent],
        status: TxStatus::Mempool,
        seen: 1,
    }]);
    assert_eq!(w.summary(&tx.compute_txid()).unwrap().fee, Some(50_000_000));
}

#[test]
fn own_transaction_survives_server_drop() {
    let (mut w, op, _) = funded();
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let d = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(vec![op]),
            recipients: vec![Recipient {
                address: dest,
                amount: Some(Amount::from_sat(40_000)),
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let tx = w.sign_draft(&d, &SoftwareSigner).unwrap();
    w.record_own(&tx, &d.prevouts, 50);
    let txid = tx.compute_txid();
    w.apply(vec![ChainEvent::Dropped { txid }]);
    let s = w.summary(&txid).expect("kept");
    assert!(s.server_dropped && s.ours);
    assert!(w.utxo(&op).is_none(), "input stays reserved");
}

#[test]
fn unconfirmed_incoming_is_not_spent_automatically() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let mut tx = spend_of(OutPoint::new(Txid::from_byte_array([5; 32]), 0), 80_000);
    tx.output[0].script_pubkey = spk;
    w.apply(vec![ChainEvent::Tx {
        tx,
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 1,
    }]);
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let mut req = SendRequest {
        compartment: DEFAULT_COMPARTMENT,
        coins: CoinChoice::Auto,
        recipients: vec![Recipient {
            address: dest,
            amount: Some(Amount::from_sat(10_000)),
        }],
        fee_rate: 2.0,
        rbf: true,
        allow_mixing: false,
        policy: Default::default(),
    };
    assert!(matches!(w.build(&req), Err(BuildError::NoCoins)));
    req.policy.spend_unconfirmed = true;
    assert!(w.build(&req).is_ok());
}

#[test]
fn frozen_address_freezes_its_coins() {
    let (mut w, op, _) = funded();
    let addr = w.utxo(&op).unwrap().addr;
    w.set_address_frozen(addr, true);
    assert!(w.utxo(&op).unwrap().frozen);
    // A new payment to the frozen address is frozen too.
    let spk = w.addr(addr).spk.clone();
    let op2 = fund(&mut w, &spk, 50_000, 8);
    assert!(w.utxo(&op2).unwrap().frozen);
    // Unfreezing a single coin does not beat the address freeze.
    w.set_frozen(op2, false);
    assert!(w.utxo(&op2).unwrap().frozen);
    w.set_address_frozen(addr, false);
    assert!(!w.utxo(&op).unwrap().frozen && !w.utxo(&op2).unwrap().frozen);
}

#[test]
fn reveal_order_is_recorded() {
    let mut w = test_wallet();
    let kc = w.keychains()[0].id;
    let a = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
    let b = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
    assert!(w.addr(b).revealed_seq > w.addr(a).revealed_seq);
}
