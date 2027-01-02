use std::str::FromStr;

use bitcoin::bip32::DerivationPath;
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
    test_wallet_full().0
}

/// The secrets of `test_wallet()` (same seed).
fn sec() -> crate::secrets::Secrets {
    test_wallet_full().1
}

fn test_wallet_full() -> (Wallet, crate::secrets::Secrets) {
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
        let sig = w.sign_message(id, "hello", &sec()).unwrap();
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
    assert_eq!(w.sign_message(tr, "x", &sec()), Err(MessageError::Taproot));
}

/// A device's raw signature (recovery id + compact) becomes the same
/// BIP-137 text, and is refused for another message or another address.
#[test]
fn device_message_signature_is_checked() {
    use base64::Engine;
    let w = test_wallet();
    let net = w.network();
    for t in [ScriptType::P2shP2wpkh, ScriptType::P2wpkh] {
        let id = first_receive(&w, t);
        let sig = w.sign_message(id, "hello", &sec()).unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&sig)
            .unwrap();
        let recid = (raw[0] - 27) % 4;
        assert_eq!(
            w.message_signature(id, "hello", recid, &raw[1..], net),
            Ok(sig.clone()),
            "{t:?}"
        );
        assert_eq!(
            w.message_signature(id, "hellO", recid, &raw[1..], net),
            Err(MessageError::Recover)
        );
        let other = first_receive(&w, ScriptType::P2pkh);
        assert!(
            w.message_signature(other, "hello", recid, &raw[1..], net)
                .is_err()
        );
        assert_eq!(
            w.message_signature(id, "hello", 4, &raw[1..], net),
            Err(MessageError::Encoding)
        );
    }
}

/// Passport's base64 answer (Electrum-style header 31–34 for every type)
/// becomes our BIP-137 text; anything else is refused.
#[test]
fn device_message_signature_text() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let w = test_wallet();
    let net = w.network();
    for t in [
        ScriptType::P2pkh,
        ScriptType::P2shP2wpkh,
        ScriptType::P2wpkh,
    ] {
        let id = first_receive(&w, t);
        let sig = w.sign_message(id, "hello\nworld", &sec()).unwrap();
        let mut raw = b64.decode(&sig).unwrap();
        raw[0] = 31 + (raw[0] - 27) % 4;
        let electrum = b64.encode(&raw);
        assert_eq!(
            w.message_signature_text(id, "hello\nworld", &format!(" {electrum}\n"), net),
            Ok(sig.clone()),
            "{t:?}"
        );
        assert_eq!(
            w.message_signature_text(id, "hello", &electrum, net),
            Err(MessageError::Recover)
        );
        assert_eq!(
            w.message_signature_text(id, "hello", "not base64!", net),
            Err(MessageError::Encoding)
        );
        raw[0] = 50;
        assert_eq!(
            w.message_signature_text(id, "hello", &b64.encode(&raw), net),
            Err(MessageError::Header(50))
        );
    }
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
    assert_eq!(draft.change.len(), 1);
    let tx = w
        .sign_draft(&draft, &SoftwareSigner { secrets: &sec() })
        .unwrap();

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
    let tx = w
        .sign_draft(&d, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    let txid = tx.compute_txid();
    w.apply(vec![ChainEvent::Tx {
        tx,
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 10,
    }]);
    let (vout, _) = d.change[0];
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
        w.import_wif(
            wif,
            &[ScriptType::P2wpkh],
            DEFAULT_COMPARTMENT,
            &mut crate::secrets::Secrets::empty()
        )
        .is_err()
    );
    let kc = w
        .import_wif(
            wif,
            &[ScriptType::P2pkh],
            DEFAULT_COMPARTMENT,
            &mut crate::secrets::Secrets::empty(),
        )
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
    let tx = w
        .sign_draft(&d, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    w.record_own(&tx, &d.prevouts, 50);
    let txid = tx.compute_txid();
    w.apply(vec![ChainEvent::Dropped { txid }]);
    let s = w.summary(&txid).expect("kept");
    assert!(s.server_dropped && s.ours);
    assert!(w.utxo(&op).is_none(), "input stays reserved");
}

/// A payment of `sats` to `to`, change in one output.
fn pay(to: &str, sats: Option<u64>, coins: CoinChoice) -> SendRequest {
    SendRequest {
        compartment: DEFAULT_COMPARTMENT,
        coins,
        recipients: vec![Recipient {
            address: Address::from_str(to).unwrap().assume_checked(),
            amount: sats.map(Amount::from_sat),
        }],
        fee_rate: 2.0,
        rbf: true,
        allow_mixing: false,
        policy: Default::default(),
    }
}

const SOMEONE: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

/// What History says a transaction moved: a transfer's amount without its
/// change, from which compartment to which, and how many were paid.
#[test]
fn tx_parts_leave_change_out() {
    let mut w = test_wallet();
    let savings = w.add_compartment("Savings");
    let kc = w.keychains()[0].id;
    let a = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
    let b = w.reveal(kc, false, savings).unwrap();
    let change = w.reveal(kc, true, DEFAULT_COMPARTMENT).unwrap();
    let spk = |w: &Wallet, id: AddrId| w.addr(id).spk.clone();
    let (sa, sb, sc) = (spk(&w, a), spk(&w, b), spk(&w, change));
    let someone = Address::from_str(SOMEONE)
        .unwrap()
        .assume_checked()
        .script_pubkey();
    let coin = fund(&mut w, &sa, 100_000, 1);
    let p = w.tx_parts(&coin.txid).unwrap();
    assert_eq!((p.to_self, p.recipients), (100_000, 0));
    assert_eq!((p.from, p.to), (vec![], vec![DEFAULT_COMPARTMENT]));

    let try_with = |more: Option<OutPoint>, outs: &[(&ScriptBuf, u64)]| {
        let mut w = test_wallet_full().0;
        let savings = w.add_compartment("Savings");
        w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
        w.reveal(kc, false, savings).unwrap();
        w.reveal(kc, true, DEFAULT_COMPARTMENT).unwrap();
        let coin = fund(&mut w, &sa, 100_000, 1);
        let mut tx = spend_of(coin, 1);
        if let Some(op) = more {
            tx.input.push(TxIn {
                previous_output: op,
                ..tx.input[0].clone()
            });
        }
        tx.output = outs
            .iter()
            .map(|(spk, v)| TxOut {
                value: Amount::from_sat(*v),
                script_pubkey: (*spk).clone(),
            })
            .collect();
        let prevouts = vec![
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: someone.clone(),
            };
            tx.input.len()
        ];
        let txid = tx.compute_txid();
        w.record_own(&tx, &prevouts, 5);
        w.tx_parts(&txid).unwrap()
    };
    // To savings, with change.
    let p = try_with(None, &[(&sb, 30_000), (&sc, 69_000)]);
    assert_eq!((p.to_self, p.recipients), (30_000, 0));
    assert_eq!((p.from, p.to), (vec![DEFAULT_COMPARTMENT], vec![savings]));
    // Back to the address it came from: change, as with a single key.
    let p = try_with(None, &[(&sa, 99_000)]);
    assert_eq!((p.to_self, p.to), (0, vec![]));
    // To two others, and a note that pays nobody.
    let note = ScriptBuf::new_op_return([1, 2, 3]);
    let outs = [
        (&someone, 10_000),
        (&someone, 20_000),
        (&note, 0),
        (&sc, 69_000),
    ];
    assert_eq!(try_with(None, &outs).recipients, 2);
    // Somebody else's coin in it: who paid whom is not known.
    let theirs = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
    assert_eq!(try_with(Some(theirs), &outs).recipients, 0);
}

/// A payment a server was given and did not answer: its coins are kept for
/// it, it can be cancelled (also in a watch-only wallet), and a server that
/// has it ends the doubt.
#[test]
fn unsure_payment_keeps_its_coins() {
    let (mut w, op, _) = funded();
    let d = w
        .build(&pay(SOMEONE, Some(40_000), CoinChoice::Auto))
        .unwrap();
    let tx = w
        .sign_draft(&d, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    let txid = tx.compute_txid();
    w.record_unsure(&tx, &d.prevouts, 50);
    assert!(w.summary(&txid).unwrap().server_dropped);
    assert!(w.utxo(&op).is_none(), "coin kept for it");
    // Not "known" to a client after a restart: it reports it once it sees it.
    assert!(w.known_txs().iter().all(|(t, _)| t.compute_txid() != txid));
    assert!(w.bump_options(&txid).replace);
    w.apply(vec![ChainEvent::Tx {
        tx: tx.clone(),
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 60,
    }]);
    assert!(!w.summary(&txid).unwrap().server_dropped);
    // Tried again, unsure again: a server has it all the same.
    w.record_unsure(&tx, &d.prevouts, 70);
    assert!(!w.summary(&txid).unwrap().server_dropped);

    let (full, op, _) = funded();
    let k = &full.keychains()[full.utxo(&op).map(|u| full.addr(u.addr).keychain).unwrap() as usize];
    let crate::keys::KeychainKind::Account {
        xpub,
        path,
        master_fingerprint,
        script_type,
        ..
    } = &k.kind
    else {
        panic!("an account")
    };
    let mut w = Wallet::watch_only("w", full.chain);
    w.add_account_xpub("a", *xpub, path.clone(), *master_fingerprint, *script_type);
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let op = fund(&mut w, &spk, 100_000, 7);
    let d = w
        .build(&pay(SOMEONE, Some(40_000), CoinChoice::Auto))
        .unwrap();
    let tx = d.psbt.unsigned_tx.clone();
    w.record_unsure(&tx, &d.prevouts, 50);
    assert!(w.utxo(&op).is_none());
    let txid = tx.compute_txid();
    assert!(w.bump_options(&txid).replace, "not stuck");
    w.replace(&txid, crate::bump::Replace::Cancel, 5.0, Default::default())
        .expect("cancelled");
}

/// A confirmed payment of ours is reorganised out, and another spend of the
/// same coin confirms: that one stands.
#[test]
fn reorganised_out_for_another() {
    let (mut w, op, _) = funded();
    let coins = || CoinChoice::Manual(vec![op]);
    let ours = w.build(&pay(SOMEONE, Some(40_000), coins())).unwrap();
    let theirs = w.build(&pay(SOMEONE, Some(30_000), coins())).unwrap();
    let confirmed = TxStatus::Confirmed {
        height: 8,
        time: 80,
    };
    let tx = ours.psbt.unsigned_tx.clone();
    let id = tx.compute_txid();
    w.record_own(&tx, &ours.prevouts, 50);
    w.apply(vec![ChainEvent::Status {
        txid: id,
        status: confirmed,
    }]);
    let other = theirs.psbt.unsigned_tx.clone();
    let winner = other.compute_txid();
    w.apply(vec![
        ChainEvent::Tx {
            tx: other,
            parents: vec![],
            status: confirmed,
            seen: 80,
        },
        ChainEvent::Dropped { txid: id },
    ]);
    assert_eq!(w.tx(&id).unwrap().status, TxStatus::Mempool);
    assert!(w.tx(&id).unwrap().conflicted && !w.tx(&winner).unwrap().conflicted);
    let alerts: Vec<&str> = w.alerts().iter().map(|a| a.text.as_str()).collect();
    assert!(
        alerts.len() == 1 && alerts[0].contains("double-spent"),
        "{alerts:?}"
    );
}

/// Signed payments that never went out do not push the change further than
/// a restored wallet looks.
#[test]
fn change_stays_within_the_gap() {
    use crate::wallet::RESTORE_GAP;
    let (mut w, op, _) = funded();
    let req = pay(SOMEONE, Some(40_000), CoinChoice::Manual(vec![op]));
    let index = |w: &Wallet, d: &crate::builder::Draft| match w.addr(d.change[0].1).path {
        crate::keys::AddrPath::Derived { index, .. } => index as usize,
        _ => panic!("derived"),
    };
    for n in 0..RESTORE_GAP {
        let d = w.build(&req).unwrap();
        assert_eq!(index(&w, &d), n);
        assert!(d.warnings.is_empty(), "{:?}", d.warnings);
        w.hand_out_change(&d);
    }
    // All given out: the oldest again, in this payment's compartment.
    let other = w.add_compartment("other");
    w.set_utxos_compartment(&[op], other);
    let mut moved = req.clone();
    moved.compartment = other;
    let d = w.build(&moved).unwrap();
    assert_eq!(index(&w, &d), 0);
    assert!(d.warnings.iter().any(|w| w.contains("restored")));
    w.hand_out_change(&d);
    assert_eq!(w.addr(d.change[0].1).compartment, other);
    // Seen on the network: fresh ones again, counted from there.
    let tx = w
        .sign_draft(&d, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    w.record_own(&tx, &d.prevouts, 50);
    let mut next = moved.clone();
    next.coins = CoinChoice::Auto;
    next.recipients[0].amount = Some(Amount::from_sat(10_000));
    let d = w.build(&next).unwrap();
    assert_eq!(index(&w, &d), RESTORE_GAP);
}

/// How far change goes is judged by what the wallet's keys signed: a
/// history someone made up cannot make a high number look used.
#[test]
fn far_change_by_own_signatures() {
    for t in ScriptType::ALL {
        let mut w = test_wallet();
        let from = first_receive(&w, t);
        let kc = w.addr(from).keychain;
        let spk = w.addr(from).spk.clone();
        let change = |w: &Wallet, n: u32| {
            let mut a = w.addresses().iter();
            a.find(|a| {
                a.keychain == kc
                    && a.path
                        == crate::keys::AddrPath::Derived {
                            change: true,
                            index: n,
                        }
            })
            .map(|a| a.spk.clone())
        };
        let far = |w: &Wallet, n: u32| {
            let last = w.last_signed_change(&w.snapshot("x").cache.unwrap());
            let far = w.far_change(&change(w, n).unwrap(), &last);
            assert!(far.is_none_or(|f| f.index == n && f.last == last.get(&kc).copied()));
            (last.get(&kc).copied(), far.is_some())
        };
        // As a compromised app does: many addresses.
        while change(&w, 60).is_none() {
            w.reveal(kc, true, DEFAULT_COMPARTMENT).unwrap();
        }
        assert_eq!(far(&w, 19), (None, false));
        assert_eq!(far(&w, 20), (None, true));

        // Someone pays change address 50: not signed by us.
        let far_spk = change(&w, 50).unwrap();
        fund(&mut w, &far_spk, 1_000, 9);
        assert_eq!(far(&w, 20), (None, true));

        // Our own payment to change address 5: counted from there.
        fund(&mut w, &spk, 100_000, 7);
        let d = w
            .build(&pay(SOMEONE, Some(40_000), CoinChoice::Auto))
            .unwrap();
        let sign = |n: u32| {
            let mut p = d.psbt.clone();
            p.unsigned_tx.output[d.change[0].0].script_pubkey = change(&w, n).unwrap();
            crate::device::sign(&mut p, &sec(), w.network()).unwrap();
            p.extract_tx_unchecked_fee_rate()
        };
        let (five, mut forged) = (sign(5), sign(6));
        // The same, its change moved after signing.
        forged.output[d.change[0].0].script_pubkey = change(&w, 55).unwrap();
        let (mut w2, _) = Wallet::restore(&w.snapshot("x"), "x").unwrap();
        w.record_own(&five, &d.prevouts, 50);
        assert_eq!(far(&w, 25), (Some(5), false), "{t:?}");
        assert_eq!(far(&w, 26), (Some(5), true), "{t:?}");
        w2.record_own(&forged, &d.prevouts, 50);
        assert_eq!(far(&w2, 20), (None, true), "{t:?}");
        // Nothing readable: as if nothing was used.
        let mut c = w.snapshot("x").cache.unwrap();
        c.txs = "AAAA".into();
        assert!(w.last_signed_change(&c).is_empty());
    }
}

/// A mined coin is not spent before its 100th confirmation.
#[test]
fn mined_coins_mature() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let mut tx = spend_of(OutPoint::null(), 100_000);
    tx.output[0].script_pubkey = spk;
    let op = OutPoint::new(tx.compute_txid(), 0);
    let tip = |height| ChainEvent::Tip { height, time: 1 };
    w.apply(vec![
        tip(1_098),
        ChainEvent::Tx {
            tx,
            parents: vec![],
            status: TxStatus::Confirmed {
                height: 1_000,
                time: 1,
            },
            seen: 1,
        },
    ]);
    let auto = pay(SOMEONE, Some(10_000), CoinChoice::Auto);
    let manual = pay(SOMEONE, Some(10_000), CoinChoice::Manual(vec![op]));
    let confirmed = |w: &Wallet| w.balance(DEFAULT_COMPARTMENT).confirmed;
    assert!(matches!(w.build(&auto), Err(BuildError::NoCoins)));
    let e = w.build(&manual).unwrap_err();
    assert!(e.to_string().contains("from block 1100 on"), "{e}");
    assert_eq!(confirmed(&w), 0);
    w.apply(vec![tip(1_099)]);
    assert!(w.build(&auto).is_ok() && w.build(&manual).is_ok());
    assert_eq!(confirmed(&w), 100_000);
}

/// Larger than nodes pass on: refused, and said.
#[test]
fn too_large_for_the_network() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let mut tx = spend_of(OutPoint::new(Txid::from_byte_array([1; 32]), 0), 10_000);
    tx.output = vec![
        TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: spk,
        };
        1_600
    ];
    w.apply(vec![ChainEvent::Tx {
        tx,
        parents: vec![],
        status: TxStatus::Confirmed { height: 1, time: 1 },
        seen: 1,
    }]);
    let max = |coins| pay(SOMEONE, None, coins);
    assert!(matches!(
        w.build(&max(CoinChoice::Auto)),
        Err(BuildError::TooLarge { inputs: 1_600, .. })
    ));
    let some: Vec<_> = w.utxos().take(1_400).map(|u| u.outpoint).collect();
    let d = w.build(&max(CoinChoice::Manual(some))).unwrap();
    let mut p = d.psbt.clone();
    crate::device::sign(&mut p, &sec(), w.network()).unwrap();
    let tx = w.finish_signed(&d, p).unwrap();
    assert!(tx.weight().to_wu() <= 400_000);
}

/// Addresses of witness versions without rules: paid, with a warning here
/// and on the signer.
#[test]
fn unknown_witness_versions_are_said() {
    let (w, _, _) = funded();
    let build = |to: &str| {
        let d = w.build(&pay(to, Some(40_000), CoinChoice::Auto)).unwrap();
        let r = crate::device::review(&d.psbt, &sec(), w.network()).unwrap();
        let said = d.warnings.iter().any(|w| w.contains("no rules for yet"));
        assert_eq!(said, r.outputs.iter().any(|o| o.no_rules), "{to}");
        said
    };
    // BIP350's examples: version 16 and 2; and a version 1 of two bytes.
    assert!(build("BC1SW50QGDZ25J"));
    assert!(build("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs"));
    assert!(build("bc1pfeessrawgf"));
    assert!(!build(SOMEONE));
    assert!(!build(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    ));
}

/// A key made for a test network is not taken into a real wallet.
#[test]
fn keys_of_another_network_refused() {
    let mut w = test_wallet();
    let r = w.import_wif(
        "cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy",
        &[ScriptType::P2wpkh],
        DEFAULT_COMPARTMENT,
        &mut crate::secrets::Secrets::empty(),
    );
    assert!(r.unwrap_err().to_string().contains("another network"));
}

/// Finished inputs keep what they spend, their signature and unknown
/// fields only (BIP174).
#[test]
fn final_inputs_are_cleared() {
    for t in ScriptType::ALL {
        let mut w = test_wallet();
        let spk = w.addr(first_receive(&w, t)).spk.clone();
        fund(&mut w, &spk, 100_000, 7);
        let d = w
            .build(&pay(SOMEONE, Some(40_000), CoinChoice::Auto))
            .unwrap();
        let mut p = d.psbt.clone();
        let key = bitcoin::psbt::raw::Key {
            type_value: 0xf0,
            key: vec![1],
        };
        p.inputs[0].unknown.insert(key, vec![2]);
        let before = p.inputs[0].clone();
        crate::device::sign(&mut p, &sec(), w.network()).unwrap();
        // The app's copy still has them: gone after merging too.
        let mut app = d.psbt.clone();
        assert!(crate::device::merge(&mut app, p.clone()).unwrap().complete);
        for p in [p, app] {
            let i = &p.inputs[0];
            assert!(i.final_script_sig.is_some() || i.final_script_witness.is_some());
            let want = bitcoin::psbt::Input {
                non_witness_utxo: before.non_witness_utxo.clone(),
                witness_utxo: before.witness_utxo.clone(),
                unknown: before.unknown.clone(),
                final_script_sig: i.final_script_sig.clone(),
                final_script_witness: i.final_script_witness.clone(),
                ..Default::default()
            };
            assert_eq!(*i, want, "{t:?}");
        }
    }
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

/// Ten more addresses: on the chain asked for only, watched, saved, and
/// not what the next receive address or change is taken from.
#[test]
fn more_addresses_on_request() {
    let mut w = test_wallet();
    let accounts = w.derived_accounts();
    assert!(accounts > 0 && !w.beyond_restore(false));
    let kc = w.keychains()[0].id;
    let next = [false, true].map(|c| w.peek_fresh(kc, c));
    let count = |w: &Wallet, change| {
        let of = |a: &&crate::wallet::AddressInfo| a.is_change() == change;
        w.addresses().iter().filter(of).count()
    };
    let (receive, change) = (count(&w, false), count(&w, true));
    let version = w.version();
    assert!(w.derive_more(false, 10));
    assert!(w.version() != version);
    assert_eq!(count(&w, false), receive + 10 * accounts);
    assert_eq!(count(&w, true), change);
    assert_eq!(w.watched_scripts().len(), w.addresses().len());
    assert_eq!([false, true].map(|c| w.peek_fresh(kc, c)), next);
    assert!(w.beyond_restore(false) && !w.beyond_restore(true));
    let (back, _) = Wallet::restore(&w.snapshot("demo"), "demo").unwrap();
    assert_eq!(count(&back, false), receive + 10 * accounts);
    let mut keys = Wallet::watch_only("w", Chain::Mainnet);
    assert!(!keys.derive_more(false, 10));
}

/// Counts in wallet data above the limits are refused before anything is
/// derived (S12: a crafted file made opening it hang).
#[test]
fn restore_refuses_huge_counts() {
    use crate::wallet::{MAX_DERIVED, MAX_GAP_LIMIT};
    let (w, _) = Wallet::demo(Chain::Mainnet);
    let d = w.snapshot("demo");
    let mut big = d.clone();
    big.gap_limit = MAX_GAP_LIMIT + 1;
    assert!(Wallet::restore(&big, "demo").is_err());
    let mut big = d.clone();
    big.keychains[0].derived[1] = MAX_DERIVED + 1;
    assert!(Wallet::restore(&big, "demo").is_err());
    let mut big = d.clone();
    big.keychains[0].derived[0] = u32::MAX;
    assert!(Wallet::restore(&big, "demo").is_err());
    let mut ok = d;
    ok.gap_limit = MAX_GAP_LIMIT;
    assert!(Wallet::restore(&ok, "demo").is_ok());
}

#[test]
fn snapshot_roundtrip() {
    let (mut w, secrets) = Wallet::demo(Chain::Mainnet);
    let savings = w.compartments()[1].id;
    let kc = w.keychains()[1].id; // taproot
    let a = w.reveal(kc, false, savings).unwrap();
    w.set_address_label(a, "from Alice");
    let spk = w.addr(a).spk.clone();
    let op = fund(&mut w, &spk, 70_000, 1);
    let ext = w
        .addresses()
        .iter()
        .find(|x| x.path == crate::keys::AddrPath::Imported)
        .unwrap()
        .spk
        .clone();
    let op2 = fund(&mut w, &ext, 30_000, 2);
    w.set_frozen(op2, true);
    w.set_tx_label(op.txid, "salary");
    w.add_compartment("Cold");

    let json = serde_json::to_string(&w.snapshot("demo")).unwrap();
    let d: crate::persist::WalletData = serde_json::from_str(&json).unwrap();
    let (r, migrated) = Wallet::restore(&d, "demo").unwrap();
    assert!(migrated.is_none());
    assert!(r.has_seed());
    // No secrets in the wallet data.
    assert!(
        !json.contains("xprv") && !json.contains(secrets.mnemonic.as_deref().unwrap().as_str())
    );
    assert_eq!(r.addresses().len(), w.addresses().len());
    // Same addresses with the same metadata (internal order may differ).
    let meta = |w: &Wallet| {
        let mut v: Vec<_> = w
            .addresses()
            .iter()
            .map(|a| {
                (
                    a.address.to_string(),
                    a.compartment,
                    a.label.clone(),
                    a.revealed,
                    a.revealed_seq,
                    a.frozen,
                )
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(meta(&r), meta(&w));
    assert_eq!(r.history().len(), 2);
    assert_eq!(r.balance(savings).confirmed, 70_000);
    assert!(r.utxo(&op2).unwrap().frozen);
    assert_eq!(r.summary(&op.txid).unwrap().label, "salary");
    assert_eq!(r.compartments().len(), w.compartments().len());
    // The restored wallet can still sign.
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let mut r = r;
    let d2 = r
        .build(&SendRequest {
            compartment: savings,
            coins: CoinChoice::Auto,
            recipients: vec![Recipient {
                address: dest,
                amount: Some(Amount::from_sat(20_000)),
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    r.sign_draft(&d2, &SoftwareSigner { secrets: &secrets })
        .unwrap();

    // A cache from another backend is dropped, not mixed in.
    let (other, _) = Wallet::restore(&d, "electrum:example:50002").unwrap();
    assert!(other.history().is_empty());
    assert_eq!(other.addresses().len(), w.addresses().len());
}

#[test]
fn device_review_works_from_the_psbt_alone() {
    let (mut w, op, _) = funded();
    // A second coin, taproot, so both kinds of derivation info are used.
    let tr = w.addr(first_receive(&w, ScriptType::P2tr)).spk.clone();
    let op2 = fund(&mut w, &tr, 60_000, 9);
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let d = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(vec![op, op2]),
            recipients: vec![Recipient {
                address: dest.clone(),
                amount: Some(Amount::from_sat(70_000)),
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let s = sec();
    let r = crate::device::review(&d.psbt, &s, w.network()).unwrap();
    assert_eq!(r.fee, d.fee, "fee from the parents in the PSBT");
    assert!(r.inputs.iter().all(|i| i.ours.is_some()));
    assert_eq!(r.sending(), 70_000, "only the recipient leaves");
    let change: Vec<_> = r.outputs.iter().filter(|o| o.change).collect();
    assert_eq!(change.len(), 1);
    assert!(change[0].ours.as_ref().unwrap().starts_with("m/"));
    assert_eq!(r.to_self(), 0);

    // Another seed does not own these inputs and sees no change.
    let (_, other) = Wallet::demo(Chain::Mainnet);
    let r2 = crate::device::review(&d.psbt, &other, w.network()).unwrap();
    assert!(r2.inputs.iter().all(|i| i.ours.is_none()));
    assert!(r2.outputs.iter().all(|o| o.ours.is_none() && !o.change));

    // A change path that does not derive to the output is not change.
    let mut lie = d.psbt.clone();
    for o in &mut lie.outputs {
        for (_, path) in o.bip32_derivation.values_mut() {
            *path = DerivationPath::from_str("m/84'/0'/0'/1/999").unwrap();
        }
        for (_, (_, path)) in o.tap_key_origins.values_mut() {
            *path = DerivationPath::from_str("m/86'/0'/0'/1/999").unwrap();
        }
    }
    let r3 = crate::device::review(&lie, &s, w.network()).unwrap();
    assert!(r3.outputs.iter().all(|o| o.ours.is_none()));

    // A payment to one of our own receive addresses is proven ours, and
    // is not change: nothing leaves the wallet but the fee.
    let own = w
        .addr(first_receive(&w, ScriptType::P2wpkh))
        .address
        .clone();
    let d4 = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(vec![op, op2]),
            recipients: vec![Recipient {
                address: own.clone(),
                amount: Some(Amount::from_sat(70_000)),
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let r4 = crate::device::review(&d4.psbt, &s, w.network()).unwrap();
    assert_eq!(r4.sending(), 0);
    assert_eq!(r4.to_self(), 70_000);
    let to_own = r4
        .outputs
        .iter()
        .find(|o| o.address == own.to_string())
        .unwrap();
    assert!(!to_own.change && to_own.ours.as_ref().unwrap().contains("/0/"));

    // Faked amounts: a parent that is not the real one is refused.
    let mut fake = d.psbt.clone();
    for i in &mut fake.inputs {
        if let Some(p) = &mut i.non_witness_utxo {
            p.output[0].value = Amount::from_sat(1);
        }
    }
    assert!(matches!(
        crate::device::review(&fake, &s, w.network()),
        Err(crate::device::DeviceError::ParentMismatch(_))
    ));
    // And a missing parent for a non-taproot input too.
    let mut bare = d.psbt.clone();
    for i in &mut bare.inputs {
        i.non_witness_utxo = None;
    }
    assert!(matches!(
        crate::device::review(&bare, &s, w.network()),
        Err(crate::device::DeviceError::MissingParent(_))
    ));
}

/// A hardware wallet's review (its accounts' public keys only) sees what
/// the seed's own review sees; its signatures are taken back only for the
/// reviewed transaction.
#[test]
fn hardware_review_from_public_keys_and_signatures_back() {
    use crate::device::{AccountXpub, review_accounts, take_signatures};
    let (mut w, op, _) = funded();
    let tr = w.addr(first_receive(&w, ScriptType::P2tr)).spk.clone();
    let op2 = fund(&mut w, &tr, 60_000, 9);
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let d = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(vec![op, op2]),
            recipients: vec![Recipient {
                address: dest,
                amount: Some(Amount::from_sat(70_000)),
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let s = sec();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let master = *s.master.as_deref().unwrap();
    let accounts: Vec<AccountXpub> = ["m/84'/0'/0'", "m/86'/0'/0'"]
        .iter()
        .map(|p| {
            let path = DerivationPath::from_str(p).unwrap();
            AccountXpub {
                fingerprint: master.fingerprint(&secp),
                xpub: bitcoin::bip32::Xpub::from_priv(
                    &secp,
                    &master.derive_priv(&secp, &path).unwrap(),
                ),
                path,
            }
        })
        .collect();
    let public = review_accounts(&d.psbt, &accounts, w.network(), &[]).unwrap();
    let private = crate::device::review(&d.psbt, &s, w.network()).unwrap();
    assert_eq!(public.fee, private.fee);
    assert_eq!(public.sending(), 70_000);
    assert!(public.inputs.iter().all(|i| i.ours.is_some()));
    let flags = |r: &crate::device::Review| -> Vec<_> {
        r.outputs
            .iter()
            .map(|o| (o.ours.clone(), o.change))
            .collect()
    };
    assert_eq!(flags(&public), flags(&private));
    // Only the native segwit account: the taproot coin is not ours.
    let one = review_accounts(&d.psbt, &accounts[..1], w.network(), &[]).unwrap();
    assert_eq!(one.inputs.iter().filter(|i| i.ours.is_some()).count(), 1);

    // The device signs its copy; the signatures come back.
    let mut signed = d.psbt.clone();
    assert_eq!(
        crate::device::sign(&mut signed, &s, w.network()).unwrap(),
        2
    );
    let mut mine = d.psbt.clone();
    assert_eq!(take_signatures(&mut mine, &signed).unwrap(), 2);
    assert!(crate::device::finalize(&mut mine));
    // Another transaction's signatures are refused.
    let mut other = signed.clone();
    other.unsigned_tx.output[0].value = Amount::from_sat(1);
    let mut mine = d.psbt.clone();
    assert!(take_signatures(&mut mine, &other).is_err());
    assert!(mine.inputs.iter().all(|i| i.final_script_witness.is_none()));
}

#[test]
fn change_can_be_split_into_several_outputs() {
    let (mut w, op, _) = funded();
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let req = |n: u32, amount: u64| SendRequest {
        compartment: DEFAULT_COMPARTMENT,
        coins: CoinChoice::Manual(vec![op]),
        recipients: vec![Recipient {
            address: dest.clone(),
            amount: Some(Amount::from_sat(amount)),
        }],
        fee_rate: 2.0,
        rbf: true,
        allow_mixing: false,
        policy: crate::builder::SendPolicy {
            change_outputs: n,
            ..Default::default()
        },
    };
    let one = w.build(&req(1, 30_000)).unwrap();
    let three = w.build(&req(3, 30_000)).unwrap();
    assert_eq!(one.change.len(), 1);
    assert_eq!(three.change.len(), 3);
    // Three distinct fresh change addresses, each above dust.
    let mut addrs: Vec<_> = three.change.iter().map(|(_, a)| *a).collect();
    addrs.sort();
    addrs.dedup();
    assert_eq!(addrs.len(), 3);
    let outs = &three.psbt.unsigned_tx.output;
    let parts: Vec<u64> = three
        .change
        .iter()
        .map(|(v, _)| outs[*v].value.to_sat())
        .collect();
    assert!(parts.iter().all(|&p| p >= 294), "{parts:?}");
    // Same money in and out: the two extra outputs only cost fee.
    let total = |d: &crate::builder::Draft| -> u64 {
        d.psbt
            .unsigned_tx
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum::<u64>()
            + d.fee
    };
    assert_eq!(total(&one), 100_000);
    assert_eq!(total(&three), 100_000);
    assert!(three.fee > one.fee);
    assert!(three.warnings.iter().all(|w| !w.contains("split")));
    // The signer proves every change output is ours.
    let r = crate::device::review(&three.psbt, &sec(), w.network()).unwrap();
    assert_eq!(r.outputs.iter().filter(|o| o.change).count(), 3);
    assert_eq!(r.sending(), 30_000);
    // Signed and given up, any number of times: the next one's change goes
    // to the same addresses.
    for _ in 0..10 {
        let mut p = three.psbt.clone();
        crate::device::sign(&mut p, &sec(), w.network()).unwrap();
        w.finish_signed(&three, p).unwrap();
        let next = w.build(&req(3, 30_000)).unwrap();
        assert!(next.change.iter().all(|(_, a)| addrs.contains(a)));
    }
    // Sent, all three are used, in the payment's compartment.
    w.hand_out_change(&three);
    assert!(addrs.iter().all(|&a| w.addr(a).revealed));
    let next = w.build(&req(3, 30_000)).unwrap();
    assert!(next.change.iter().all(|(_, a)| !addrs.contains(a)));

    // Too little change for three parts: fewer, with a warning.
    let tight = w
        .build(&req(3, 100_000 - 900))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(tight.change.len() < 3);
    assert!(tight.change.is_empty() || tight.warnings.iter().any(|w| w.contains("split")));
}

#[test]
fn own_receive_outputs_are_never_change() {
    let (mut w, op, _) = funded();
    for t in ScriptType::ALL {
        for _ in 0..3 {
            let kc = w
                .keychains()
                .iter()
                .find(|k| k.script_type() == Some(t))
                .unwrap()
                .id;
            let id = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
            let own = w.addr(id).address.clone();
            let d = w
                .build(&SendRequest {
                    compartment: DEFAULT_COMPARTMENT,
                    coins: CoinChoice::Manual(vec![op]),
                    recipients: vec![Recipient {
                        address: own.clone(),
                        amount: Some(Amount::from_sat(30_000)),
                    }],
                    fee_rate: 2.0,
                    rbf: true,
                    allow_mixing: false,
                    policy: Default::default(),
                })
                .unwrap();
            let r = crate::device::review(&d.psbt, &sec(), w.network()).unwrap();
            for o in &r.outputs {
                eprintln!("{t:?} {} ours={:?} change={}", o.address, o.ours, o.change);
            }
            let to_own = r
                .outputs
                .iter()
                .find(|o| o.address == own.to_string())
                .unwrap();
            assert!(!to_own.change, "{t:?}: {:?}", to_own.ours);
            assert!(to_own.ours.is_some());
        }
    }
}

// ------------------------------------------------------------ watch-only

/// The account xpub of `w`'s first account of type `t`, re-encoded with
/// SLIP-132 version bytes.
fn slip132(w: &Wallet, t: ScriptType, version: [u8; 4]) -> String {
    let x = w
        .keychains()
        .iter()
        .find_map(|k| match &k.kind {
            crate::keys::KeychainKind::Account {
                xpub, script_type, ..
            } if *script_type == t => Some(*xpub),
            _ => None,
        })
        .unwrap();
    let mut b = x.encode();
    b[..4].copy_from_slice(&version);
    bitcoin::base58::encode_check(&b)
}

fn account_xpub(w: &Wallet, t: ScriptType) -> String {
    slip132(w, t, [0x04, 0x88, 0xb2, 0x1e])
}

#[test]
fn slip132_prefixes_pick_the_script_type() {
    use crate::watch::{WatchItem, parse_item};
    let seed = test_wallet();
    let cases = [
        ([0x04, 0x9d, 0x7c, 0xb2], ScriptType::P2shP2wpkh, "ypub"),
        ([0x04, 0xb2, 0x47, 0x46], ScriptType::P2wpkh, "zpub"),
    ];
    for (version, t, prefix) in cases {
        let s = slip132(&seed, t, version);
        assert!(s.starts_with(prefix), "{s}");
        let item = parse_item(&s, Chain::Mainnet).unwrap();
        let mut w = Wallet::watch_only("w", Chain::Mainnet);
        w.add_watch(&item, ScriptType::P2pkh, DEFAULT_COMPARTMENT)
            .unwrap();
        assert!(w.is_watch_only());
        let kc = w.keychains()[0].id;
        let first = w.addr(w.peek_fresh(kc, false).unwrap()).address.clone();
        assert_eq!(first, seed.addr(first_receive(&seed, t)).address);
        // The same key again is a duplicate.
        assert!(w.add_watch(&item, ScriptType::P2pkh, 0).is_err());
        // Wrong network.
        assert!(parse_item(&s, Chain::Testnet4).is_err());
        let WatchItem::Account { script_type, .. } = item else {
            panic!()
        };
        assert_eq!(script_type, Some(t));
    }
    // A plain xpub takes the caller's script type.
    let x = account_xpub(&seed, ScriptType::P2tr);
    assert!(x.starts_with("xpub"));
    let mut w = Wallet::watch_only("w", Chain::Mainnet);
    w.add_watch(
        &parse_item(&x, Chain::Mainnet).unwrap(),
        ScriptType::P2tr,
        0,
    )
    .unwrap();
    let first = w.addr(w.peek_fresh(0, false).unwrap()).address.clone();
    assert_eq!(
        first,
        seed.addr(first_receive(&seed, ScriptType::P2tr)).address
    );
}

#[test]
fn private_keys_are_refused_without_echo() {
    use crate::watch::{WatchError, parse_item};
    let (_, secrets) = test_wallet_full();
    let xprv = secrets.master.as_ref().unwrap().to_string();
    let e = parse_item(&xprv, Chain::Mainnet).unwrap_err();
    assert_eq!(e, WatchError::Private);
    assert!(!e.to_string().contains(&xprv[4..20]));
    let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    assert!(parse_item(wif, Chain::Mainnet).is_err());
}

#[test]
fn descriptors() {
    use crate::watch::{WatchError, WatchItem, descriptor_checksum, parse_item, parse_list};
    // BIP380 test vector.
    assert_eq!(descriptor_checksum("raw(deadbeef)").unwrap(), "89f8spxm");
    let seed = test_wallet();
    let x = account_xpub(&seed, ScriptType::P2wpkh);
    let body = format!("wpkh([73c5da0a/84h/0h/0h]{x}/<0;1>/*)");
    let with_sum = format!("{body}#{}", descriptor_checksum(&body).unwrap());
    let item = parse_item(&with_sum, Chain::Mainnet).unwrap();
    let WatchItem::Account {
        script_type,
        origin: Some((fp, path)),
        ..
    } = &item
    else {
        panic!("{item:?}")
    };
    assert_eq!(*script_type, Some(ScriptType::P2wpkh));
    assert_eq!(fp.to_string(), "73c5da0a");
    assert_eq!(path.to_string(), "84'/0'/0'");
    // Same origin as the seed wallet: same PSBT derivation paths.
    let mut w = Wallet::watch_only("w", Chain::Mainnet);
    w.add_watch(&item, ScriptType::P2pkh, 0).unwrap();
    let a = w.peek_fresh(0, false).unwrap();
    let sa = first_receive(&seed, ScriptType::P2wpkh);
    assert_eq!(
        w.keychains()[0].full_path(w.addr(a).path),
        seed.keychains()[0].full_path(seed.addr(sa).path)
    );

    let bad = format!("{body}#qqqqqqqq");
    assert_eq!(
        parse_item(&bad, Chain::Mainnet).unwrap_err(),
        WatchError::Checksum
    );
    assert!(parse_item(&format!("wpkh({x})"), Chain::Mainnet).is_err());
    assert!(parse_item(&format!("wsh(multi(1,{x}/0/*))"), Chain::Mainnet).is_err());
    let nested = account_xpub(&seed, ScriptType::P2shP2wpkh);
    let it = parse_item(&format!("sh(wpkh({nested}/<0;1>/*))"), Chain::Mainnet).unwrap();
    assert!(matches!(
        it,
        WatchItem::Account {
            script_type: Some(ScriptType::P2shP2wpkh),
            origin: None,
            ..
        }
    ));
    // A zpub inside pkh() contradicts itself.
    let z = slip132(&seed, ScriptType::P2wpkh, [0x04, 0xb2, 0x47, 0x46]);
    assert_eq!(
        parse_item(&format!("pkh({z}/0/*)"), Chain::Mainnet).unwrap_err(),
        WatchError::Conflict
    );
    // Receive and change descriptors of one account are one item.
    let text = format!("wpkh({x}/0/*)\nwpkh({x}/1/*)\n\nnonsense\n");
    let (items, errors) = parse_list(&text, Chain::Mainnet);
    assert_eq!(items.len(), 1);
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].0, 4);
    // One of the two alone is not an account.
    assert_eq!(
        parse_item(&format!("wpkh({x}/0/*)"), Chain::Mainnet).unwrap_err(),
        WatchError::ReceiveOnly
    );
    let text = format!("wpkh({x}/1/*)\nwpkh({x}/1/*)\nwpkh({nested}/0/*)");
    let (items, errors) = parse_list(&text, Chain::Mainnet);
    assert!(items.is_empty());
    assert_eq!(
        errors,
        vec![(1, WatchError::ChangeOnly), (3, WatchError::ReceiveOnly)]
    );
}

#[test]
fn watched_addresses() {
    use crate::watch::parse_item;
    let mut w = Wallet::watch_only("w", Chain::Mainnet);
    for a in [
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf",
        "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    ] {
        w.add_watch(
            &parse_item(a, Chain::Mainnet).unwrap(),
            ScriptType::P2wpkh,
            0,
        )
        .unwrap();
    }
    assert_eq!(w.addresses().len(), 4);
    assert!(
        parse_item(
            "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
            Chain::Mainnet
        )
        .is_err(),
        "P2WSH"
    );
    assert!(parse_item("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", Chain::Mainnet).is_err());
    let dup = parse_item("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", Chain::Mainnet).unwrap();
    assert!(w.add_watch(&dup, ScriptType::P2wpkh, 0).is_err());

    // Saved and restored.
    let d = w.snapshot("x");
    let json = serde_json::to_string(&d).unwrap();
    let d: crate::persist::WalletData = serde_json::from_str(&json).unwrap();
    let (r, _) = Wallet::restore(&d, "x").unwrap();
    assert_eq!(r.addresses().len(), 4);
    assert!(r.addresses().iter().all(|a| a.pubkey.is_none()));
    assert!(r.is_watch_only());
}

/// A watched address is taken out with all that was only its own; the rest of
/// the wallet, before and after it in the file, stays as it was.
#[test]
fn a_watched_address_is_removed() {
    use crate::watch::parse_item;
    let add = |w: &mut Wallet, text: &str| {
        let item = parse_item(text, Chain::Mainnet).unwrap();
        w.add_watch(&item, ScriptType::P2wpkh, 0).unwrap()
    };
    let (gone, stays) = (
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    );
    let mut w = test_wallet();
    let spk = |w: &Wallet, a: &str| {
        let all = w.addresses().iter();
        let mut here = all.filter(|i| i.address.to_string() == a);
        here.next().map(|i| i.spk.clone())
    };
    let own = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let coin = fund(&mut w, &own, 50_000, 1);
    let id = w.addr_by_spk(&own).unwrap().id;
    w.set_address_label(id, "mine");
    let before = (
        w.addresses().len(),
        w.history().len(),
        w.total_balance().confirmed,
    );

    add(&mut w, gone);
    add(&mut w, stays);
    let z = "zpub6nD7dvF6ArArjskKHZLmEL9ky8FqaSti1LN5maDWGwFrqwwGTp1b6ic4EHwciFNaYDmCXcQYxXSiF9BjcLCMPcaYkVN2nQD6QjYQ8vpSR3Z";
    let after = add(&mut w, z);
    let spks = (spk(&w, gone).unwrap(), spk(&w, stays).unwrap());
    let lost = fund(&mut w, &spks.0, 70_000, 2);
    let kept = fund(&mut w, &spks.1, 80_000, 3);
    w.set_frozen(lost, true);
    w.set_frozen(kept, true);
    w.set_tx_label(lost.txid, "theirs");
    w.set_tx_label(kept.txid, "other");
    let id = w.addr_by_spk(&spks.1).unwrap().id;
    w.set_address_label(id, "second");
    let last = w.keychains()[after as usize].name.clone();

    let r = w.without_watched(gone).unwrap();
    assert!(r.version() > w.version());
    assert_eq!(spk(&r, gone), None);
    assert!(r.tx(&lost.txid).is_none() && r.tx(&kept.txid).is_some());
    assert!(!r.coin_frozen(&lost) && r.coin_frozen(&kept));
    assert_eq!(r.addr_by_spk(&own).unwrap().label, "mine");
    assert_eq!(r.addr_by_spk(&spks.1).unwrap().label, "second");
    assert!(r.utxo(&coin).is_some());
    assert_eq!(r.keychains().len(), w.keychains().len() - 1);
    assert_eq!(r.keychains()[after as usize - 1].name, last);
    for (i, k) in r.keychains().iter().enumerate() {
        assert_eq!(k.id as usize, i);
    }
    let labels: Vec<String> = r.snapshot("x").tx_labels.into_iter().map(|l| l.1).collect();
    assert_eq!(labels, ["other"]);

    // The next one gets the free name, not one in use.
    let mut r = r;
    let id = add(&mut r, gone);
    let names = || r.keychains().iter().map(|k| k.name.as_str());
    let name = &r.keychains()[id as usize].name;
    assert_eq!(names().filter(|n| n == name).count(), 1);

    // All of it gone: as it was before.
    let r = w.without_watched(gone).unwrap();
    let r = r.without_watched(stays).unwrap();
    assert_eq!(r.history().len(), before.1);
    assert_eq!(r.total_balance().confirmed, before.2);
    assert!(
        r.addresses().len() > before.0,
        "the account is not one address"
    );
    // Not its own address, nor an account's.
    let own = r.addr_by_spk(&own).unwrap().address.to_string();
    assert!(r.without_watched(&own).is_err());
    let mut one = Wallet::watch_only("w", Chain::Mainnet);
    add(&mut one, gone);
    // The last one there is leaves an empty wallet, to which more can come.
    let mut one = one.without_watched(gone).unwrap();
    assert!(one.addresses().is_empty() && one.is_watch_only());
    add(&mut one, stays);
    assert_eq!(one.addresses().len(), 1);
}

#[test]
fn spends_from_watched_addresses_are_verified() {
    use crate::watch::parse_item;
    // The seed wallet spends one coin of each type; a watch-only wallet
    // with just the addresses checks the signatures.
    let mut seed = test_wallet();
    let mut watch = Wallet::watch_only("w", Chain::Mainnet);
    let mut coins = Vec::new();
    for (n, t) in ScriptType::ALL.into_iter().enumerate() {
        let a = seed.addr(first_receive(&seed, t)).address.clone();
        watch
            .add_watch(&parse_item(&a.to_string(), Chain::Mainnet).unwrap(), t, 0)
            .unwrap();
        coins.push(fund(&mut seed, &a.script_pubkey(), 100_000, n as u8 + 1));
        fund(&mut watch, &a.script_pubkey(), 100_000, n as u8 + 1);
    }
    assert_eq!(watch.total_balance().confirmed, 400_000);
    // No keys: the watch-only wallet still builds the transaction, for
    // signing elsewhere, with every coin and parent in the PSBT.
    let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let req = |coins: CoinChoice| SendRequest {
        compartment: DEFAULT_COMPARTMENT,
        coins,
        recipients: vec![Recipient {
            address: dest.clone(),
            amount: Some(Amount::from_sat(250_000)),
        }],
        fee_rate: 5.0,
        rbf: true,
        allow_mixing: false,
        policy: Default::default(),
    };
    let unsigned = watch
        .build(&req(CoinChoice::Manual(coins.clone())))
        .unwrap();
    assert_eq!(unsigned.psbt.inputs.len(), 4);
    for (i, pin) in unsigned.psbt.inputs.iter().enumerate() {
        let op = unsigned.psbt.unsigned_tx.input[i].previous_output;
        let parent = pin.non_witness_utxo.as_ref().unwrap();
        assert_eq!(parent.compute_txid(), op.txid);
        assert!(pin.bip32_derivation.is_empty() && pin.tap_key_origins.is_empty());
    }
    assert!(
        unsigned
            .warnings
            .iter()
            .any(|w| w.contains("watched addresses"))
    );
    assert!(watch.build(&req(CoinChoice::Auto)).is_ok());
    // A wallet with keys does not mix in coins it cannot sign.
    let mut keyed = test_wallet();
    let other = Address::from_str("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        .unwrap()
        .assume_checked();
    keyed
        .add_watch(
            &parse_item(&other.to_string(), Chain::Mainnet).unwrap(),
            ScriptType::P2wpkh,
            0,
        )
        .unwrap();
    let watched = fund(&mut keyed, &other.script_pubkey(), 300_000, 9);
    assert!(matches!(
        keyed.build(&req(CoinChoice::Manual(vec![watched]))),
        Err(BuildError::Watched(_))
    ));

    let draft = seed.build(&req(CoinChoice::Manual(coins.clone()))).unwrap();
    let tx = seed
        .sign_draft(&draft, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    let mut forged = tx.clone();
    forged.output[0].value = Amount::from_sat(240_000);
    let (mut w2, _) = Wallet::restore(&watch.snapshot("t"), "t").unwrap();
    w2.apply(vec![ChainEvent::Tx {
        tx: forged.clone(),
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 99,
    }]);
    assert!(w2.summary(&forged.compute_txid()).is_none());
    assert_eq!(w2.alerts().len(), 1, "{:?}", w2.alerts());

    watch.apply(vec![ChainEvent::Tx {
        tx: tx.clone(),
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 99,
    }]);
    assert!(watch.alerts().is_empty(), "{:?}", watch.alerts());
    assert!(watch.summary(&tx.compute_txid()).is_some());
    assert_eq!(watch.total_balance().confirmed, 0);
}

/// A 2-of-3 multisig wallet (P2WSH and P2SH-P2WSH) from three seeds; the
/// vault holds two of them. One signer signs with one seed: partial. The
/// other seed's signature is combined in; the transaction is valid.
#[test]
fn multisig_spend_with_partial_signatures() {
    use crate::multisig::{MultiKey, Policy, bip48_path};
    use crate::secrets::Secrets;
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let seeds = [
        ABANDON,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    ];
    for st in ScriptType::MULTI {
        let mut secrets = Vec::new();
        let keys: Vec<MultiKey> = seeds
            .iter()
            .map(|words| {
                let (_, s) = Wallet::from_mnemonic("k", Chain::Mainnet, words, "", &[]).unwrap();
                let master = *s.master.as_deref().unwrap();
                let path = bip48_path(0, 0, st).unwrap();
                let x = master.derive_priv(&secp, &path).unwrap();
                secrets.push(s);
                MultiKey {
                    fingerprint: master.fingerprint(&secp),
                    path,
                    xpub: bitcoin::bip32::Xpub::from_priv(&secp, &x),
                }
            })
            .collect();
        let policy = Policy::new(2, keys, st, bitcoin::Network::Bitcoin).unwrap();
        let mut w = Wallet::watch_only("ms", Chain::Mainnet);
        let kc = w.add_multisig(policy.clone()).unwrap();
        assert!(w.add_multisig(policy.clone()).is_err());

        // Saved and restored, it derives the same addresses.
        let snap = w.snapshot("x");
        let (w2, _) = Wallet::restore(&snap, "x").unwrap();
        let a0 = w.addr(w.peek_fresh(kc, false).unwrap()).address.clone();
        assert_eq!(w2.addr(w2.peek_fresh(kc, false).unwrap()).address, a0);
        // As a watch-only descriptor, too.
        let item = crate::watch::parse_item(&policy.descriptor(), Chain::Mainnet).unwrap();
        let mut w3 = Wallet::watch_only("ms3", Chain::Mainnet);
        let kc3 = w3.add_watch(&item, ScriptType::P2wpkh, 0).unwrap();
        assert_eq!(w3.addr(w3.peek_fresh(kc3, false).unwrap()).address, a0);

        let spk = a0.script_pubkey();
        let coin = fund(&mut w, &spk, 200_000, 1);
        let dest = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
            .unwrap()
            .assume_checked();
        let draft = w
            .build(&SendRequest {
                compartment: DEFAULT_COMPARTMENT,
                coins: CoinChoice::Manual(vec![coin]),
                recipients: vec![Recipient {
                    address: dest,
                    amount: Some(Amount::from_sat(50_000)),
                }],
                fee_rate: 3.0,
                rbf: true,
                allow_mixing: false,
                policy: Default::default(),
            })
            .unwrap();
        w.check_change(&draft).unwrap();

        // Signer A holds seeds 0 (and nothing else): one signature.
        let a = Secrets::from_data(&secrets[0].to_data(w.network())).unwrap();
        let mut psbt = draft.psbt.clone();
        let review =
            crate::device::review_with(&psbt, &a, w.network(), std::slice::from_ref(&policy))
                .unwrap();
        assert_eq!(review.inputs[0].sigs, Some((1, 2)));
        assert!(review.outputs.iter().any(|o| o.change && o.ours.is_some()));
        // Without the policy the change is not recognised.
        let blind = crate::device::review(&psbt, &a, w.network()).unwrap();
        assert!(blind.outputs.iter().all(|o| o.ours.is_none()));
        assert_eq!(crate::device::sign(&mut psbt, &a, w.network()).unwrap(), 1);
        assert!(!crate::device::finalize(&mut psbt));
        assert!(matches!(
            w.finish_signed(&draft, psbt.clone()),
            Err(crate::sign::SignError::Incomplete)
        ));

        // Signer B holds seeds 1 and 2 in one vault: signs on a fresh copy;
        // the signatures are combined.
        let mut b = Secrets::from_data(&secrets[1].to_data(w.network())).unwrap();
        b.absorb(Secrets::from_data(&secrets[2].to_data(w.network())).unwrap());
        let b = Secrets::from_data(&b.to_data(w.network())).unwrap();
        assert_eq!(b.masters().count(), 2);
        let mut other = draft.psbt.clone();
        crate::device::sign(&mut other, &b, w.network()).unwrap();
        // B alone has two keys: already complete.
        assert!(other.inputs[0].final_script_witness.is_some());
        bad_cosigner_signatures(&psbt, &draft.psbt, &b, w.network());
        psbt.combine(other).unwrap();
        assert!(crate::device::finalize(&mut psbt));
        let tx = w.finish_signed(&draft, psbt).unwrap();
        tx.verify(|op| (*op == coin).then(|| draft.prevouts[0].clone()))
            .expect("valid multisig signatures");
        // Our verifier accepts it from the server.
        let txid = tx.compute_txid();
        w.apply(vec![ChainEvent::Tx {
            tx: tx.clone(),
            parents: vec![],
            status: TxStatus::Mempool,
            seen: 99,
        }]);
        assert!(w.alerts().is_empty(), "{:?}", w.alerts());
        assert!(w.summary(&txid).is_some());
        let real = tx.vsize() as f64;
        assert!(
            (real - draft.vsize).abs() < 6.0,
            "{real} vs {}",
            draft.vsize
        );
    }
}

/// Amounts that add up past what a u64 holds: refused, never wrapped.
#[test]
fn impossible_amounts_are_refused() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let coin = fund(&mut w, &spk, 100_000, 1);
    let to = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked();
    let r = |sats| Recipient {
        address: to.clone(),
        amount: Some(Amount::from_sat(sats)),
    };
    let req = SendRequest {
        compartment: DEFAULT_COMPARTMENT,
        coins: CoinChoice::Manual(vec![coin]),
        recipients: vec![r(u64::MAX - 10), r(20_000)],
        fee_rate: 2.0,
        rbf: true,
        allow_mixing: false,
        policy: Default::default(),
    };
    assert!(matches!(w.build(&req), Err(BuildError::TooMuch)));

    // A server's transaction paying more than exists: ignored, with an alert.
    let mut tx = spend_of(coin, 1);
    tx.output = vec![
        TxOut {
            value: Amount::from_sat(u64::MAX / 2 + 1),
            script_pubkey: spk.clone(),
        },
        TxOut {
            value: Amount::from_sat(u64::MAX / 2 + 1),
            script_pubkey: spk.clone(),
        },
    ];
    let before = w.total_balance().total();
    w.apply(vec![ChainEvent::Tx {
        tx: tx.clone(),
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 5,
    }]);
    assert!(w.summary(&tx.compute_txid()).is_none());
    assert_eq!(w.total_balance().total(), before);
    assert!(w.alerts().iter().any(|a| a.text.contains("impossible")));

    // The same as a PSBT: the device refuses to review it.
    let psbt = bitcoin::Psbt::from_unsigned_tx(tx).unwrap();
    assert!(matches!(
        crate::device::review(&psbt, &sec(), w.network()),
        Err(crate::device::DeviceError::Amount)
    ));
}

// ------------------------------------------------------------ fee bumping

fn dest() -> Address {
    Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .unwrap()
        .assume_checked()
}

/// Sends `amount` from `coins` at `rate`, signs it and records it as ours.
fn send_own(w: &mut Wallet, coins: Vec<OutPoint>, amount: u64, rate: f64, seen: u64) -> Txid {
    let d = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(coins),
            recipients: vec![Recipient {
                address: dest(),
                amount: Some(Amount::from_sat(amount)),
            }],
            fee_rate: rate,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let tx = w
        .sign_draft(&d, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    w.record_own(&tx, &d.prevouts, seen);
    tx.compute_txid()
}

/// Signs `d`, checks every signature against consensus rules, records it.
fn sign_check_record(w: &mut Wallet, d: &crate::builder::Draft, seen: u64) -> Transaction {
    w.check_change(d).unwrap();
    let tx = w
        .sign_draft(d, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    let spent = |op: &OutPoint| {
        let i = d
            .psbt
            .unsigned_tx
            .input
            .iter()
            .position(|i| &i.previous_output == op)?;
        Some(d.prevouts[i].clone())
    };
    tx.verify(spent).expect("signatures valid");
    w.record_own(&tx, &d.prevouts, seen);
    tx
}

#[test]
fn rbf_bump_keeps_the_payment() {
    use crate::bump::Replace;
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let coin = fund(&mut w, &spk, 100_000, 1);
    let old = send_own(&mut w, vec![coin], 30_000, 2.0, 100);
    let old_fee = w.summary(&old).unwrap().fee.unwrap();
    let opts = w.bump_options(&old);
    assert!(opts.replace && opts.cpfp);

    // Not above the original's rate: refused.
    assert!(matches!(
        w.replace(&old, Replace::SpeedUp, 1.5, Default::default()),
        Err(BuildError::ReplacementRate(_))
    ));
    let d = w
        .replace(&old, Replace::SpeedUp, 10.0, Default::default())
        .unwrap();
    assert_eq!(d.replaces, Some(old));
    assert_eq!(d.external_amount, 30_000);
    assert!(d.fee > old_fee + d.vsize as u64);
    assert!(d.fee_rate >= 10.0);
    // Same coin, so it conflicts with the original.
    let ins: Vec<_> = d
        .psbt
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    assert_eq!(ins, vec![coin]);
    assert!(d.psbt.unsigned_tx.is_explicitly_rbf());

    let tx = sign_check_record(&mut w, &d, 200);
    let new = tx.compute_txid();
    assert!(w.summary(&old).unwrap().conflicted);
    assert!(!w.summary(&new).unwrap().conflicted);
    assert_eq!(w.bump_options(&old), Default::default());
    // Balance: what the replacement left as change.
    let change: u64 = d
        .change
        .iter()
        .map(|(v, _)| tx.output[*v].value.to_sat())
        .sum();
    assert_eq!(w.total_balance().total(), change);
    assert_eq!(change, 100_000 - 30_000 - d.fee);
}

#[test]
fn rbf_bump_adds_a_coin_when_change_is_short() {
    use crate::bump::Replace;
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let small = fund(&mut w, &spk, 10_000, 1);
    let big = fund(&mut w, &spk, 50_000, 2);
    let old = send_own(&mut w, vec![small], 9_000, 1.0, 100);
    let d = w
        .replace(&old, Replace::SpeedUp, 50.0, Default::default())
        .unwrap();
    let ins: Vec<_> = d
        .psbt
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    assert_eq!(ins.len(), 2);
    assert!(ins.contains(&small) && ins.contains(&big));
    assert_eq!(d.external_amount, 9_000);
    assert_eq!(d.change.len(), 1);
    sign_check_record(&mut w, &d, 200);
    assert!(w.summary(&old).unwrap().conflicted);
}

#[test]
fn cancel_pays_everything_back() {
    use crate::bump::Replace;
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let coin = fund(&mut w, &spk, 100_000, 1);
    let old = send_own(&mut w, vec![coin], 30_000, 2.0, 100);
    let d = w
        .replace(&old, Replace::Cancel, 5.0, Default::default())
        .unwrap();
    assert_eq!(d.external_amount, 0);
    assert_eq!(d.psbt.unsigned_tx.output.len(), 1);
    assert_eq!(d.change.len(), 1);
    let new = d.psbt.unsigned_tx.compute_txid();
    assert_eq!(w.spent_instead(&old), None);
    sign_check_record(&mut w, &d, 200);
    assert_eq!(w.total_balance().total(), 100_000 - d.fee);
    assert_eq!(w.spent_instead(&old), Some(new));
    assert_eq!(w.spent_instead(&new), None);
    // The one that lost changed nothing in its compartment either.
    let (rows, _) = w.compartment_history(DEFAULT_COMPARTMENT);
    assert_eq!(rows.len(), w.history().len());
    for (r, h) in rows.iter().zip(w.history()) {
        let delta = if h.conflicted { 0 } else { h.delta };
        assert_eq!(*r, (delta, h.balance_after));
    }
    // Our own cancel: the original shows as replaced, with no alert, also
    // when the server then says it left the mempool.
    let s = w.summary(&old).unwrap();
    assert!(s.conflicted && s.replaced_by.is_some());
    // Listed right before its replacement, not after everything newer.
    let pos = |t: &Txid| w.history().iter().position(|h| h.txid == *t).unwrap();
    assert_eq!(pos(&old) + 1, pos(&new));
    w.apply(vec![ChainEvent::Dropped { txid: old }]);
    assert!(w.alerts().is_empty(), "{:?}", w.alerts());
    // Such alerts from older versions are dropped on the next look.
    w.alert(
        format!("Your transaction {old} was replaced by x."),
        Some(old),
    );
    w.recompute();
    assert!(w.alerts().is_empty(), "{:?}", w.alerts());
}

#[test]
fn incoming_cannot_be_replaced_but_can_get_a_child() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let parent = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: spk,
        }],
    };
    let ptxid = parent.compute_txid();
    w.apply(vec![ChainEvent::Tx {
        tx: parent.clone(),
        parents: vec![],
        status: TxStatus::Mempool,
        seen: 5,
    }]);
    let opts = w.bump_options(&ptxid);
    assert!(!opts.replace && opts.cpfp);
    assert!(matches!(
        w.replace(
            &ptxid,
            crate::bump::Replace::SpeedUp,
            5.0,
            Default::default()
        ),
        Err(BuildError::NotOurInput(_))
    ));
    let d = w.cpfp(&ptxid, 20.0, Default::default()).unwrap();
    assert_eq!(d.parent, Some(ptxid));
    assert_eq!(d.external_amount, 0);
    // Parent's fee unknown: counted as zero, warned about.
    assert!(d.warnings.iter().any(|w| w.contains("unknown")));
    let rate = crate::bump::package_rate(0, parent.vsize() as f64, &d);
    assert!((20.0..21.0).contains(&rate), "{rate}");
    sign_check_record(&mut w, &d, 50);
    assert_eq!(w.total_balance().total(), 50_000 - d.fee);

    // Confirmed: nothing left to do.
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let c = fund(&mut w, &spk, 10_000, 1);
    assert_eq!(w.bump_options(&c.txid), Default::default());
    assert!(matches!(
        w.cpfp(&c.txid, 5.0, Default::default()),
        Err(BuildError::AlreadyConfirmed)
    ));
}

#[test]
fn replacement_keeps_compartments_apart() {
    use crate::bump::Replace;
    let mut w = test_wallet();
    let savings = w.add_compartment("Savings");
    let kc = w.keychains()[0].id;
    let a = w.reveal(kc, false, savings).unwrap();
    let b = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
    let (sa, sb) = (w.addr(a).spk.clone(), w.addr(b).spk.clone());
    let small = fund(&mut w, &sa, 10_000, 1);
    let other = fund(&mut w, &sb, 500_000, 2);
    let d = w
        .build(&SendRequest {
            compartment: savings,
            coins: CoinChoice::Manual(vec![small]),
            recipients: vec![Recipient {
                address: dest(),
                amount: Some(Amount::from_sat(9_000)),
            }],
            fee_rate: 1.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let tx = w
        .sign_draft(&d, &SoftwareSigner { secrets: &sec() })
        .unwrap();
    w.record_own(&tx, &d.prevouts, 100);
    let old = tx.compute_txid();
    // Savings has nothing more: the Default coin is never pulled in.
    assert!(matches!(
        w.replace(&old, Replace::SpeedUp, 50.0, Default::default()),
        Err(BuildError::Insufficient { .. })
    ));
    let ok = w
        .replace(&old, Replace::SpeedUp, 2.0, Default::default())
        .unwrap();
    assert_eq!(ok.compartment, savings);
    assert!(!ok.mixed);
    assert!(
        !ok.psbt
            .unsigned_tx
            .input
            .iter()
            .any(|i| i.previous_output == other)
    );
}

/// A PSBT read back as a cosigner's gives the same review as its draft.
#[test]
fn cosigner_psbt_reads_back_as_the_draft() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let mut tx = spend_of(OutPoint::new(Txid::from_byte_array([6; 32]), 0), 80_000);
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
    req.policy.spend_unconfirmed = true;
    let d = w.build(&req).unwrap();
    let back = w.draft_from_psbt(d.psbt.clone()).unwrap();
    assert_eq!(back.fee, d.fee);
    assert_eq!(back.change, d.change);
    assert_eq!(back.external_amount, d.external_amount);
    assert!(
        (back.vsize - d.vsize).abs() < 2.0,
        "{} vs {}",
        back.vsize,
        d.vsize
    );
    assert!(w.check_change(&back).is_ok());
    // The bare transaction, filled in again, reads back the same.
    let mut bare = bitcoin::Psbt::from_unsigned_tx(d.psbt.unsigned_tx.clone()).unwrap();
    w.fill_psbt(&mut bare);
    assert_eq!(
        bare.inputs[0].bip32_derivation,
        d.psbt.inputs[0].bip32_derivation
    );
    assert_eq!(w.draft_from_psbt(bare).unwrap().fee, d.fee);
    // Not this wallet's coins: refused.
    let mut other = d.psbt.clone();
    other.inputs[0].non_witness_utxo = None;
    other.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey =
        bitcoin::ScriptBuf::new_op_return([1u8; 4]);
    assert!(w.draft_from_psbt(other.clone()).is_err());
    // …but it can be looked at.
    let v = w.view_psbt(other.clone()).unwrap();
    assert!(v.warnings[0].contains("No open wallet can sign"));
    // Without any input amount: shown, fee unknown.
    other.inputs[0].witness_utxo = None;
    other.inputs[0].non_witness_utxo = None;
    let v = w.view_psbt(other).unwrap();
    assert!(v.flow.fee.is_none() && v.flow.inputs[0].amount.is_none());
}

#[test]
fn private_keys_export_and_watched_balance() {
    use crate::watch::parse_item;
    let (mut w, secrets) = test_wallet_full();
    // BIP-84 test vector: m/84'/0'/0'/0/0 of the "abandon … about" seed.
    let id = first_receive(&w, ScriptType::P2wpkh);
    assert_eq!(
        w.addr(id).address.to_string(),
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert!(w.can_export_key(id));
    assert_eq!(
        w.export_key(id, &secrets).unwrap().as_str(),
        "p2wpkh:KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"
    );
    for t in ScriptType::ALL {
        let a = first_receive(&w, t);
        assert!(w.export_key(a, &secrets).is_some(), "{t:?}");
    }
    // Without the seed: nothing.
    assert!(
        w.export_key(id, &crate::secrets::Secrets::empty())
            .is_none()
    );

    // A watched address: no key, and its coins are not in the balance.
    let item = parse_item("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", Chain::Mainnet).unwrap();
    w.add_watch(&item, ScriptType::P2wpkh, 0).unwrap();
    let watched = w
        .addresses()
        .iter()
        .find(|a| a.pubkey.is_none())
        .unwrap()
        .id;
    assert!(!w.can_export_key(watched));
    assert!(w.export_key(watched, &secrets).is_none());
    let spk = w.addr(id).spk.clone();
    fund(&mut w, &spk, 100_000, 1);
    let spk = w.addr(watched).spk.clone();
    fund(&mut w, &spk, 7_000, 2);
    let b = w.total_balance();
    assert_eq!(b.total(), 100_000);
    assert_eq!(b.watched, 7_000);
}

/// An old Electrum seed (Electrum's `test_electrum_seed_old` phrase):
/// its wallet's first addresses, a spend signed from the PSBT alone and
/// checked by the script interpreter, its review naming the legacy
/// origins, the wallet saved and reopened, its secrets saved and read.
#[test]
fn electrum_old_seed_wallet() {
    use crate::electrum::{Keys, SeedType};
    use crate::secrets::Secrets;
    let words = "early given garden bond decay curtain companion random storm chair learn lust";
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let Ok(Keys::Old(old)) = crate::electrum::keys(&secp, words, "", bitcoin::Network::Bitcoin)
    else {
        panic!("an old seed")
    };
    let mpk = old.mpk;
    let secrets = Secrets {
        mnemonic: Some(zeroize::Zeroizing::new(words.into())),
        electrum: Some(SeedType::Old),
        master: None,
        old: Some(old),
        imported: Vec::new(),
        more: Vec::new(),
    };
    let mut w = Wallet::seeded("old", Chain::Mainnet);
    let kc = w.add_electrum_old(mpk);
    let k = &w.keychains()[kc as usize];
    assert!(k.is_electrum_old() && k.is_account());
    assert!(k.name.contains("legacy") && k.origin().starts_with("legacy"));
    let addr = |change| {
        k.derive_address(&secp, change, 0, bitcoin::Network::Bitcoin)
            .unwrap()
            .0
            .to_string()
    };
    assert_eq!(addr(false), "1BjZwfcsFcS6NKiLTWZrSCb7AQTiNDtzgK");
    assert_eq!(addr(true), "14dEHoXTPk67jws7FtsVHfnhVpeonDdXRc");
    assert!(
        k.path_text(crate::keys::AddrPath::Derived {
            change: true,
            index: 3
        })
        .ends_with(" 1/3")
    );

    // Spend: two coins, change back to the old keychain.
    let a0 = w.peek_fresh(kc, false).unwrap();
    let spk0 = w.addr(a0).spk.clone();
    let spk1 = w.addr(a0 + 1).spk.clone();
    let c0 = fund(&mut w, &spk0, 80_000, 1);
    let c1 = fund(&mut w, &spk1, 40_000, 2);
    let draft = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(vec![c0, c1]),
            recipients: vec![Recipient {
                address: dest(),
                amount: Some(Amount::from_sat(100_000)),
            }],
            fee_rate: 3.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    assert_eq!(draft.change.len(), 1);
    assert!(w.addr(draft.change[0].1).keychain == kc);
    let r = crate::device::review(&draft.psbt, &secrets, w.network()).unwrap();
    assert!(r.inputs.iter().all(|i| {
        i.ours
            .as_deref()
            .is_some_and(|o| o.starts_with("legacy Electrum 0/"))
    }));
    let change: Vec<_> = r.outputs.iter().filter(|o| o.change).collect();
    assert_eq!(change.len(), 1);
    assert_eq!(change[0].ours.as_deref(), Some("legacy Electrum 1/0"));
    // Another seed owns none of it.
    let (_, other) = Wallet::demo(Chain::Mainnet);
    let r2 = crate::device::review(&draft.psbt, &other, w.network()).unwrap();
    assert!(r2.inputs.iter().all(|i| i.ours.is_none()));
    let tx = w
        .sign_draft(&draft, &SoftwareSigner { secrets: &secrets })
        .unwrap();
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
    assert!(
        (tx.vsize() as f64 - draft.vsize).abs() < 4.0,
        "uncompressed keys estimated: {} vs {}",
        tx.vsize(),
        draft.vsize
    );

    // A message signed with an old key verifies against its address.
    let sig = w.sign_message(a0, "legacy", &secrets).unwrap();
    assert!(verify_message(&w.addr(a0).address, &sig, "legacy", w.network()).unwrap());

    // The private key of an address, as Electrum exports it.
    let wif = w.export_key(a0, &secrets).unwrap();
    assert_eq!(
        wif.as_str(),
        "p2pkh:5KT6sPpomFjbRtkgTH3p58trKTJ7NJ79mdmWzNoyWswkapLiiLH"
    );

    // Saved and reopened: the same addresses, the master public key kept.
    let json = serde_json::to_string(&w.snapshot("t")).unwrap();
    assert!(json.contains("electrum_old") && json.contains(&mpk.to_hex()));
    let d: crate::persist::WalletData = serde_json::from_str(&json).unwrap();
    let (back, _) = Wallet::restore(&d, "t").unwrap();
    assert_eq!(back.keychains().len(), 1);
    assert!(back.keychains()[0].is_electrum_old());
    let set = |w: &Wallet| {
        let mut v: Vec<String> = w
            .addresses()
            .iter()
            .map(|a| a.address.to_string())
            .collect();
        v.sort();
        v
    };
    assert_eq!(set(&back), set(&w));
    // A master public key that is no point is refused.
    let mut bad = d.clone();
    bad.keychains[0].pubkey = Some("00".repeat(64));
    assert!(Wallet::restore(&bad, "t").is_err());

    // Secrets: saved and read back with the same keys; an old seed's
    // type without its key (or with a master key too) is refused.
    let sd = secrets.to_data(w.network());
    let again = Secrets::from_data(&sd).unwrap();
    assert_eq!(again.old.as_ref().map(|o| o.mpk), Some(mpk));
    assert_eq!(again.fingerprint(), Some(mpk.fingerprint()));
    assert!(again.has_seed() && again.master.is_none());
    let mut no_key = sd.clone();
    no_key.old = None;
    assert!(Secrets::from_data(&no_key).is_err());
    let mut both = sd.clone();
    both.master = sec().to_data(w.network()).master.clone();
    assert!(Secrets::from_data(&both).is_err());
    let mut not_old = sd.clone();
    not_old.electrum = Some("standard".into());
    assert!(Secrets::from_data(&not_old).is_err());
}

/// A nested segwit spend carries the redeem script on its input and its
/// change: devices cannot sign or recognize them without it.
#[test]
fn nested_segwit_psbt_has_redeem_scripts() {
    let mut w = test_wallet();
    let a = w.addr(first_receive(&w, ScriptType::P2shP2wpkh)).clone();
    let op = fund(&mut w, &a.spk, 100_000, 7);
    let draft = w
        .build(&SendRequest {
            compartment: a.compartment,
            coins: CoinChoice::Manual(vec![op]),
            recipients: vec![Recipient {
                address: w
                    .addr(first_receive(&w, ScriptType::P2wpkh))
                    .address
                    .clone(),
                amount: Some(Amount::from_sat(40_000)),
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let nested = |r: &Option<ScriptBuf>, spk: &ScriptBuf| {
        r.as_ref()
            .is_some_and(|r| r.is_p2wpkh() && ScriptBuf::new_p2sh(&r.script_hash()) == *spk)
    };
    assert!(nested(&draft.psbt.inputs[0].redeem_script, &a.spk));
    let tx = &draft.psbt.unsigned_tx;
    let change = tx.output.iter().position(|o| o.script_pubkey.is_p2sh());
    let change = change.expect("nested change");
    assert!(nested(
        &draft.psbt.outputs[change].redeem_script,
        &tx.output[change].script_pubkey
    ));
    // And one made elsewhere, filled in here.
    let mut bare = bitcoin::Psbt::from_unsigned_tx(tx.clone()).unwrap();
    w.fill_psbt(&mut bare);
    assert!(nested(&bare.inputs[0].redeem_script, &a.spk));
}

/// A PSBT asking for signatures that do not cover all of the transaction
/// is refused before anything is shown or signed, for keys here and on a
/// device.
#[test]
fn partial_sighash_types_refused() {
    use crate::device::{DeviceError, review, review_accounts, sign};
    use bitcoin::{EcdsaSighashType as E, TapSighashType as T};
    let mut w = test_wallet();
    let s = sec();
    for (st, bad, good) in [
        (
            ScriptType::P2wpkh,
            vec![
                E::None.into(),
                E::Single.into(),
                E::AllPlusAnyoneCanPay.into(),
                bitcoin::psbt::PsbtSighashType::from_u32(0),
            ],
            vec![E::All.into()],
        ),
        (
            ScriptType::P2tr,
            vec![
                T::None.into(),
                T::Single.into(),
                T::AllPlusAnyoneCanPay.into(),
            ],
            vec![T::Default.into(), T::All.into()],
        ),
    ] {
        let spk = w.addr(first_receive(&w, st)).spk.clone();
        let op = fund(&mut w, &spk, 100_000, 40 + st.purpose() as u8);
        let d = w
            .build(&SendRequest {
                compartment: DEFAULT_COMPARTMENT,
                coins: CoinChoice::Manual(vec![op]),
                recipients: vec![Recipient {
                    address: w.addr(first_receive(&w, ScriptType::P2pkh)).address.clone(),
                    amount: Some(Amount::from_sat(20_000)),
                }],
                fee_rate: 2.0,
                rbf: true,
                allow_mixing: false,
                policy: Default::default(),
            })
            .unwrap();
        for t in bad {
            let mut p = d.psbt.clone();
            p.inputs[0].sighash_type = Some(t);
            let refused = |e| matches!(e, DeviceError::Sighash(0));
            assert!(refused(review(&p, &s, w.network()).unwrap_err()));
            assert!(refused(
                review_accounts(&p, &w.device_accounts(), w.network(), &[]).unwrap_err()
            ));
            assert!(refused(sign(&mut p, &s, w.network()).unwrap_err()));
        }
        for t in good {
            let mut p = d.psbt.clone();
            p.inputs[0].sighash_type = Some(t);
            review(&p, &s, w.network()).unwrap();
            assert_eq!(sign(&mut p, &s, w.network()).unwrap(), 1);
            let tx = p.extract_tx_unchecked_fee_rate();
            let secp = bitcoin::secp256k1::Secp256k1::verification_only();
            let prev = d.psbt.inputs[0].witness_utxo.clone();
            crate::verify::verify_input(&secp, &tx, 0, &[prev], st, None).unwrap();
        }
    }
}

/// Change to a key of ours that is no address of the wallet counts as
/// leaving, not as change.
#[test]
fn change_no_wallet_finds_is_not_change() {
    let (w, op, _) = funded();
    let s = sec();
    let d = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Manual(vec![op]),
            recipients: vec![Recipient {
                address: Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
                    .unwrap()
                    .assume_checked(),
                amount: Some(Amount::from_sat(10_000)),
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .unwrap();
    let known = |spk: &ScriptBuf| w.addr_by_spk(spk).is_some();
    let mut r = crate::device::review(&d.psbt, &s, w.network()).unwrap();
    r.only_known(&d.psbt, known);
    assert_eq!(r.sending(), 10_000, "the wallet's own change stays change");
    assert!(r.outputs.iter().all(|o| o.stray.is_none()));

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let master = s.master.as_ref().unwrap();
    let fp = master.fingerprint(&secp);
    let i = r.outputs.iter().position(|o| o.change).unwrap();
    for path in [
        "m/84'/0'/0'/1/2000000000",
        "m/84'/0'/77'/1/0",
        "m/84'/7'/123456'/9/1/0",
    ] {
        let path = DerivationPath::from_str(path).unwrap();
        let k = crate::secrets::derive_key(&secp, master, &path).unwrap();
        let pk = k.private_key.public_key(&secp);
        let mut p = d.psbt.clone();
        p.unsigned_tx.output[i].script_pubkey =
            ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(pk).wpubkey_hash());
        p.outputs[i] = Default::default();
        p.outputs[i].bip32_derivation.insert(pk, (fp, path.clone()));
        let mut r = crate::device::review(&p, &s, w.network()).unwrap();
        assert!(r.outputs[i].change, "it is a key of ours");
        r.only_known(&p, known);
        let o = &r.outputs[i];
        assert!(o.ours.is_none() && !o.change);
        assert_eq!(o.stray.as_deref(), Some(format!("m/{path}").as_str()));
        assert_eq!(r.sending(), 10_000 + o.amount);
    }
}

/// `psbt` holds one good signature of two; `b` has the other two keys.
/// What does not verify is left out, the rest kept.
fn bad_cosigner_signatures(
    psbt: &bitcoin::Psbt,
    fresh: &bitcoin::Psbt,
    b: &crate::secrets::Secrets,
    net: bitcoin::Network,
) {
    use crate::device::{Merged, finalize, merge, sign};
    // B's signatures for a transaction paying another amount.
    let mut lie = fresh.clone();
    lie.unsigned_tx.output[0].value -= Amount::from_sat(1);
    sign(&mut lie, b, net).unwrap();
    let final_lie = lie.inputs[0].clone();
    let sigs: Vec<_> = final_lie
        .final_script_witness
        .as_ref()
        .unwrap()
        .iter()
        .skip(1)
        .take(2)
        .map(|s| bitcoin::ecdsa::Signature::from_slice(s).unwrap())
        .collect();
    let (_, keys) =
        crate::multisig::parse_script(fresh.inputs[0].witness_script.as_ref().unwrap()).unwrap();
    let good = *psbt.inputs[0].partial_sigs.keys().next().unwrap();
    let theirs: Vec<_> = keys.iter().filter(|k| **k != good).collect();

    // One bad signature: with the good one it would have been enough. Also
    // under the key that has signed already: its good one stays.
    for key in [*theirs[0], good] {
        let mut other = fresh.clone();
        other.inputs[0].partial_sigs.insert(key, sigs[0]);
        let mut p = psbt.clone();
        let mut packed = p.clone();
        packed.combine(other.clone()).unwrap();
        if key != good {
            assert!(!finalize(&mut packed), "never finalized");
            // Nor by a signer that adds one of its own.
            sign(&mut packed, b, net).unwrap();
        }
        let bad = vec![0];
        assert_eq!(
            merge(&mut p, other).unwrap(),
            Merged {
                complete: false,
                bad
            }
        );
        assert_eq!(p.inputs[0].partial_sigs, psbt.inputs[0].partial_sigs);
        // Then the good ones complete it.
        let mut signed = fresh.clone();
        sign(&mut signed, b, net).unwrap();
        let done = Merged {
            complete: true,
            bad: vec![],
        };
        assert_eq!(merge(&mut p, signed).unwrap(), done);
    }
    // A finished input that is not validly signed.
    let mut other = fresh.clone();
    other.inputs[0].final_script_witness = final_lie.final_script_witness.clone();
    other.inputs[0].final_script_sig = final_lie.final_script_sig.clone();
    // And told that it spends another amount.
    other.inputs[0].witness_utxo = None;
    let mut p = psbt.clone();
    let m = merge(&mut p, other).unwrap();
    assert_eq!(
        m,
        Merged {
            complete: false,
            bad: vec![0]
        }
    );
    assert!(p.inputs[0].final_script_witness.is_none());
    // Another transaction is no copy of this one.
    assert!(merge(&mut p, lie).is_err());
}

/// Single keys: a finished input is taken only if it verifies.
#[test]
fn finished_inputs_are_verified() {
    use crate::device::{Merged, finalize, merge, sign};
    let mut w = test_wallet();
    for (n, st) in [
        ScriptType::P2pkh,
        ScriptType::P2shP2wpkh,
        ScriptType::P2wpkh,
        ScriptType::P2tr,
    ]
    .into_iter()
    .enumerate()
    {
        let spk = w.addr(first_receive(&w, st)).spk.clone();
        let op = fund(&mut w, &spk, 100_000, 60 + n as u8);
        let d = w
            .build(&SendRequest {
                compartment: DEFAULT_COMPARTMENT,
                coins: CoinChoice::Manual(vec![op]),
                recipients: vec![Recipient {
                    address: w.addr(first_receive(&w, ScriptType::P2pkh)).address.clone(),
                    amount: Some(Amount::from_sat(20_000)),
                }],
                fee_rate: 2.0,
                rbf: true,
                allow_mixing: false,
                policy: Default::default(),
            })
            .unwrap();
        let mut good = d.psbt.clone();
        sign(&mut good, &sec(), w.network()).unwrap();
        let mut p = d.psbt.clone();
        let done = Merged {
            complete: true,
            bad: vec![],
        };
        assert_eq!(merge(&mut p, good).unwrap(), done, "{}", st.short());

        let mut lie = d.psbt.clone();
        lie.unsigned_tx.output[0].value -= Amount::from_sat(1);
        sign(&mut lie, &sec(), w.network()).unwrap();
        let mut other = d.psbt.clone();
        other.inputs = lie.inputs.clone();
        let mut p = d.psbt.clone();
        let left_out = Merged {
            complete: false,
            bad: vec![0],
        };
        assert_eq!(merge(&mut p, other).unwrap(), left_out, "{}", st.short());
        if st == ScriptType::P2tr {
            let mut p = d.psbt.clone();
            let witness = lie.inputs[0].final_script_witness.as_ref().unwrap();
            let sig = bitcoin::taproot::Signature::from_slice(&witness[0]).unwrap();
            p.inputs[0].tap_key_sig = Some(sig);
            assert!(!finalize(&mut p));
        }
    }
}

/// From 253 inputs on their count takes three bytes, not one: the fee
/// still reaches the rate asked for. And a rate must be a number.
#[test]
fn fee_covers_many_inputs() {
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2tr)).spk.clone();
    let coins: Vec<OutPoint> = (0..=252).map(|n| fund(&mut w, &spk, 10_000, n)).collect();
    let to = w
        .addr(first_receive(&w, ScriptType::P2wpkh))
        .address
        .clone();
    let mut req = SendRequest {
        compartment: DEFAULT_COMPARTMENT,
        coins: CoinChoice::Manual(coins),
        recipients: vec![Recipient {
            address: to,
            amount: None,
        }],
        fee_rate: 1.0,
        rbf: true,
        allow_mixing: false,
        policy: Default::default(),
    };
    let d = w.build(&req).unwrap();
    let mut p = d.psbt.clone();
    assert_eq!(
        crate::device::sign(&mut p, &sec(), w.network()).unwrap(),
        253
    );
    let vsize = p.extract_tx_unchecked_fee_rate().vsize() as u64;
    assert!(d.fee >= vsize, "{} sat for {vsize} vB", d.fee);
    assert!(d.fee <= vsize + 1);
    for rate in [f64::NAN, f64::INFINITY, 0.5] {
        req.fee_rate = rate;
        assert!(w.build(&req).is_err(), "{rate}");
    }
}

/// A payment that went out although sending it failed, sent again: what
/// the wallet knows of it by then stays.
#[test]
fn sent_again_after_it_confirmed() {
    let (mut w, op, txout) = funded();
    let tx = spend_of(op, 90_000);
    let txid = tx.compute_txid();
    w.record_own(&tx, std::slice::from_ref(&txout), 50);
    let status = TxStatus::Confirmed {
        height: 800_000,
        time: 60,
    };
    w.apply(vec![ChainEvent::Status { txid, status }]);
    w.record_own(&tx, &[txout], 70);
    assert_eq!(w.summary(&txid).unwrap().height, Some(800_000));
}

/// Unused receive addresses are counted back from the next one to the
/// last used one, handed out or not.
#[test]
fn unused_addresses_in_a_row() {
    let mut w = test_wallet();
    let kc = w.addr(first_receive(&w, ScriptType::P2wpkh)).keychain;
    assert_eq!(w.unused_before_next(kc), 0);
    let ids: Vec<_> = (0..25)
        .map(|_| w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap())
        .collect();
    assert_eq!(w.unused_before_next(kc), 25);
    // One in the middle is used: only those after it count. Change does
    // not.
    let spk = w.addr(ids[9]).spk.clone();
    fund(&mut w, &spk, 10_000, 90);
    w.reveal(kc, true, DEFAULT_COMPARTMENT);
    assert_eq!(w.unused_before_next(kc), 15);
}

/// A payment of `sats` to `spk` from someone else, unconfirmed.
fn payment(spk: &ScriptBuf, sats: u64, n: u8) -> Transaction {
    let mut tx = spend_of(OutPoint::new(Txid::from_byte_array([n; 32]), 0), sats);
    tx.output[0].script_pubkey = spk.clone();
    tx
}

fn seen(tx: &Transaction, status: TxStatus) -> ChainEvent {
    ChainEvent::Tx {
        tx: tx.clone(),
        parents: vec![],
        status,
        seen: 1_700_000_100,
    }
}

const NOW: u64 = 1_700_000_100;

#[test]
fn news_of_incoming_payments_once() {
    use crate::news::{News, NewsKind, Watcher};
    let mut w = test_wallet();
    w.dust_threshold = Amount::from_sat(1_000);
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    fund(&mut w, &spk, 10_000, 1);
    let mut n = Watcher::new(&w, NOW);
    assert!(n.news(&w).is_empty(), "what is there is not news");

    let tx = payment(&spk, 50_000, 2);
    let block = |time| TxStatus::Confirmed {
        height: 900_011,
        time,
    };
    w.apply(vec![seen(&tx, TxStatus::Mempool)]);
    let first = News {
        kind: NewsKind::Incoming { confirmed: false },
        txid: Some(tx.compute_txid()),
        sats: 50_000,
    };
    assert_eq!(n.news(&w), [first]);
    assert!(n.news(&w).is_empty());
    // Not again when it confirms, nor through a reorg.
    for status in [block(NOW), TxStatus::Mempool, block(NOW)] {
        w.apply(vec![ChainEvent::Status {
            txid: tx.compute_txid(),
            status,
        }]);
        assert!(n.news(&w).is_empty());
    }
    // First seen in a block; dust is frozen silently.
    let (tx, dust) = (payment(&spk, 7_000, 3), payment(&spk, 999, 4));
    w.apply(vec![seen(&tx, block(NOW)), seen(&dust, TxStatus::Mempool)]);
    let got = n.news(&w);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].kind, NewsKind::Incoming { confirmed: true });
}

/// History a restore, an added account or a longer gap brings is silent;
/// what came while the wallet was closed is not.
#[test]
fn news_leaves_history_out() {
    use crate::news::Watcher;
    let old = TxStatus::Confirmed {
        height: 800_000,
        time: 1_690_000_000,
    };
    // Never synced: news starts now.
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let mut n = Watcher::new(&w, NOW);
    w.apply(vec![seen(&payment(&spk, 50_000, 1), old)]);
    assert!(n.news(&w).is_empty());
    // Synced before, opened much later: news starts at its last block.
    fund(&mut w, &spk, 10_000, 2);
    let mut n = Watcher::new(&w, NOW + 1_000_000);
    let missed = TxStatus::Confirmed {
        height: 900_100,
        time: NOW + 50_000,
    };
    w.apply(vec![
        seen(&payment(&spk, 20_000, 3), old),
        seen(&payment(&spk, 30_000, 4), missed),
    ]);
    let got = n.news(&w);
    assert_eq!(got.iter().map(|n| n.sats).collect::<Vec<_>>(), [30_000]);
}

#[test]
fn news_of_spends_and_alerts() {
    use crate::news::{NewsKind, Watcher};
    let kinds = |n: &mut Watcher, w: &Wallet| -> Vec<NewsKind> {
        n.news(w).iter().map(|n| n.kind).collect()
    };
    let block = TxStatus::Confirmed {
        height: 900_011,
        time: NOW,
    };
    // Sent from here: said when it confirms, once.
    let (mut w, op, prevout) = funded();
    let mut n = Watcher::new(&w, NOW);
    let tx = spend_of(op, 40_000);
    let txid = tx.compute_txid();
    w.record_own(&tx, std::slice::from_ref(&prevout), NOW);
    assert!(kinds(&mut n, &w).is_empty());
    // Gone from the mempool: an alert.
    w.apply(vec![ChainEvent::Dropped { txid }]);
    assert_eq!(kinds(&mut n, &w), [NewsKind::Alert]);
    assert!(kinds(&mut n, &w).is_empty());
    w.apply(vec![ChainEvent::Status {
        txid,
        status: block,
    }]);
    assert_eq!(kinds(&mut n, &w), [NewsKind::Confirmed]);
    assert!(kinds(&mut n, &w).is_empty());

    // Not sent from here.
    let (mut w, op, _) = funded();
    let mut n = Watcher::new(&w, NOW);
    w.apply(vec![seen(&spend_of(op, 40_000), block)]);
    assert_eq!(kinds(&mut n, &w), [NewsKind::Spent]);

    // Our own replacement says nothing until it confirms.
    let (mut w, op, prevout) = funded();
    let mut n = Watcher::new(&w, NOW);
    let (a, b) = (spend_of(op, 40_000), spend_of(op, 39_000));
    w.record_own(&a, std::slice::from_ref(&prevout), NOW);
    w.record_own(&b, std::slice::from_ref(&prevout), NOW + 1);
    w.apply(vec![ChainEvent::Dropped {
        txid: a.compute_txid(),
    }]);
    assert!(kinds(&mut n, &w).is_empty());
}

/// A finished input whose signature leaves the outputs open to change is
/// not taken, from a file or from a device.
#[test]
fn finished_inputs_sign_everything() {
    use crate::device::{merge, take_signatures};
    use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&[7; 32]).unwrap();
    let pk = bitcoin::CompressedPublicKey(key.public_key(&secp));
    let spk = bitcoin::ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
    let tx = bitcoin::Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn::default()],
        output: vec![bitcoin::TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: spk.clone(),
        }],
    };
    let mut asked = bitcoin::Psbt::from_unsigned_tx(tx.clone()).unwrap();
    asked.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: spk.clone(),
    });
    for (ty, taken) in [
        (EcdsaSighashType::All, true),
        (EcdsaSighashType::None, false),
    ] {
        let hash = SighashCache::new(&tx)
            .p2wpkh_signature_hash(0, &spk, Amount::from_sat(10_000), ty)
            .unwrap();
        let sig = bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), &key),
            sighash_type: ty,
        };
        let mut answer = asked.clone();
        answer.inputs[0].final_script_witness = Some(bitcoin::Witness::p2wpkh(&sig, &pk.0));
        let mut p = asked.clone();
        assert_eq!(take_signatures(&mut p, &answer).is_ok(), taken);
        assert_eq!(p.inputs[0].final_script_witness.is_some(), taken);
        let mut p = asked.clone();
        assert_eq!(merge(&mut p, answer).unwrap().complete, taken);
    }
}

/// The Send panel shows an estimate, Review the transaction: the same
/// coins, amounts and fee, and an estimate gives out no address.
#[test]
fn an_estimate_is_the_transaction() {
    let mut w = test_wallet();
    let other = w.add_compartment("Other");
    let kc = w.keychains()[0].id;
    let own = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
    let far = w.reveal(kc, false, other).unwrap();
    let spk = w.addr(own).spk.clone();
    let far_spk = w.addr(far).spk.clone();
    // Two alike: the choice between them must not change either.
    let a = fund(&mut w, &spk, 60_000, 1);
    let b = fund(&mut w, &spk, 60_000, 2);
    let c = fund(&mut w, &far_spk, 90_000, 3);
    let me = w.addr(own).address.to_string();
    let manual = |v: &[OutPoint]| CoinChoice::Manual(v.to_vec());
    let mut reqs = vec![
        pay(SOMEONE, Some(20_000), CoinChoice::Auto),
        pay(SOMEONE, Some(100_000), CoinChoice::Auto),
        pay(SOMEONE, None, CoinChoice::Auto),
        pay(&me, Some(20_000), manual(&[b])),
        pay(SOMEONE, None, manual(&[a])),
        // The change would be dust: it goes to the fee.
        pay(SOMEONE, Some(59_600), manual(&[a])),
    ];
    let mut two = pay(SOMEONE, Some(10_000), manual(&[a, c]));
    two.recipients
        .extend(pay(&me, Some(5_000), CoinChoice::Auto).recipients);
    two.allow_mixing = true;
    two.policy.change_outputs = 3;
    reqs.push(two);
    for (i, req) in reqs.iter().enumerate() {
        let version = w.version();
        let e = w.estimate(req).unwrap();
        let d = w.build(req).unwrap();
        assert_eq!(w.version(), version, "{i}: nothing changed");
        let tx = &d.psbt.unsigned_tx;
        let mut coins: Vec<_> = tx.input.iter().map(|i| i.previous_output).collect();
        let mut shown = e.inputs.clone();
        coins.sort();
        shown.sort();
        assert_eq!(shown, coins, "{i}");
        assert_eq!((e.fee, e.vsize), (d.fee, d.vsize), "{i}");
        assert_eq!(e.to_others, d.external_amount, "{i}");
        assert_eq!(e.change_outputs, d.change.len(), "{i}");
        let change: u64 = d
            .change
            .iter()
            .map(|(v, _)| tx.output[*v].value.to_sat())
            .sum();
        assert_eq!(e.change, change, "{i}");
        assert_eq!(
            e.total_in,
            e.to_others + e.to_self + e.change + e.fee,
            "{i}"
        );
    }
    assert_eq!(w.estimate(&reqs[3]).unwrap().to_self, 20_000);

    // Refused alike.
    w.set_frozen(a, true);
    for req in [
        pay(SOMEONE, Some(1_000), manual(&[a])),
        pay(SOMEONE, Some(1_000), manual(&[c])),
        pay(SOMEONE, Some(100_000), CoinChoice::Auto),
        SendRequest {
            fee_rate: 1e300,
            ..pay(SOMEONE, Some(1_000), CoinChoice::Auto)
        },
        SendRequest {
            fee_rate: f64::NAN,
            ..pay(SOMEONE, Some(1_000), CoinChoice::Auto)
        },
    ] {
        let e = w.estimate(&req).unwrap_err().to_string();
        assert_eq!(e, w.build(&req).unwrap_err().to_string());
    }
}

/// What the coin picker greys out is what the builder refuses.
#[test]
fn unavailable_coins_are_the_ones_refused() {
    use crate::builder::Unavailable;
    let mut w = test_wallet();
    let spk = w.addr(first_receive(&w, ScriptType::P2wpkh)).spk.clone();
    let ok = fund(&mut w, &spk, 50_000, 1);
    let cold = fund(&mut w, &spk, 50_000, 2);
    w.set_frozen(cold, true);
    let policy = Default::default();
    let why = |op: &OutPoint| w.unavailable(w.utxo(op).unwrap(), &policy);
    assert_eq!(why(&ok), None);
    assert_eq!(why(&cold), Some(Unavailable::Frozen));
    for u in w.utxos() {
        let req = pay(SOMEONE, Some(1_000), CoinChoice::Manual(vec![u.outpoint]));
        assert_eq!(why(&u.outpoint).is_none(), w.build(&req).is_ok());
    }
}
