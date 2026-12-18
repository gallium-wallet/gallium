//! Writes a starting corpus for every fuzz target into `corpus/<target>/`:
//! real frames, PSBTs (single-key and multisig, unsigned and partly
//! signed), saved wallets, descriptors, transactions, headers and shares.

use std::path::Path;
use std::str::FromStr;

use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute,
};
use illidium_core::builder::{CoinChoice, Recipient, SendRequest};
use illidium_core::events::{ChainEvent, TxStatus};
use illidium_core::types::{Chain, ScriptType};
use illidium_core::wallet::{DEFAULT_COMPARTMENT, Wallet};
use illidium_pipe::frame::write_frame;
use illidium_pipe::{Call, Reply, Request, Response, VERSION};

fn put(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new("corpus").join(target);
    std::fs::create_dir_all(&dir).expect("corpus dir");
    std::fs::write(dir.join(name), bytes).expect("write seed");
}

fn payment(spk: &ScriptBuf, sats: u64, n: u8) -> Transaction {
    Transaction {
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
    }
}

/// Funds the first receive address of each keychain; returns the coins.
fn fund(w: &mut Wallet) -> (Vec<OutPoint>, Vec<Transaction>) {
    let mut coins = Vec::new();
    let mut txs = Vec::new();
    let mut events = vec![ChainEvent::Tip {
        height: 900_010,
        time: 1_700_000_000,
    }];
    let kcs: Vec<_> = w.keychains().iter().map(|k| k.id).collect();
    for (n, kc) in kcs.into_iter().enumerate() {
        let Some(a) = w.peek_fresh(kc, false) else {
            continue;
        };
        let tx = payment(&w.addr(a).spk.clone(), 100_000, n as u8 + 1);
        coins.push(OutPoint::new(tx.compute_txid(), 0));
        txs.push(tx.clone());
        events.push(ChainEvent::Tx {
            tx,
            parents: vec![],
            status: TxStatus::Confirmed {
                height: 900_000,
                time: 1_700_000_000,
            },
            seen: n as u64,
        });
    }
    w.apply(events);
    (coins, txs)
}

fn draft(w: &Wallet, coins: Vec<OutPoint>) -> bitcoin::Psbt {
    let to = Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        .expect("address")
        .assume_checked();
    w.build(&SendRequest {
        compartment: DEFAULT_COMPARTMENT,
        coins: CoinChoice::Manual(coins),
        recipients: vec![Recipient {
            address: to,
            amount: Some(Amount::from_sat(50_000)),
        }],
        fee_rate: 3.0,
        rbf: true,
        allow_mixing: false,
        policy: Default::default(),
    })
    .expect("draft")
    .psbt
}

fn frames<T: serde::Serialize>(msgs: &[T]) -> Vec<u8> {
    let mut v = Vec::new();
    for m in msgs {
        write_frame(&mut v, m).expect("frame");
    }
    v
}

fn main() {
    let net = bitcoin::Network::Bitcoin;

    // Wallets, drafts, PSBTs.
    let (mut single, s_secrets) = illidium_fuzz::single_wallet();
    let (coins, mut txs) = fund(&mut single);
    let p1 = draft(&single, coins);
    let mut p1s = p1.clone();
    illidium_core::device::sign(&mut p1s, &s_secrets, net).expect("sign");

    let (policy, m_secrets) = illidium_fuzz::multisig();
    let mut multi = Wallet::watch_only("ms", Chain::Mainnet);
    multi.add_multisig(policy.clone()).expect("multisig");
    let (mcoins, mtxs) = fund(&mut multi);
    txs.extend(mtxs);
    let p2 = draft(&multi, mcoins);
    let mut p2s = p2.clone();
    // One seed only: a partly signed PSBT.
    let one = illidium_core::secrets::Secrets::from_data(&{
        let (_, s) = Wallet::from_mnemonic("k", Chain::Mainnet, illidium_fuzz::SEEDS[2], "", &[])
            .expect("seed");
        s.to_data(net)
    })
    .expect("secrets");
    illidium_core::device::sign(&mut p2s, &one, net).expect("sign");
    let _ = &m_secrets;
    for (name, p) in [
        ("single", &p1),
        ("single-signed", &p1s),
        ("multi", &p2),
        ("multi-partial", &p2s),
    ] {
        put("psbt", name, &p.serialize());
    }

    // Saved wallets.
    for (name, w) in [("single", &single), ("multi", &multi)] {
        put(
            "wallet_data",
            name,
            &serde_json::to_vec(&w.snapshot("x")).expect("json"),
        );
    }

    // Transactions from a server.
    put(
        "chain_events",
        "funding",
        &txs.iter().flat_map(serialize).collect::<Vec<u8>>(),
    );
    put(
        "chain_events",
        "spend",
        &serialize(&p1s.clone().extract_tx_unchecked_fee_rate()),
    );

    // Watch items.
    let zpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    put("watch_text", "zpub", zpub.as_bytes());
    put("watch_text", "multisig", policy.descriptor().as_bytes());
    put(
        "watch_text",
        "mixed",
        format!(
            "{zpub}\nwpkh([73c5da0a/84h/0h/0h]{}/<0;1>/*)\nbc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\n{}",
            illidium_core::watch::parse_xpub(zpub).expect("zpub").0,
            policy.keys[0].expr()
        )
        .as_bytes(),
    );

    // Pipe: a session from the app, and the signer's answers.
    let calls = [
        Call {
            id: 1,
            req: Request::Hello {
                version: VERSION,
                app: "Illidium".into(),
            },
        },
        Call {
            id: 2,
            req: Request::SaveWallet {
                wallet: 1,
                data: Box::new(single.snapshot("x")),
            },
        },
        Call {
            id: 3,
            req: Request::SignPsbt {
                wallet: 1,
                psbt: p2s.to_string(),
            },
        },
        Call {
            id: 4,
            req: Request::CreateMultisig {
                name: "Vault".into(),
                network: "Mainnet".into(),
                descriptor: policy.descriptor(),
                seeds: vec![1, 2],
                dust: 546,
            },
        },
    ];
    put("pipe_signer", "session", &frames(&calls));
    let replies = [
        Reply::Response {
            id: 1,
            res: Response::Hello {
                version: VERSION,
                signer: "Illidium Signer".into(),
            },
        },
        Reply::Response {
            id: 2,
            res: Response::Opened {
                wallet: 1,
                file: "w.illidium".into(),
                encrypted: true,
                data: Box::new(multi.snapshot("x")),
            },
        },
        Reply::Response {
            id: 3,
            res: Response::PsbtSigned {
                psbt: p1s.to_string(),
            },
        },
    ];
    put("pipe_app", "session", &frames(&replies));

    // Headers: the mainnet checkpoint and genesis.
    if let Some(cp) = illidium_chain::spv::checkpoint(Chain::Mainnet) {
        put("spv", "checkpoint", &cp.encode());
    }
    let g = bitcoin::blockdata::constants::genesis_block(net).header;
    put("spv", "genesis", &serialize(&g));

    // Shamir shares: the reference vectors, one file per vector.
    let v: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../crates/signer/data/slip39-vectors.json"
    ))
    .expect("vectors");
    for (i, t) in v.iter().enumerate() {
        let lines: Vec<&str> = t[1]
            .as_array()
            .expect("shares")
            .iter()
            .filter_map(|m| m.as_str())
            .collect();
        put(
            "slip39",
            &format!("vector-{i}"),
            lines.join("\n").as_bytes(),
        );
    }
    let _ = ScriptType::ALL;
    println!("corpus written");
}
