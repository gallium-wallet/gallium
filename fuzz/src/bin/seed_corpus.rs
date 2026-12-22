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
use gallium_core::builder::{CoinChoice, Recipient, SendRequest};
use gallium_core::events::{ChainEvent, TxStatus};
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::{DEFAULT_COMPARTMENT, Wallet};
use gallium_pipe::frame::write_frame;
use gallium_pipe::{Call, Reply, Request, Response, VERSION};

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
    let (mut single, s_secrets) = gallium_fuzz::single_wallet();
    let (coins, mut txs) = fund(&mut single);
    let p1 = draft(&single, coins);
    let mut p1s = p1.clone();
    gallium_core::device::sign(&mut p1s, &s_secrets, net).expect("sign");

    let (policy, m_secrets) = gallium_fuzz::multisig();
    let mut multi = Wallet::watch_only("ms", Chain::Mainnet);
    multi.add_multisig(policy.clone()).expect("multisig");
    let (mcoins, mtxs) = fund(&mut multi);
    txs.extend(mtxs);
    let p2 = draft(&multi, mcoins);
    let mut p2s = p2.clone();
    // One seed only: a partly signed PSBT.
    let one = gallium_core::secrets::Secrets::from_data(&{
        let (_, s) = Wallet::from_mnemonic("k", Chain::Mainnet, gallium_fuzz::SEEDS[2], "", &[])
            .expect("seed");
        s.to_data(net)
    })
    .expect("secrets");
    gallium_core::device::sign(&mut p2s, &one, net).expect("sign");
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

    // Electrum sessions: the funding and the spend, from an honest
    // server (no choices), then one that lies now and then.
    let spend = p1s.clone().extract_tx_unchecked_fee_rate();
    let cp_height = gallium_chain::spv::checkpoint(Chain::Mainnet)
        .expect("checkpoint")
        .height as i32;
    for (name, flags, base) in [
        ("regtest", 0u8, 1000),
        ("regtest-resume", 2, 1000),
        ("mainnet", 1, cp_height - 100),
        ("mainnet-resume", 3, cp_height - 100),
    ] {
        let mut pool: Vec<(Vec<u8>, i32)> = txs
            .iter()
            .enumerate()
            .map(|(i, t)| (serialize(t), base + i as i32))
            .collect();
        pool.push((serialize(&spend), 0));
        put(
            "electrum",
            name,
            &gallium_fuzz::electrum_input(flags, &pool, &[]),
        );
        let lies: Vec<u8> = (0..200u32)
            .map(|i| if i % 7 == 3 { (i * 37) as u8 } else { 0 })
            .collect();
        put(
            "electrum",
            &format!("{name}-lies"),
            &gallium_fuzz::electrum_input(flags, &pool, &lies),
        );
    }

    // One-shot lookups: history, balance and coins of the funded scripts.
    {
        use bitcoin::hex::DisplayHex;
        let scripts: Vec<String> = txs
            .iter()
            .map(|t| t.output[0].script_pubkey.to_hex_string())
            .collect();
        let mut lines = vec![serde_json::to_string(&scripts).expect("json")];
        for t in &txs {
            lines.push(
                serde_json::json!([{"tx_hash": t.compute_txid().to_string(), "height": 900_000}])
                    .to_string(),
            );
            lines.push(serde_json::json!({"confirmed": 100_000, "unconfirmed": 0}).to_string());
        }
        lines.push("--".into());
        for t in &txs {
            lines.push(
                serde_json::json!([{"tx_hash": t.compute_txid().to_string(), "tx_pos": 0, "height": 900_000, "value": 100_000}])
                    .to_string(),
            );
        }
        lines.push("--".into());
        // In the order asked: by txid.
        let mut sorted = txs.clone();
        sorted.sort_by_key(|t| t.compute_txid());
        for t in &sorted {
            lines.push(serde_json::json!(serialize(t).to_lower_hex_string()).to_string());
        }
        put("electrum_oneshot", "funded", lines.join("\n").as_bytes());
    }

    // Watch items.
    let zpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    put("watch_text", "zpub", zpub.as_bytes());
    put("watch_text", "multisig", policy.descriptor().as_bytes());
    put(
        "watch_text",
        "mixed",
        format!(
            "{zpub}\nwpkh([73c5da0a/84h/0h/0h]{}/<0;1>/*)\nbc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\n{}",
            gallium_core::watch::parse_xpub(zpub).expect("zpub").0,
            policy.keys[0].expr()
        )
        .as_bytes(),
    );

    // UR: an animated PSBT (one code per line), a single code, and
    // Coldcard-style JSON exports (single-sig, multisig) in `bytes` codes.
    {
        let psbt = vec![0x70u8; 700];
        let mut lines = vec![1u8];
        lines.extend(gallium_hw_qr::ur::psbt_parts(&psbt, 60, 4).join("\n").as_bytes());
        put("ur", "psbt-parts", &lines);
        let mut one = vec![1u8];
        one.extend(gallium_hw_qr::ur::psbt_parts(b"psbt", 60, 0)[0].as_bytes());
        put("ur", "psbt-single", &one);
        let json = format!(
            r#"{{"xfp":"73C5DA0A","bip84":{{"deriv":"m/84'/0'/0'","xpub":"{}"}}}}"#,
            gallium_core::watch::parse_xpub(zpub).expect("zpub").0
        );
        let mut cbor = vec![3u8 << 1];
        minicbor::Encoder::new(&mut cbor)
            .bytes(json.as_bytes())
            .expect("vec");
        put("ur", "coldcard-json", &cbor);
        // Passport's multisig key export (Coldcard's generic multisig JSON).
        let k = &policy.keys[0];
        let json = format!(
            r#"{{"p2wsh_deriv":"{}","p2wsh":"{}","xfp":"{}"}}"#,
            k.path,
            k.xpub,
            k.fingerprint.to_string().to_uppercase()
        );
        let mut cbor = vec![3u8 << 1];
        minicbor::Encoder::new(&mut cbor)
            .bytes(json.as_bytes())
            .expect("vec");
        put("ur", "multisig-json", &cbor);
    }

    // Pipe: a session from the app, and the signer's answers.
    let calls = [
        Call {
            id: 1,
            req: Request::Hello {
                version: VERSION,
                app: "Gallium".into(),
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
                key: None,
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
                devices: Default::default(),
                key_files: Default::default(),
            },
        },
    ];
    put("pipe_signer", "session", &frames(&calls));
    let replies = [
        Reply::Response {
            id: 1,
            res: Response::Hello {
                version: VERSION,
                signer: "Gallium Signer".into(),
            },
        },
        Reply::Response {
            id: 2,
            res: Response::Opened {
                wallet: 1,
                file: "w.gallium".into(),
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
    if let Some(cp) = gallium_chain::spv::checkpoint(Chain::Mainnet) {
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
    // Certificates: self-signed, expired, and one a CA of its own issued.
    let ck = rcgen::generate_simple_self_signed(vec!["electrum.example.org".into()])
        .expect("certificate");
    put("cert", "self-signed", &[[1u8].as_slice(), ck.cert.der()].concat());
    let mut p = rcgen::CertificateParams::new(vec!["localhost".into()]).expect("params");
    p.not_before = rcgen::date_time_ymd(2000, 1, 1);
    p.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let key = rcgen::KeyPair::generate().expect("key");
    let old = p.self_signed(&key).expect("certificate");
    put("cert", "expired", &[[2u8].as_slice(), old.der()].concat());
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");
    let ca_key = rcgen::KeyPair::generate().expect("key");
    let ca_cert = ca.self_signed(&ca_key).expect("ca");
    let leaf = rcgen::CertificateParams::new(vec!["node.example".into()])
        .expect("params")
        .signed_by(&key, &ca_cert, &ca_key)
        .expect("leaf");
    put("cert", "issued", &[[1u8].as_slice(), leaf.der()].concat());

    let _ = ScriptType::ALL;
    println!("corpus written");
}
