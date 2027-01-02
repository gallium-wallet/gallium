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

/// A value in a card's reply.
enum Cv<'a> {
    U(u64),
    T(&'a str),
    B(&'a [u8]),
    Bool(bool),
    A(&'a [u32]),
    L(&'a [&'a [u8]]),
}

fn card_map(entries: &[(&str, Cv)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut e = minicbor::Encoder::new(&mut out);
    e.map(entries.len() as u64).expect("cbor");
    for (k, v) in entries {
        e.str(k).expect("cbor");
        match v {
            Cv::U(n) => e.u64(*n),
            Cv::T(t) => e.str(t),
            Cv::B(b) => e.bytes(b),
            Cv::Bool(b) => e.bool(*b),
            Cv::A(a) => {
                e.array(a.len() as u64).expect("cbor");
                for n in *a {
                    e.u32(*n).expect("cbor");
                }
                Ok(&mut e)
            }
            Cv::L(l) => {
                e.array(l.len() as u64).expect("cbor");
                for b in *l {
                    e.bytes(b).expect("cbor");
                }
                Ok(&mut e)
            }
        }
        .expect("cbor");
    }
    out
}

/// The `cktap` target's input: what to try, then each reply.
fn card_script(pick: u8, replies: &[&Vec<u8>]) -> Vec<u8> {
    let mut out = vec![pick];
    for r in replies {
        out.push(r.len().min(255) as u8);
        out.extend_from_slice(&r[..r.len().min(255)]);
        out.push(0);
    }
    out
}

fn main() {
    let net = bitcoin::Network::Bitcoin;

    // A camera's pictures: a JPEG and small raw ones.
    let jpeg = include_bytes!("../../../crates/camera/src/test.jpg");
    put("camera", "jpeg", &[&[3, 16, 0, 16, 0, 0, 0][..], jpeg].concat());
    for format in 0..3 {
        let raw = [&[format, 4, 0, 2, 0, 8, 0][..], &[7; 16]].concat();
        put("camera", &format!("raw{format}"), &raw);
    }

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
    // An old Electrum seed's wallet (legacy origins: no master).
    let (mut old, o_secrets) = gallium_fuzz::electrum_old_wallet();
    let (ocoins, otxs) = fund(&mut old);
    txs.extend(otxs);
    let p3 = draft(&old, ocoins);
    let mut p3s = p3.clone();
    gallium_core::device::sign(&mut p3s, &o_secrets, net).expect("sign");
    for (name, p) in [
        ("single", &p1),
        ("single-signed", &p1s),
        ("multi", &p2),
        ("multi-partial", &p2s),
        ("electrum-old", &p3),
        ("electrum-old-signed", &p3s),
    ] {
        put("psbt", name, &p.serialize());
    }

    // Saved wallets.
    for (name, w) in [("single", &single), ("multi", &multi), ("electrum-old", &old)] {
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

    // The explorer: a funded transaction, and the one that spent it.
    {
        use bitcoin::hex::DisplayHex;
        let hex = |t: &bitcoin::Transaction| serialize(t).to_lower_hex_string();
        let refused = r#"{"error": 1}"#.to_string();
        // The answers to what is asked for one transaction.
        let answers = |t: &bitcoin::Transaction| {
            let mut v = vec![
                serde_json::json!(hex(t)).to_string(),
                serde_json::json!({"confirmations": 6, "blocktime": 1_700_000_000}).to_string(),
                serde_json::json!({"height": 900_005, "hex": ""}).to_string(),
            ];
            let mut seen = std::collections::HashSet::new();
            for i in &t.input {
                let from = i.previous_output;
                if from.is_null() || !seen.insert(from.txid) {
                    continue;
                }
                let parent = txs.iter().find(|p| p.compute_txid() == from.txid);
                v.push(parent.map_or(refused.clone(), |p| serde_json::json!(hex(p)).to_string()));
            }
            v
        };
        let coin = spend.input[0].previous_output;
        let first = txs
            .iter()
            .find(|t| t.compute_txid() == coin.txid)
            .expect("its coin");
        let mut lines = vec![hex(first)];
        lines.extend(answers(first));
        lines.push(serde_json::json!("status").to_string());
        lines.push(
            serde_json::json!([
                {"tx_hash": coin.txid.to_string(), "height": 900_000},
                {"tx_hash": spend.compute_txid().to_string(), "height": 0},
            ])
            .to_string(),
        );
        lines.push(serde_json::json!(hex(&spend)).to_string());
        lines.extend(answers(&spend));
        put("explore", "followed", lines.join("\n").as_bytes());
        lines.truncate(4);
        put("explore", "alone", lines.join("\n").as_bytes());
    }

    // A list of known addresses, whole and cut short.
    let path = std::env::temp_dir().join("gallium-seed.db");
    let _ = std::fs::remove_file(&path);
    gallium_intel::make(
        &path,
        &[("title", "Known"), ("color", "red"), ("warn", "1")],
        &[("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "Somebody", "a note")],
    )
    .expect("a list");
    let list = std::fs::read(&path).expect("read back");
    put("intel", "list", &list);
    put("intel", "cut", &list[..list.len() / 2]);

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
        // The same key in a `crypto-account`, as Keycard Shell shows it:
        // wsh(key) with its use-info, origin and parent.
        put("ur", "shell-multisig", &shell_account(k));
        // Its answer to a message: request id, 65 bytes, public key.
        let mut answer = vec![0u8];
        let mut e = minicbor::Encoder::new(&mut answer);
        e.map(3).expect("vec").u8(1).expect("vec");
        e.tag(minicbor::data::Tag::new(37)).expect("vec");
        e.bytes(&[9; 16]).expect("vec");
        e.u8(2).expect("vec").bytes(&[31; 65]).expect("vec");
        e.u8(3).expect("vec").bytes(&[2; 33]).expect("vec");
        put("ur", "btc-signature", &answer);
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

    // The radio: both directions, the first byte naming the reader.
    {
        use gallium_pipe::radio::{FromRadio, Packet, Says, Status, Text, ToRadio};
        let data = Packet::new(&[7; 244]).expect("packet");
        let mut asked = vec![0];
        asked.extend(frames(&[
            ToRadio::Scan { scan: 1 },
            ToRadio::Connect {
                scan: 1,
                device: 0,
                link: 1,
            },
            ToRadio::Send {
                link: 1,
                data: data.clone(),
            },
            ToRadio::Disconnect { link: 1 },
            ToRadio::Off,
        ]));
        put("radio", "asked", &asked);
        let mut told = vec![1];
        told.extend(frames(&[
            FromRadio::Status { status: Status::On },
            FromRadio::Found {
                scan: 1,
                device: 0,
                kind: Text::tame("trezor"),
                name: Text::tame("Trezor Safe 7"),
                says: Says {
                    pairing: true,
                    full: false,
                },
            },
            FromRadio::Linked { link: 1 },
            FromRadio::Packet { link: 1, data },
            FromRadio::Ended {
                link: 1,
                why: Text::tame("the device disconnected"),
            },
            FromRadio::Gone {
                why: Text::tame("it stopped"),
            },
        ]));
        put("radio", "told", &told);
    }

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
    // Electrum seeds: one of each type, Electrum's test phrases.
    for (name, text) in [
        ("standard", "cycle rocket west magnet parrot shuffle foot correct salt library feed song\n"),
        ("segwit", "bitter grass shiver impose acquire brush forget axis eager alone wine silver\nDid you ever hear"),
        ("2fa", "kiss live scene rude gate step hip quarter bunker oxygen motor glove\n"),
        ("2fa-pre27", "bind clever room kidney crucial sausage spy edit canvas soul liquid ribbon slam open alpha suffer gate relax voice carpet law hill woman tonight abstract\n"),
        ("2fa-segwit", "universe topic remind silver february ranch shine worth innocent cattle enhance wise\n"),
        ("old", "powerful random nobody notice nothing important anyway look away hidden message over\n"),
        ("old-odd", "early given garden bond decay curtain companion random storm chair learn lust\n"),
        ("old-hex", "acb740e454c3134901d7c8f16497cc1c\n"),
        ("short", "9dk\n"),
        ("spanish", "alm\u{ed}bar tibio superar vencer hacha peat\u{f3}n pr\u{ed}ncipe matar consejo polen veh\u{ed}culo odisea\nara\u{f1}a"),
    ] {
        put("electrum_seed", name, text.as_bytes());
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

    // Coinkite cards: a conversation of replies (length, CBOR, status 0 =
    // 9000), as a SATSCARD and a TAPSIGNER would start it.
    let card_key = bitcoin::secp256k1::PublicKey::from_secret_key(
        &bitcoin::secp256k1::Secp256k1::new(),
        &bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).expect("key"),
    )
    .serialize();
    let status_sc = card_map(&[
        ("proto", Cv::U(1)),
        ("ver", Cv::T("1.0.3")),
        ("birth", Cv::U(700_001)),
        ("slots", Cv::A(&[0, 10])),
        ("addr", Cv::T("bc1qdu05evh9kw___28z8fr")),
        ("pubkey", Cv::B(&card_key)),
        ("card_nonce", Cv::B(&[9; 16])),
    ]);
    let read = card_map(&[
        ("sig", Cv::B(&[1; 64])),
        ("pubkey", Cv::B(&card_key)),
        ("card_nonce", Cv::B(&[8; 16])),
    ]);
    let certs = card_map(&[("cert_chain", Cv::L(&[&[31; 65], &[40; 65]]))]);
    let error = card_map(&[("error", Cv::T("bad auth")), ("code", Cv::U(401))]);
    // A SATSCARD's status as firmware 1.0.3 sends it (an indefinite map,
    // made-up values), then the same replies.
    let indefinite: Vec<u8> = {
        let h = "bf6570726f746f016376657265312e302e336562697274681a000c350065736c6f747382010a646164647278236263317177353038643671655f5f5f7a6172766172793063357877376b763866337434667075626b657958210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817986a636172645f6e6f6e63655042000102030405060708090a0b0c0d0eff";
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex")).collect()
    };
    put("cktap", "satscard-indefinite", &card_script(0, &[&indefinite, &read, &read, &certs, &read]));
    for (pick, name, replies) in [
        (0u8, "satscard-read", vec![&status_sc, &read, &read, &certs, &read]),
        (1, "satscard-dump", vec![&status_sc, &read, &error, &read]),
        (2, "certs", vec![&status_sc, &certs, &read]),
    ] {
        put("cktap", name, &card_script(pick, &replies));
    }
    let status_ts = card_map(&[
        ("proto", Cv::U(1)),
        ("ver", Cv::T("1.0.3")),
        ("birth", Cv::U(700_001)),
        ("tapsigner", Cv::Bool(true)),
        ("path", Cv::A(&[0x8000_0054, 0x8000_0000, 0x8000_0000])),
        ("num_backups", Cv::U(1)),
        ("pubkey", Cv::B(&card_key)),
        ("card_nonce", Cv::B(&[9; 16])),
    ]);
    let derive = card_map(&[
        ("sig", Cv::B(&[1; 64])),
        ("chain_code", Cv::B(&[2; 32])),
        ("master_pubkey", Cv::B(&card_key)),
        ("pubkey", Cv::B(&card_key)),
        ("card_nonce", Cv::B(&[8; 16])),
    ]);
    let xpub = card_map(&[("xpub", Cv::B(&[4; 78])), ("card_nonce", Cv::B(&[7; 16]))]);
    put("cktap", "tapsigner-derive", &card_script(3, &[&status_ts, &derive, &xpub, &status_ts]));
    put("cktap", "tapsigner-sign", &card_script(4, &[&status_ts, &read, &status_ts]));

    // A Keycard: every call on each version, its replies as they are (the
    // records run out at once), then with one record of each kind.
    for choice in 0..=255u8 {
        if choice >> 3 & 7 < 2 {
            put("keycard", &format!("call{choice}"), &[choice]);
        }
    }
    for what in 1..6u8 {
        let record = [&[0x85, what, 4][..], &[0xA0, 2, 0x80, 0]].concat();
        put("keycard", &format!("change{what}"), &record);
    }
    // A Coldcard: the same, its replies changed behind the encryption or
    // on the cable.
    for choice in 0..=255u8 {
        if choice & 0x38 == 0 {
            put("coldcard", &format!("call{choice}"), &[choice]);
        }
    }
    for what in 1..6u8 {
        put("coldcard", &format!("change{what}"), &[5, 0, 0, 0, 0, what, 4, 0xA0, 2, 3, 3]);
    }
    let reply = |kind: &[u8], rest: &[u8]| [&[0][..], kind, rest].concat();
    let file = [&80u32.to_le_bytes()[..], &[7; 32]].concat();
    put("coldcard", "file", &reply(b"strx", &file));
    put("coldcard", "message", &reply(b"smrx", &[&[2, 0, 0, 0, b'b', b'c'][..], &[31; 65]].concat()));
    put("coldcard", "key", &reply(b"mypb", &[&[4; 68][..], &[1, 0, 0, 0, b'x']].concat()));

    // The parsers' own shapes: 3.x and 4.x answers to SELECT, a key.
    let first = [
        &[0xA4, 0x5B, 0x8F, 16][..], &[1; 16], &[0x80, 33, 2], &[1; 32], &[2, 2, 3, 2, 2, 1, 5, 0x8E, 32],
    ].concat();
    put("keycard", "select-first", &[&[0][..], &first, &[7; 32], &[0x8D, 1, 0x1F]].concat());
    put("keycard", "key", &[&[0, 0xA1, 0x43, 0x80, 0x41, 4][..], &[7; 64]].concat());

    let _ = ScriptType::ALL;
    println!("corpus written");
}

/// A `crypto-account` holding `wsh(k)`, after the target's mode byte.
fn shell_account(k: &gallium_core::multisig::MultiKey) -> Vec<u8> {
    use bitcoin::bip32::ChildNumber;
    use minicbor::data::Tag;
    let fp = u32::from_be_bytes(k.fingerprint.to_bytes());
    let mut out = vec![0u8];
    let mut e = minicbor::Encoder::new(&mut out);
    let mut write = || -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
        e.map(2)?.u8(1)?.u32(fp)?.u8(2)?.array(1)?;
        for t in [308, 401, 303] {
            e.tag(Tag::new(t))?;
        }
        e.map(5)?.u8(3)?.bytes(&k.xpub.public_key.serialize())?;
        e.u8(4)?.bytes(k.xpub.chain_code.as_bytes())?;
        e.u8(5)?.tag(Tag::new(305))?.map(2)?;
        e.u8(1)?.u8(0)?.u8(2)?.u8(0)?;
        e.u8(6)?.tag(Tag::new(304))?.map(2)?;
        e.u8(1)?.array(2 * k.path.len() as u64)?;
        for c in &k.path {
            let (ChildNumber::Hardened { index } | ChildNumber::Normal { index }) = *c;
            e.u32(index)?.bool(c.is_hardened())?;
        }
        e.u8(2)?.u32(fp)?;
        e.u8(8)?
            .u32(u32::from_be_bytes(k.xpub.parent_fingerprint.to_bytes()))?;
        Ok(())
    };
    write().expect("vec");
    out
}
