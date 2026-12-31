//! Gallium's backups checked from outside, with Bitcoin Core on regtest
//! (`make backup-check`). For each wallet, two results kept apart:
//!
//! - Do others read them? Core takes the descriptors of the backup text,
//!   derives the same receive and change addresses and sees a payment.
//! - Do they give the money back? A wallet made again from nothing but what
//!   the restore list names (the words, the passphrase, the paths; a
//!   multisig's descriptor and enough words) sees the coins, spends them,
//!   and Core accepts the payment.
//!
//! Signing is `core::device::sign`, what the signer runs. Not checked here:
//! Electrum seeds, private keys, watched addresses, devices.

use std::process::Command;
use std::str::FromStr;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Address, Amount, Transaction, Txid};
use gallium_core::backup::backup_text;
use gallium_core::builder::{CoinChoice, Recipient, SendRequest};
use gallium_core::events::{ChainEvent, TxStatus};
use gallium_core::keys::AddrPath;
use gallium_core::multisig::{MultiKey, Policy, bip48_path, parse_descriptor};
use gallium_core::restore;
use gallium_core::secrets::Secrets;
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::{DEFAULT_COMPARTMENT, Wallet};
use serde_json::{Value, json};

const CHAIN: Chain = Chain::Regtest;
/// Addresses of each chain compared and watched.
const COMPARED: usize = 10;

const WORDS: [&str; 3] = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
];

fn cli(args: &[&str]) -> Value {
    let out = Command::new("bitcoin-cli")
        .args(["-regtest", "-datadir=/tmp/core"])
        .args(args)
        .output()
        .expect("bitcoin-cli");
    assert!(
        out.status.success(),
        "bitcoin-cli {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("text");
    let text = text.trim();
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.into()))
}

fn text(v: &Value) -> &str {
    v.as_str().expect("a string")
}

/// Mines `n` blocks to the miner.
fn mine(n: u32) {
    let to = cli(&["-rpcwallet=miner", "getnewaddress"]);
    cli(&["generatetoaddress", &n.to_string(), text(&to)]);
}

/// Receive (0) or change (1) addresses of a wallet's keychain.
fn addresses(w: &Wallet, keychain: u32, chain: u32) -> Vec<String> {
    let mut found: Vec<(u32, String)> = w
        .addresses()
        .iter()
        .filter(|a| a.keychain == keychain)
        .filter_map(|a| match a.path {
            AddrPath::Derived { change, index } if u32::from(change) == chain => {
                Some((index, a.address.to_string()))
            }
            _ => None,
        })
        .collect();
    found.sort();
    found.into_iter().take(COMPARED).map(|a| a.1).collect()
}

/// Core's own watch-only wallet of `descriptors`.
fn watch(name: &str, descriptors: &[String]) {
    cli(&["createwallet", name, "true", "true"]);
    let imports: Vec<Value> = descriptors
        .iter()
        .map(|d| json!({"desc": d, "timestamp": 0, "range": [0, 49]}))
        .collect();
    let answer = cli(&[
        &format!("-rpcwallet={name}"),
        "importdescriptors",
        &Value::Array(imports).to_string(),
    ]);
    for a in answer.as_array().expect("a list") {
        assert_eq!(a["success"], true, "importdescriptors: {a}");
    }
}

/// Core's balance of its watch-only wallet.
fn balance(name: &str) -> Amount {
    let b = cli(&[&format!("-rpcwallet={name}"), "getbalances"]);
    let mine = &b["mine"]["trusted"];
    Amount::from_btc(mine.as_f64().expect("a number")).expect("an amount")
}

fn raw(txid: &str) -> (Transaction, Value) {
    let v = cli(&["getrawtransaction", txid, "true"]);
    (deserialize_hex(text(&v["hex"])).expect("a transaction"), v)
}

/// Gives `w` what Core knows of the watch-only wallet's transactions, as a
/// server would.
fn sync(w: &mut Wallet, watcher: &str) {
    let list = cli(&[
        &format!("-rpcwallet={watcher}"),
        "listtransactions",
        "*",
        "1000",
        "0",
        "true",
    ]);
    let mut seen: Vec<Txid> = Vec::new();
    let mut events = Vec::new();
    for t in list.as_array().expect("a list") {
        let txid = text(&t["txid"]);
        let id = Txid::from_str(txid).expect("a txid");
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        let (tx, v) = raw(txid);
        let parents = tx
            .input
            .iter()
            .filter(|i| !i.previous_output.is_null())
            .map(|i| raw(&i.previous_output.txid.to_string()).0)
            .collect();
        let header = cli(&["getblockheader", text(&v["blockhash"])]);
        let height = header["height"].as_u64().expect("a height") as u32;
        let time = header["time"].as_u64().expect("a time");
        events.push(ChainEvent::Tx {
            tx,
            parents,
            status: TxStatus::Confirmed { height, time },
            seen: time,
        });
    }
    let height = cli(&["getblockcount"]).as_u64().expect("a count") as u32;
    events.push(ChainEvent::Tip { height, time: 0 });
    w.apply(events);
}

/// The descriptors in a wallet's backup text.
fn descriptors(w: &Wallet) -> Vec<String> {
    backup_text(w)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Descriptor ("))
        .filter_map(|l| l.split_once("): "))
        .map(|(_, d)| d.to_string())
        .collect()
}

/// Do others read it: Core's addresses from the backup's descriptors are
/// the wallet's, and it sees what is paid to the first. The amount paid.
fn others_read(name: &str, w: &Wallet) -> Amount {
    let ds = descriptors(w);
    assert_eq!(
        ds.len(),
        w.keychains().len(),
        "a descriptor for each keychain"
    );
    for (k, d) in ds.iter().enumerate() {
        let got = cli(&["deriveaddresses", d, &format!("[0,{}]", COMPARED - 1)]);
        for chain in 0..2 {
            let core: Vec<&str> = got[chain]
                .as_array()
                .expect("a list")
                .iter()
                .map(text)
                .collect();
            let ours = addresses(w, k as u32, chain as u32);
            assert_eq!(ours.len(), COMPARED, "{name}: our own addresses");
            assert_eq!(core, ours, "{name}: chain {chain}");
        }
    }
    watch(name, &ds);
    // One payment to each account, on the address after its first.
    let mut paid = Amount::ZERO;
    for k in 0..ds.len() {
        let to = &addresses(w, k as u32, 0)[1];
        cli(&["-rpcwallet=miner", "sendtoaddress", to, "0.5"]);
        paid += Amount::from_btc(0.5).expect("an amount");
    }
    mine(1);
    assert_eq!(balance(name), paid, "{name}: Core sees the payments");
    paid
}

/// Spends all of `w` to the miner with `signers`, through Core.
fn spend(name: &str, w: &Wallet, signers: &[&Secrets], paid: Amount) {
    let to = cli(&["-rpcwallet=miner", "getnewaddress"]);
    let address = Address::from_str(text(&to))
        .expect("an address")
        .require_network(CHAIN.network())
        .expect("regtest");
    let draft = w
        .build(&SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Auto,
            recipients: vec![Recipient {
                address,
                amount: None,
            }],
            fee_rate: 2.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        })
        .expect("a payment");
    let mut psbt = draft.psbt.clone();
    for s in signers {
        gallium_core::device::sign(&mut psbt, s, CHAIN.network()).expect("signs");
    }
    assert!(
        gallium_core::device::finalize(&mut psbt),
        "{name}: fully signed"
    );
    let tx = w.finish_signed(&draft, psbt).expect("finished");
    let txid = cli(&["sendrawtransaction", &serialize_hex(&tx)]);
    assert_eq!(text(&txid), tx.compute_txid().to_string());
    mine(1);
    let received = cli(&["-rpcwallet=miner", "gettransaction", text(&txid)]);
    assert_eq!(received["confirmations"], 1, "{name}: confirmed");
    assert_eq!(balance(name), Amount::ZERO, "{name}: nothing left behind");
    let fee = paid - tx.output[0].value;
    assert!(
        fee < Amount::from_sat(10_000),
        "{name}: all of it, less the fee"
    );
}

/// The type and path of each account the restore list names.
fn listed_accounts(list: &[String]) -> Vec<(ScriptType, DerivationPath)> {
    let line = list
        .iter()
        .find_map(|l| l.strip_prefix("Where the coins are: "))
        .expect("the list names the accounts");
    line.trim_end_matches('.')
        .split("; ")
        .map(|a| {
            let (label, path) = a.split_once(" at ").expect("a type and a path");
            let t = ScriptType::ALL
                .into_iter()
                .find(|t| t.label() == label)
                .expect("a type");
            (t, DerivationPath::from_str(path).expect("a path"))
        })
        .collect()
}

fn single(name: &str, t: ScriptType, words: &str, passphrase: &str) {
    let (mut original, secrets) =
        Wallet::from_mnemonic(name, CHAIN, words, passphrase, &[t]).expect("a wallet");
    original.recompute();
    let paid = others_read(name, &original);
    let list = restore::of_wallet(&original);
    let first = addresses(&original, 0, 0)[0].clone();
    drop((original, secrets));

    // From here on only the words, the passphrase and the list.
    let (mut again, secrets) =
        Wallet::from_mnemonic("restored", CHAIN, words, passphrase, &[]).expect("a wallet");
    for (i, (t, path)) in listed_accounts(&list).into_iter().enumerate() {
        again
            .add_account_path(&format!("account {i}"), path, t, &secrets)
            .expect("an account");
    }
    again.recompute();
    assert_eq!(addresses(&again, 0, 0)[0], first, "{name}: restored");
    sync(&mut again, name);
    assert_eq!(
        again.total_balance().total(),
        paid.to_sat(),
        "{name}: coins"
    );
    spend(name, &again, &[&secrets], paid);

    if !passphrase.is_empty() {
        // The words alone open another wallet, as the list says.
        let (other, _) =
            Wallet::from_mnemonic("without", CHAIN, words, "", &[t]).expect("a wallet");
        assert_ne!(addresses(&other, 0, 0)[0], first, "{name}: needs it");
    }
    println!("ok: {name}: Core reads the backup; restored from the list, spent");
}

fn vault(name: &str, st: ScriptType) {
    let secp = Secp256k1::new();
    let secrets: Vec<Secrets> = WORDS
        .iter()
        .map(|w| {
            Wallet::from_mnemonic("key", CHAIN, w, "", &[])
                .expect("a key")
                .1
        })
        .collect();
    let path = bip48_path(CHAIN.coin_type(), 0, st).expect("a path");
    let keys = secrets
        .iter()
        .map(|s| {
            let master: &Xpriv = s.master.as_ref().expect("a master key");
            let account = master.derive_priv(&secp, &path).expect("derives");
            MultiKey {
                fingerprint: master.fingerprint(&secp),
                path: path.clone(),
                xpub: Xpub::from_priv(&secp, &account),
            }
        })
        .collect();
    let policy = Policy::new(2, keys, st, CHAIN.network()).expect("a policy");
    let mut original = Wallet::watch_only(name, CHAIN);
    original.add_multisig(policy).expect("a vault");
    original.recompute();
    let paid = others_read(name, &original);
    let kept = descriptors(&original).remove(0);
    drop((original, secrets));

    // From here on only the descriptor and two of the three seeds' words.
    let policy = parse_descriptor(&kept, CHAIN.network()).expect("the descriptor");
    let mut again = Wallet::watch_only("restored", CHAIN);
    again.add_multisig(policy).expect("a vault");
    again.recompute();
    sync(&mut again, name);
    assert_eq!(
        again.total_balance().total(),
        paid.to_sat(),
        "{name}: coins"
    );
    let two: Vec<Secrets> = [WORDS[2], WORDS[0]]
        .iter()
        .map(|w| {
            Wallet::from_mnemonic("key", CHAIN, w, "", &[])
                .expect("a key")
                .1
        })
        .collect();
    spend(name, &again, &[&two[0], &two[1]], paid);
    println!("ok: {name}: Core reads the backup; restored from the list, spent");
}

fn main() {
    // Regtest, and nothing to talk to: Core never fetches a chain.
    std::fs::create_dir_all("/tmp/core").expect("a folder");
    let started = Command::new("bitcoind")
        .args([
            "-regtest",
            "-datadir=/tmp/core",
            "-connect=0",
            "-listen=0",
            "-dnsseed=0",
            "-fixedseeds=0",
            "-txindex=1",
            "-fallbackfee=0.0002",
            "-daemonwait",
        ])
        .stdout(std::process::Stdio::null())
        .status()
        .expect("bitcoind");
    assert!(started.success(), "bitcoind did not start");
    cli(&["createwallet", "miner"]);
    mine(101);

    // The author's own first: native segwit, with and without a passphrase.
    single("segwit", ScriptType::P2wpkh, WORDS[0], "");
    single(
        "segwit-passphrase",
        ScriptType::P2wpkh,
        WORDS[0],
        "a passphrase",
    );
    single("nested", ScriptType::P2shP2wpkh, WORDS[1], "");
    single("legacy", ScriptType::P2pkh, WORDS[1], "");
    single("taproot", ScriptType::P2tr, WORDS[2], "");
    vault("vault", ScriptType::P2wshMulti);
    vault("nested-vault", ScriptType::P2shP2wshMulti);

    cli(&["stop"]);
}
