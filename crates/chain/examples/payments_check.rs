//! Payments that go wrong, on regtest (`make payments-check`): Bitcoin Core,
//! electrs, and the wallet's own Electrum client and signing code. Each case
//! asks what the wallet shows and which coins it counts as free.
//!
//! What the app does with a broadcast's answer is repeated here (`Pay`): the
//! app itself is not driven.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::thread::sleep;
use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Address, Amount, Transaction, Txid};
use gallium_chain::electrum::ElectrumClient;
use gallium_chain::net::{CertStore, Target};
use gallium_chain::{ChainSource, unanswered};
use gallium_core::builder::{CoinChoice, Draft, Recipient, SendRequest};
use gallium_core::bump::Replace;
use gallium_core::events::TxStatus;
use gallium_core::keys::AddrPath;
use gallium_core::secrets::Secrets;
use gallium_core::sign::SoftwareSigner;
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::{DEFAULT_COMPARTMENT, Wallet};
use serde_json::Value;

const CHAIN: Chain = Chain::Regtest;
const ELECTRUM: u16 = 50001;
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// What each wallet is given, and what it pays out of it.
const FUNDS: Amount = Amount::ONE_BTC;
const PAID: Amount = Amount::from_sat(20_000_000);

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

fn miner(args: &[&str]) -> Value {
    let mut a = vec!["-rpcwallet=miner"];
    a.extend(args);
    cli(&a)
}

fn text(v: &Value) -> &str {
    v.as_str().expect("a string")
}

fn miner_address() -> Address {
    Address::from_str(text(&miner(&["getnewaddress"])))
        .expect("an address")
        .require_network(CHAIN.network())
        .expect("regtest")
}

fn mine(n: u32) {
    cli(&[
        "generatetoaddress",
        &n.to_string(),
        &miner_address().to_string(),
    ]);
}

/// A block holding exactly `txs`, whatever the mempool has.
fn mine_only(txs: &[&Transaction]) {
    let hexes: Vec<String> = txs.iter().map(|t| serialize_hex(*t)).collect();
    let list = serde_json::to_string(&hexes).expect("a list");
    cli(&["generateblock", &miner_address().to_string(), &list]);
}

/// Takes the last block back.
fn unmine() {
    let tip = cli(&["getbestblockhash"]);
    cli(&["invalidateblock", text(&tip)]);
}

/// Bitcoin Core and electrs, on loopback in a container without a network:
/// there is no other node, and no chain to download.
struct Node {
    electrs: Child,
}

impl Node {
    fn start(keep_mempool: bool) -> Node {
        let core = Command::new("bitcoind")
            .args([
                "-regtest",
                "-datadir=/tmp/core",
                "-connect=0",
                "-listen=0",
                "-dnsseed=0",
                "-fixedseeds=0",
                "-txindex=1",
                "-rest=1",
                "-fallbackfee=0.0002",
                "-daemonwait",
            ])
            .arg(format!("-persistmempool={}", u8::from(keep_mempool)))
            .stdout(Stdio::null())
            .status()
            .expect("bitcoind");
        assert!(core.success(), "bitcoind did not start");
        let log = std::fs::File::create("/tmp/electrs.log").expect("a log");
        let electrs = Command::new("electrs")
            .args([
                "--network=regtest",
                "--daemon-dir=/tmp/core",
                "--db-dir=/tmp/electrs",
                "--daemon-rpc-addr=127.0.0.1:18443",
            ])
            .arg(format!("--electrum-rpc-addr=127.0.0.1:{ELECTRUM}"))
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("electrs");
        let t = Instant::now();
        while TcpStream::connect(("127.0.0.1", ELECTRUM)).is_err() {
            assert!(
                t.elapsed() < Duration::from_secs(60),
                "no electrs: {}",
                std::fs::read_to_string("/tmp/electrs.log").unwrap_or_default()
            );
            sleep(Duration::from_millis(200));
        }
        Node { electrs }
    }

    fn stop(mut self) {
        let _ = self.electrs.kill();
        let _ = self.electrs.wait();
        cli(&["stop"]);
        let t = Instant::now();
        while std::path::Path::new("/tmp/core/regtest/bitcoind.pid").exists() {
            assert!(t.elapsed() < Duration::from_secs(60), "bitcoind stays");
            sleep(Duration::from_millis(200));
        }
    }
}

fn target(port: u16) -> Target {
    Target {
        host: "127.0.0.1".into(),
        port,
        tls: false,
        certs: CertStore::new(),
        proxy: None,
        isolation: String::new(),
    }
}

fn client(port: u16) -> ElectrumClient {
    ElectrumClient::new(target(port), CHAIN)
}

/// What the app does between frames.
fn pump(w: &mut Wallet, c: &mut ElectrumClient) {
    let events = c.poll();
    if w.apply(events) {
        c.watch(&w.watched_scripts());
    }
}

fn until(what: &str, w: &mut Wallet, c: &mut ElectrumClient, done: impl Fn(&Wallet) -> bool) {
    let t = Instant::now();
    loop {
        pump(w, c);
        if done(w) {
            return;
        }
        assert!(
            t.elapsed() < Duration::from_secs(90),
            "{what}: never happened; balance {}, alerts {:?}",
            w.total_balance().total(),
            alerts(w)
        );
        sleep(Duration::from_millis(100));
    }
}

/// Lets the client hear all there is, where nothing should change.
fn settle(w: &mut Wallet, c: &mut ElectrumClient) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(12) {
        pump(w, c);
        sleep(Duration::from_millis(100));
    }
    assert!(c.connected(), "still connected");
}

fn alerts(w: &Wallet) -> Vec<&str> {
    w.alerts().iter().map(|a| a.text.as_str()).collect()
}

fn total(w: &Wallet) -> u64 {
    w.total_balance().total()
}

fn confirmed(w: &Wallet, txid: Txid) -> bool {
    w.tx(&txid)
        .is_some_and(|t| matches!(t.status, TxStatus::Confirmed { .. }))
}

fn not_seen(w: &Wallet, txid: Txid) -> bool {
    w.tx(&txid).expect("the payment").server_dropped
}

fn receive_address(w: &Wallet) -> Address {
    w.addresses()
        .iter()
        .find(|a| {
            matches!(
                a.path,
                AddrPath::Derived {
                    change: false,
                    index: 0
                }
            )
        })
        .expect("an address")
        .address
        .clone()
}

/// A wallet of its own for one case (its own passphrase), and its client.
fn new_wallet(case: &str) -> (Wallet, Secrets, ElectrumClient) {
    let (mut w, secrets) =
        Wallet::from_mnemonic(case, CHAIN, WORDS, case, &[ScriptType::P2wpkh]).expect("a wallet");
    w.recompute();
    let mut c = client(ELECTRUM);
    c.watch(&w.watched_scripts());
    (w, secrets, c)
}

/// The same, holding `FUNDS`, confirmed.
fn funded(case: &str) -> (Wallet, Secrets, ElectrumClient) {
    let (mut w, secrets, mut c) = new_wallet(case);
    miner(&[
        "sendtoaddress",
        &receive_address(&w).to_string(),
        &FUNDS.to_btc().to_string(),
    ]);
    mine(1);
    until("funded", &mut w, &mut c, |w| {
        w.total_balance().confirmed == FUNDS.to_sat()
    });
    (w, secrets, c)
}

/// An address that is nobody's here: Core's wallet would put a payment to
/// its own address back into the mempool.
fn elsewhere() -> Address {
    let (mut w, _) = Wallet::from_mnemonic(
        "elsewhere",
        CHAIN,
        WORDS,
        "elsewhere",
        &[ScriptType::P2wpkh],
    )
    .expect("a wallet");
    w.recompute();
    receive_address(&w)
}

/// A signed payment of `PAID` to someone else.
struct Pay {
    draft: Draft,
    tx: Transaction,
    txid: Txid,
}

impl Pay {
    fn new(w: &mut Wallet, secrets: &Secrets) -> Pay {
        Pay::at(w, secrets, 2.0)
    }

    fn at(w: &mut Wallet, secrets: &Secrets, fee_rate: f64) -> Pay {
        let draft = w
            .build(&SendRequest {
                compartment: DEFAULT_COMPARTMENT,
                coins: CoinChoice::Auto,
                recipients: vec![Recipient {
                    address: elsewhere(),
                    amount: Some(PAID),
                }],
                fee_rate,
                rbf: true,
                allow_mixing: false,
                policy: Default::default(),
            })
            .expect("a payment");
        Pay::sign(w, secrets, draft)
    }

    fn sign(w: &mut Wallet, secrets: &Secrets, draft: Draft) -> Pay {
        let tx = w
            .sign_draft(&draft, &SoftwareSigner { secrets })
            .expect("signed");
        let txid = tx.compute_txid();
        Pay { draft, tx, txid }
    }

    /// As the app does on a server's yes.
    fn send(&self, w: &mut Wallet, c: &mut ElectrumClient) {
        assert_eq!(c.broadcast(&self.tx, 0), Ok(self.txid));
        w.record_own(&self.tx, &self.draft.prevouts, now());
    }

    /// What the wallet should hold while this payment stands.
    fn left(&self) -> u64 {
        (FUNDS - PAID).to_sat() - self.draft.fee
    }
}

fn now() -> u64 {
    gallium_chain::demo::now()
}

/// Our own payment, sped up: the first one is void, nothing is warned about.
fn sped_up() {
    let (mut w, s, mut c) = funded("sped-up");
    let first = Pay::new(&mut w, &s);
    first.send(&mut w, &mut c);
    settle(&mut w, &mut c);
    let draft = w
        .replace(&first.txid, Replace::SpeedUp, 10.0, Default::default())
        .expect("a replacement");
    let second = Pay::sign(&mut w, &s, draft);
    second.send(&mut w, &mut c);
    settle(&mut w, &mut c);
    let check = |w: &Wallet| {
        let old = w.tx(&first.txid).expect("kept");
        assert!(old.conflicted);
        assert_eq!(old.replaced_by, Some(second.txid));
        assert_eq!(total(w), second.left());
        assert_eq!(alerts(w), Vec::<&str>::new());
    };
    check(&w);
    mine(1);
    until("confirmed", &mut w, &mut c, |w| confirmed(w, second.txid));
    check(&w);
}

/// A payment to us that the sender takes back before it confirms.
fn taken_back() {
    let (mut w, _, mut c) = funded("taken-back");
    let incoming = miner(&["sendtoaddress", &receive_address(&w).to_string(), "0.3"]);
    let id = Txid::from_str(text(&incoming)).expect("a txid");
    until("shown", &mut w, &mut c, |w| w.tx(&id).is_some());
    let elsewhere = format!(
        "{{\"outputs\": [{{\"{}\": 0.3}}], \"fee_rate\": 30}}",
        miner_address()
    );
    miner(&["bumpfee", text(&incoming), &elsewhere]);
    until("gone", &mut w, &mut c, |w| w.tx(&id).is_none());
    assert_eq!(total(&w), FUNDS.to_sat());
    mine(1);
}

/// Our payment falls out of every mempool: kept, its coins kept for it, and
/// it can be sent again.
fn dropped(node: Node) -> Node {
    let (mut w, s, mut c) = funded("dropped");
    let pay = Pay::new(&mut w, &s);
    pay.send(&mut w, &mut c);
    settle(&mut w, &mut c);
    node.stop();
    let node = Node::start(false);
    until("not seen", &mut w, &mut c, |w| not_seen(w, pay.txid));
    assert_eq!(total(&w), pay.left(), "its coins are still spent");
    assert!(
        alerts(&w).iter().any(|a| a.contains("left the mempool")),
        "{:?}",
        alerts(&w)
    );
    let spent = pay.tx.input[0].previous_output;
    assert!(w.utxo(&spent).is_none(), "not to be spent twice");
    // The server is new to the client: the same payment goes again.
    until("connected", &mut w, &mut c, |_| true);
    pay.send(&mut w, &mut c);
    until("seen again", &mut w, &mut c, |w| !not_seen(w, pay.txid));
    mine(1);
    until("confirmed", &mut w, &mut c, |w| confirmed(w, pay.txid));
    node
}

/// A confirmed payment's block is taken back, then it confirms again.
fn reorganised() {
    let (mut w, s, mut c) = funded("reorganised");
    let pay = Pay::new(&mut w, &s);
    pay.send(&mut w, &mut c);
    mine(1);
    until("confirmed", &mut w, &mut c, |w| confirmed(w, pay.txid));
    unmine();
    mine_only(&[]);
    mine_only(&[]);
    until("unconfirmed", &mut w, &mut c, |w| !confirmed(w, pay.txid));
    settle(&mut w, &mut c);
    assert_eq!(total(&w), pay.left());
    assert!(!not_seen(&w, pay.txid));
    mine(1);
    until("confirmed again", &mut w, &mut c, |w| {
        confirmed(w, pay.txid)
    });
    assert_eq!(total(&w), pay.left());
    assert_eq!(alerts(&w), Vec::<&str>::new());
}

/// A payment to us is reorganised away for one that pays someone else.
fn reorganised_away() {
    let (mut w, _, mut c) = funded("reorganised-away");
    let incoming = miner(&["sendtoaddress", &receive_address(&w).to_string(), "0.3"]);
    let id = Txid::from_str(text(&incoming)).expect("a txid");
    mine(1);
    until("confirmed", &mut w, &mut c, |w| confirmed(w, id));
    unmine();
    let elsewhere = format!(
        "{{\"outputs\": [{{\"{}\": 0.3}}], \"fee_rate\": 30}}",
        miner_address()
    );
    miner(&["bumpfee", text(&incoming), &elsewhere]);
    mine(1);
    mine(1);
    until("gone", &mut w, &mut c, |w| w.tx(&id).is_none());
    assert_eq!(total(&w), FUNDS.to_sat());
}

/// Our confirmed payment is reorganised away for another one of the same
/// seed (two computers) spending the same coins.
fn reorganised_for_another() {
    let (mut w, s, mut c) = funded("reorganised-for-another");
    let ours = Pay::new(&mut w, &s);
    let (mut twin, ts, mut tc) = new_wallet("reorganised-for-another");
    until("the other computer", &mut twin, &mut tc, |w| {
        w.total_balance().confirmed == FUNDS.to_sat()
    });
    let theirs = Pay::at(&mut twin, &ts, 5.0);
    assert_ne!(ours.txid, theirs.txid);
    ours.send(&mut w, &mut c);
    mine(1);
    until("confirmed", &mut w, &mut c, |w| confirmed(w, ours.txid));
    unmine();
    mine_only(&[&theirs.tx]);
    mine_only(&[]);
    until("the other one", &mut w, &mut c, |w| {
        confirmed(w, theirs.txid)
    });
    settle(&mut w, &mut c);
    assert!(!confirmed(&w, ours.txid), "ours is not in the chain");
    assert!(w.tx(&ours.txid).expect("kept").conflicted, "ours is void");
    assert_eq!(total(&w), theirs.left());
    assert!(
        alerts(&w).iter().any(|a| a.contains("double-spent")),
        "{:?}",
        alerts(&w)
    );
}

/// Passes lines between a client and electrs, but never answers a broadcast;
/// with `deliver`, electrs gets it all the same.
fn deaf(deliver: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("a port").port();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let client = client.expect("a client");
            let server = TcpStream::connect(("127.0.0.1", ELECTRUM)).expect("electrs");
            let swallowed: std::sync::Arc<std::sync::Mutex<Vec<Value>>> = Default::default();
            let (ids, mut to_server) = (swallowed.clone(), server.try_clone().expect("socket"));
            let from_client = BufReader::new(client.try_clone().expect("socket"));
            std::thread::spawn(move || {
                for line in from_client.lines().map_while(Result::ok) {
                    let v: Value = serde_json::from_str(&line).expect("JSON");
                    if v["method"] == "blockchain.transaction.broadcast" {
                        ids.lock().expect("ids").push(v["id"].clone());
                        if !deliver {
                            continue;
                        }
                    }
                    if writeln!(to_server, "{line}").is_err() {
                        break;
                    }
                }
            });
            let mut to_client = client;
            std::thread::spawn(move || {
                for line in BufReader::new(server).lines().map_while(Result::ok) {
                    let v: Value = serde_json::from_str(&line).expect("JSON");
                    let answer = v.get("method").is_none();
                    if answer && swallowed.lock().expect("ids").contains(&v["id"]) {
                        continue;
                    }
                    if writeln!(to_client, "{line}").is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// A broadcast is never answered, and the app is closed. Opened again, the
/// wallet is told what the server has.
fn unanswered_then_restarted(delivered: bool) {
    let case = if delivered {
        "answer-lost"
    } else {
        "send-lost"
    };
    let (mut w, s, mut first) = funded(case);
    drop(first);
    first = client(deaf(delivered));
    first.watch(&w.watched_scripts());
    until("connected", &mut w, &mut first, |w| {
        w.total_balance().confirmed == FUNDS.to_sat()
    });
    settle(&mut w, &mut first);
    let pay = Pay::new(&mut w, &s);
    let e = first.broadcast(&pay.tx, 0).expect_err("no answer");
    assert!(unanswered(&e), "{e}");
    w.record_unsure(&pay.tx, &pay.draft.prevouts, now());
    let saved = w.snapshot("regtest");
    drop((w, first));

    let (mut w, _) = Wallet::restore(&saved, "regtest").expect("opens");
    assert!(not_seen(&w, pay.txid));
    assert_eq!(total(&w), pay.left(), "its coins are kept for it");
    let mut c = client(ELECTRUM);
    c.resume(w.known_txs());
    c.watch(&w.watched_scripts());
    until("connected", &mut w, &mut c, |_| true);
    if delivered {
        settle(&mut w, &mut c);
        assert!(!not_seen(&w, pay.txid), "the server has it");
    } else {
        settle(&mut w, &mut c);
        assert!(not_seen(&w, pay.txid), "the server does not have it");
        assert_eq!(total(&w), pay.left());
        assert!(w.utxo(&pay.tx.input[0].previous_output).is_none());
        assert_eq!(alerts(&w), Vec::<&str>::new());
        pay.send(&mut w, &mut c);
        until("seen", &mut w, &mut c, |w| !not_seen(w, pay.txid));
    }
    mine(1);
    until("confirmed", &mut w, &mut c, |w| confirmed(w, pay.txid));
    assert_eq!(total(&w), pay.left());
}

/// The explorer's lookups: a payment, what it spent and what spent it,
/// waiting and confirmed.
fn explored() {
    use gallium_chain::explore::{Place, Reply, history, spender, transaction};
    let limit = Duration::from_secs(30);
    let (mut w, s, mut c) = funded("explored");
    let pay = Pay::new(&mut w, &s);
    pay.send(&mut w, &mut c);
    // electrs looks at the mempool now and then.
    let t = Instant::now();
    let waiting = loop {
        match transaction(&target(ELECTRUM), &pay.txid, limit) {
            Ok(l) => break l,
            Err(e) => assert!(t.elapsed() < Duration::from_secs(60), "{e}"),
        }
        sleep(Duration::from_millis(500));
    };
    assert_eq!(waiting.place, Place::Mempool);
    let spent: Vec<_> = pay.draft.prevouts.iter().cloned().map(Some).collect();
    assert_eq!(waiting.prevouts, spent);

    mine(1);
    until("confirmed", &mut w, &mut c, |w| confirmed(w, pay.txid));
    let tip = w.tip();
    let found = transaction(&target(ELECTRUM), &pay.txid, limit).expect("found");
    assert_eq!(found.tx, pay.tx);
    let Place::Block { height, time } = found.place else {
        panic!("{:?}", found.place);
    };
    assert_eq!(height, tip);
    assert!(now().abs_diff(time) < 24 * 3600, "{time}");

    // Its coin came from the miner's payment, whose output it spent.
    let coin = pay.tx.input[0].previous_output;
    let before = transaction(&target(ELECTRUM), &coin.txid, limit).expect("found");
    let spk = &before.tx.output[coin.vout as usize].script_pubkey;
    // electrs would read all the address ever did: not without leave.
    let next = spender(&target(ELECTRUM), &coin, spk, false, limit);
    assert!(matches!(next, Ok(Reply::Heavy)));
    let listed = history(&target(ELECTRUM), spk, false, limit);
    assert_eq!(listed, Ok(Reply::Heavy));
    let next = spender(&target(ELECTRUM), &coin, spk, true, limit);
    let Ok(Reply::Found(Some(next))) = next else {
        panic!("not found: {next:?}");
    };
    assert_eq!(next.tx, pay.tx);
    for (i, o) in pay.tx.output.iter().enumerate() {
        let coin = bitcoin::OutPoint::new(pay.txid, i as u32);
        let next = spender(&target(ELECTRUM), &coin, &o.script_pubkey, true, limit);
        assert!(
            matches!(next, Ok(Reply::Found(None))),
            "output {i} is not spent: {next:?}"
        );
    }
    // Its address has both, the newer one first.
    let Ok(Reply::Found(listed)) = history(&target(ELECTRUM), spk, true, limit) else {
        panic!("not listed");
    };
    assert_eq!(listed[0].txid, pay.txid);
    assert_eq!(listed[0].height, Some(tip));
    assert!(listed.iter().any(|l| l.txid == coin.txid));
    // Back to where the coins were mined.
    let mut at = before;
    while !at.tx.is_coinbase() {
        let from = at.tx.input[0].previous_output.txid;
        at = transaction(&target(ELECTRUM), &from, limit).expect("found");
    }
    assert_eq!(at.prevouts, [None]);

    let nowhere = Txid::from_str(&"ab".repeat(32)).expect("an ID");
    let e = transaction(&target(ELECTRUM), &nowhere, limit).expect_err("not there");
    assert!(e.contains("does not have"), "{e}");
}

fn main() {
    std::fs::create_dir_all("/tmp/core").expect("a folder");
    let mut node = Node::start(true);
    cli(&[
        "-named",
        "createwallet",
        "wallet_name=miner",
        "load_on_startup=true",
    ]);
    mine(101);

    let ok = |case: &str| println!("ok: {case}");
    sped_up();
    ok("our payment sped up");
    taken_back();
    ok("a payment to us taken back before confirming");
    node = dropped(node);
    ok("our payment dropped from the mempool, then sent again");
    reorganised();
    ok("our payment's block reorganised, confirmed again");
    reorganised_away();
    ok("a payment to us reorganised away");
    reorganised_for_another();
    ok("our payment reorganised away for another of the same coins");
    unanswered_then_restarted(false);
    ok("broadcast lost, restart: not seen, coins kept, sent again");
    unanswered_then_restarted(true);
    ok("answer lost, restart: the server has it");
    explored();
    ok("the explorer's lookups: back, on, waiting, confirmed, not there");

    node.stop();
}
