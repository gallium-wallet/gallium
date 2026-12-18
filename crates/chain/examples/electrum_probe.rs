//! Syncs a watch-only wallet against an Electrum server and prints a
//! summary: `cargo run -p illidium-chain --example electrum_probe -- [tls://]HOST:PORT ITEM...`
//! (items: xpub/ypub/zpub, descriptors or addresses; mainnet). With
//! `PROXY=127.0.0.1:9050` it connects through that SOCKS5 proxy (Tor).
//!
//! Then reopens the wallet from its saved form, as the app does after a
//! restart, and syncs again: only what is new should come back.

use std::time::{Duration, Instant};

use illidium_chain::ChainSource;
use illidium_chain::electrum::ElectrumClient;
use illidium_chain::net::{Proxy, Target};
use illidium_core::types::{Chain, ScriptType};
use illidium_core::wallet::Wallet;
use illidium_core::watch::parse_item;

const BACKEND: &str = "electrum-spv";
const QUIET: Duration = Duration::from_secs(3);

/// Syncs until the client has been quiet for a while; returns the number
/// of events, the time taken and the client's description.
fn sync(w: &mut Wallet, t: &mut Target) -> (usize, Duration, String) {
    let mut c = ElectrumClient::new(t.clone(), Chain::Mainnet);
    c.resume(w.known_txs());
    let start = Instant::now();
    let mut quiet = Instant::now();
    let mut watched = 0;
    let mut events = 0;
    while start.elapsed() < Duration::from_secs(120) {
        let n = w.addresses().len();
        if n != watched {
            c.watch(&w.watched_scripts());
            watched = n;
            quiet = Instant::now();
        }
        let ev = c.poll();
        if !ev.is_empty() {
            quiet = Instant::now();
            events += ev.len();
            w.apply(ev);
        }
        if c.description().contains("connected (") && quiet.elapsed() > QUIET {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("fees: {:?}", c.fee_estimates());
    if let Some(pin) = c.learned_pin() {
        println!("pinned certificate {pin}");
        t.pin = Some(pin);
    }
    // The quiet wait at the end is not sync time.
    (
        events,
        start.elapsed().saturating_sub(QUIET),
        c.description(),
    )
}

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().expect("[tls://]HOST:PORT");
    let (tls, server) = match server.strip_prefix("tls://") {
        Some(s) => (true, s),
        None => (false, server.as_str()),
    };
    let (host, port) = server.rsplit_once(':').expect("HOST:PORT");
    let mut target = Target {
        host: host.into(),
        port: port.parse().expect("port"),
        tls,
        pin: None,
        proxy: Proxy::parse(&std::env::var("PROXY").unwrap_or_default()).expect("PROXY"),
        isolation: String::new(),
    };
    let mut w = Wallet::watch_only("probe", Chain::Mainnet);
    for it in args {
        let item = parse_item(&it, Chain::Mainnet).expect("item");
        w.add_watch(&item, ScriptType::P2wpkh, 0).expect("add");
    }
    let (events, took, desc) = sync(&mut w, &mut target);
    let b = w.total_balance();
    println!("server: {desc}");
    println!("tip: {}", w.tip());
    println!("addresses derived: {}", w.addresses().len());
    println!("transactions: {}", w.history().len());
    println!(
        "balance: confirmed {} sat, unconfirmed {} sat, frozen {} sat, {} coins",
        b.confirmed, b.unconfirmed, b.frozen, b.coins
    );
    println!("alerts: {}", w.alerts().len());
    for a in w.alerts().iter().take(5) {
        println!("  {}", a.text);
    }
    let unknown_fee = w.history().iter().filter(|s| s.fee.is_none()).count();
    println!("transactions with unknown fee: {unknown_fee}");
    println!("first sync: {events} events in {:.1}s", took.as_secs_f32());

    // Reopen from the saved form (JSON, as in the wallet file).
    let json = serde_json::to_string(&w.snapshot(BACKEND)).expect("save");
    println!("saved wallet data: {} KiB", json.len() / 1024);
    let data = serde_json::from_str(&json).expect("load");
    let (mut r, _) = Wallet::restore(&data, BACKEND).expect("restore");
    println!(
        "reopened: {} transactions, {} addresses before syncing",
        r.history().len(),
        r.addresses().len()
    );
    let (events, took, _) = sync(&mut r, &mut target);
    println!(
        "second sync: {events} events in {:.1}s; {} transactions, balance {} sat, alerts {}",
        took.as_secs_f32(),
        r.history().len(),
        r.total_balance().confirmed,
        r.alerts().len()
    );
}
