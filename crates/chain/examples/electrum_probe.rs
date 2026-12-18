//! Syncs a watch-only wallet against an Electrum server and prints a
//! summary: `cargo run -p illidium-chain --example electrum_probe -- HOST:PORT ITEM...`
//! (items: xpub/ypub/zpub, descriptors or addresses; mainnet).

use std::time::{Duration, Instant};

use illidium_chain::ChainSource;
use illidium_chain::electrum::ElectrumClient;
use illidium_core::types::{Chain, ScriptType};
use illidium_core::wallet::Wallet;
use illidium_core::watch::parse_item;

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().expect("HOST:PORT");
    let (host, port) = server.rsplit_once(':').expect("HOST:PORT");
    let mut w = Wallet::watch_only("probe", Chain::Mainnet);
    for it in args {
        let item = parse_item(&it, Chain::Mainnet).expect("item");
        w.add_watch(&item, ScriptType::P2wpkh, 0).expect("add");
    }
    let mut c = ElectrumClient::new(host, port.parse().expect("port"), false);
    let start = Instant::now();
    let mut quiet = Instant::now();
    let mut watched = 0;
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
            w.apply(ev);
        }
        if c.description().contains("connected (") && quiet.elapsed() > Duration::from_secs(3) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let b = w.total_balance();
    println!("server: {}", c.description());
    println!("tip: {}", w.tip());
    println!("addresses derived: {}", w.addresses().len());
    println!("transactions: {}", w.history().len());
    println!(
        "balance: confirmed {} sat, unconfirmed {} sat, frozen {} sat, {} coins",
        b.confirmed, b.unconfirmed, b.frozen, b.coins
    );
    println!("fees: {:?}", c.fee_estimates());
    println!("alerts: {}", w.alerts().len());
    for a in w.alerts().iter().take(5) {
        println!("  {}", a.text);
    }
    let unknown_fee = w.history().iter().filter(|s| s.fee.is_none()).count();
    println!("transactions with unknown fee: {unknown_fee}");
    println!("took {:.1}s", start.elapsed().as_secs_f32());
}
