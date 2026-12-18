//! Transactions from a server (never trusted), applied to a wallet: as
//! unconfirmed and confirmed, with the rest of the input as parents.
#![no_main]
use std::sync::OnceLock;

use bitcoin::Transaction;
use bitcoin::consensus::Decodable;
use illidium_core::events::{ChainEvent, TxStatus};
use illidium_core::persist::WalletData;
use illidium_core::wallet::Wallet;
use libfuzzer_sys::fuzz_target;

fn base() -> &'static WalletData {
    static W: OnceLock<WalletData> = OnceLock::new();
    W.get_or_init(|| illidium_fuzz::single_wallet().0.snapshot("x"))
}

fuzz_target!(|data: &[u8]| {
    let mut r = data;
    let mut txs = Vec::new();
    while txs.len() < 16 {
        match Transaction::consensus_decode(&mut r) {
            Ok(t) => txs.push(t),
            Err(_) => break,
        }
    }
    if txs.is_empty() {
        return;
    }
    let (mut w, _) = Wallet::restore(base(), "x").expect("fixture");
    let mut events = vec![ChainEvent::Tip {
        height: 900_000,
        time: 1_700_000_000,
    }];
    for (i, tx) in txs.iter().enumerate() {
        events.push(ChainEvent::Tx {
            tx: tx.clone(),
            parents: txs.iter().filter(|p| *p != tx).cloned().collect(),
            status: if i % 2 == 0 {
                TxStatus::Mempool
            } else {
                TxStatus::Confirmed {
                    height: 899_990,
                    time: 1_699_990_000,
                }
            },
            seen: i as u64,
        });
    }
    w.apply(events);
    let _ = w.total_balance();
    let snap = w.snapshot("x");
    let _ = Wallet::restore(&snap, "x").expect("a saved wallet reopens");
});
