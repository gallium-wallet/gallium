//! A server's answers to the explorer's lookups (`chain::explore`): one
//! transaction with what it spends, what spent an output, and an address's
//! transactions. Whatever it
//! answers, a transaction shown is the one asked for, the outputs it spends
//! are those of transactions that hash to their IDs, and only a transaction
//! that really spends the coin is said to have spent it.
//!
//! Input: a line "1" or "2" for how the server is asked (`Way`; without one:
//! whole histories), the transaction asked for (hex), then a line per answer, in the
//! order asked; the spender is looked for after it with the answers left, then the
//! address's. A
//! line is a JSON result, or `{"error": …}`; one that is not JSON, or none,
//! is an error.
#![no_main]
use std::collections::HashMap;

use bitcoin::consensus::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{OutPoint, Transaction, Txid};
use gallium_chain::explore::{Looked, Way, load, load_history, load_spender};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn read(hex: &str) -> Option<Transaction> {
    deserialize(&Vec::<u8>::from_hex(hex).ok()?).ok()
}

fuzz_target!(|data: &[u8]| {
    let (way, data) = match data {
        [b'1', b'\n', rest @ ..] => (Way::FromBlock, rest),
        [b'2', b'\n', rest @ ..] => (Way::Outpoint, rest),
        _ => (Way::Whole, data),
    };
    let mut lines = data.split(|b| *b == b'\n');
    let Some(asked) = lines
        .next()
        .and_then(|l| std::str::from_utf8(l).ok())
        .and_then(read)
    else {
        return;
    };
    // Every transaction the server gave.
    let mut given: HashMap<Txid, Transaction> = HashMap::new();
    let mut requests = 0;
    let mut ask = |reqs: &[(&'static str, Value)]| {
        requests += reqs.len();
        Ok(reqs
            .iter()
            .map(|_| {
                let line = lines.next().ok_or("none")?;
                let v: Value = serde_json::from_slice(line).map_err(|e| e.to_string())?;
                if v.get("error").is_some() {
                    return Err("refused".to_string());
                }
                if let Some(tx) = v.as_str().and_then(read) {
                    given.insert(tx.compute_txid(), tx);
                }
                Ok(v)
            })
            .collect())
    };
    let txid = asked.compute_txid();
    let found = load(&mut ask, &txid);
    let coin = OutPoint::new(txid, 0);
    let next = match asked.output.first() {
        Some(o) => load_spender(&mut ask, way, &coin, &o.script_pubkey),
        None => Ok(None),
    };
    let listed = load_history(&mut ask, way, &bitcoin::ScriptBuf::new());
    // Bounded, whatever is listed: each lookup at most 500 and a few.
    assert!(requests <= 2100, "{requests} requests");

    let check = |l: &Looked| {
        assert_eq!(l.prevouts.len(), l.tx.input.len());
        for (i, p) in l.tx.input.iter().zip(&l.prevouts) {
            if let Some(p) = p {
                let from = &given[&i.previous_output.txid];
                assert_eq!(&from.output[i.previous_output.vout as usize], p);
            }
        }
    };
    if let Ok(l) = found {
        assert_eq!(l.tx.compute_txid(), txid);
        check(&l);
    }
    if let Ok(l) = listed {
        let ids: std::collections::HashSet<Txid> = l.iter().map(|t| t.txid).collect();
        assert_eq!(ids.len(), l.len());
        let order: Vec<u32> = l.iter().map(|t| t.height.unwrap_or(u32::MAX)).collect();
        assert!(order.is_sorted_by(|a, b| a >= b));
    }
    if let Ok(Some(l)) = next {
        assert!(l.tx.input.iter().any(|i| i.previous_output == coin));
        check(&l);
    }
});
