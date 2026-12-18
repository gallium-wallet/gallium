//! A server's answers to the one-shot lookups: which accounts a seed has
//! used (history and balance per script), and the coins of a sweep, which
//! must be real outputs of their (txid-checked) transactions paying the
//! scripts asked for.
//!
//! Input: lines. The first is a JSON array of the scripts (hex); then the
//! lookup answers, one per line (ids from 1), `--`, the `listunspent`
//! answers, `--`, the `transaction.get` answers. A line is a JSON result,
//! or `{"error": …}`; a line that is not JSON is a missing answer.
#![no_main]
use std::collections::HashMap;

use bitcoin::ScriptBuf;
use bitcoin::hex::FromHex;
use illidium_chain::electrum::scripted::{look_up_answers, unspent_answers};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

type Answers = HashMap<u64, Result<Value, String>>;

fn answers(lines: &[&[u8]]) -> Answers {
    let mut m = HashMap::new();
    for (i, l) in lines.iter().enumerate() {
        let Ok(v) = serde_json::from_slice::<Value>(l) else {
            continue;
        };
        let r = match v.get("error") {
            Some(e) if v.as_object().is_some_and(|o| o.len() == 1) => Err(e.to_string()),
            _ => Ok(v),
        };
        m.insert(1 + i as u64, r);
    }
    m
}

fuzz_target!(|data: &[u8]| {
    let lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    let Some((first, rest)) = lines.split_first() else {
        return;
    };
    let scripts: Vec<ScriptBuf> = serde_json::from_slice::<Vec<String>>(first)
        .unwrap_or_default()
        .iter()
        .take(64)
        .filter_map(|h| Vec::<u8>::from_hex(h).ok())
        .map(ScriptBuf::from_bytes)
        .collect();
    let mut parts = rest.split(|l| *l == b"--");
    let lookup = parts.next().unwrap_or(&[]);
    let listed = parts.next().unwrap_or(&[]);
    let txs = parts.next().unwrap_or(&[]);

    if let Ok(uses) = look_up_answers(scripts.len(), answers(lookup)) {
        assert_eq!(uses.len(), scripts.len());
    }

    let mut asked = Vec::new();
    let coins = unspent_answers(&scripts, answers(listed), |txids| {
        asked = txids.to_vec();
        answers(txs)
    });
    if let Ok(coins) = coins {
        let mut seen = std::collections::HashSet::new();
        for c in &coins {
            assert!(c.script < scripts.len());
            assert!(seen.insert(c.outpoint), "{} twice", c.outpoint);
            assert_eq!(c.parent.compute_txid(), c.outpoint.txid);
            assert!(asked.contains(&c.outpoint.txid));
            assert_eq!(
                c.txout().script_pubkey,
                scripts[c.script],
                "a coin paying another script"
            );
        }
    }
});
