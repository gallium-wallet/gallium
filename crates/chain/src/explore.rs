//! Looking up single transactions for the explorer: one by its ID, with the
//! outputs it spends, the one that spent an output, and which an address has.
//!
//! Each transaction must hash to the ID asked for, so its contents, and the
//! amounts taken from the transactions before it, are real. The rest is the
//! server's word: that it is in the chain at all (its signatures are not
//! checked), in which block and when, and that nothing spent an output.
//!
//! Electrum servers cannot be asked what spent an output, only for the whole
//! history of a script. electrs reads every transaction of it for that, and
//! answers nobody else until it is done, nor does it stop when the one who
//! asked is gone: minutes, for a busy address. So that is asked for one
//! output at a time, when the user wants to follow it, and is to be waited
//! for rather than asked again. A block's height and time come with the
//! transaction instead.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use serde_json::{Value, json};

use crate::electrum::{OneShot, read_tx, script_hash};
use crate::net::Target;

/// Transactions asked for at once.
const CHUNK: usize = 50;
/// Of a transaction with more inputs than these from different transactions,
/// the amounts of the rest stay unknown.
const MAX_PARENTS: usize = 500;
/// The most transactions of an address looked through for a spend.
const MAX_CANDIDATES: usize = 500;

/// Where a transaction is, as the server says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// Not every server tells.
    Unknown,
    Mempool,
    Block {
        height: u32,
        /// Unix seconds; 0 if the server did not say.
        time: u64,
    },
}

/// A transaction looked up.
#[derive(Clone, Debug)]
pub struct Looked {
    pub tx: Transaction,
    /// The output each input spends, from a transaction that hashes to its
    /// ID; None if the server did not give it, and for newly mined coins.
    pub prevouts: Vec<Option<TxOut>>,
    pub place: Place,
}

/// A transaction of an address, as the server lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub txid: Txid,
    /// Its block; None: waiting for one.
    pub height: Option<u32>,
}

/// Requests in, their answers out in the same order; an error ends the
/// lookup.
pub type Ask<'a> =
    dyn FnMut(&[(&'static str, Value)]) -> Result<Vec<Result<Value, String>>, String> + 'a;

/// The transaction `txid`, asked of `target` on a connection of its own.
/// Blocking: run it off the UI thread.
pub fn transaction(target: &Target, txid: &Txid, limit: Duration) -> Result<Looked, String> {
    let mut c = OneShot::open(target, limit)?;
    load(&mut |r| c.ask(r), txid)
}

/// The transaction that spent `coin`, an output to `spk`; None if the server
/// knows of none. Blocking, like [`transaction`].
pub fn spender(
    target: &Target,
    coin: &OutPoint,
    spk: &ScriptBuf,
    limit: Duration,
) -> Result<Option<Looked>, String> {
    let mut c = OneShot::open(target, limit)?;
    load_spender(&mut |r| c.ask(r), coin, spk)
}

/// The transactions paying to or spent from `spk`, newest first. Blocking,
/// like [`transaction`].
pub fn history(target: &Target, spk: &ScriptBuf, limit: Duration) -> Result<Vec<Listed>, String> {
    let mut c = OneShot::open(target, limit)?;
    load_history(&mut |r| c.ask(r), spk)
}

/// [`transaction`], whoever answers.
pub fn load(ask: &mut Ask, txid: &Txid) -> Result<Looked, String> {
    let id = txid.to_string();
    let answers = ask(&[
        ("blockchain.transaction.get", json!([id])),
        // With its block; some servers refuse this.
        ("blockchain.transaction.get", json!([id, true])),
        ("blockchain.headers.subscribe", json!([])),
    ])?;
    let mut answers = answers.into_iter();
    let raw = answers
        .next()
        .unwrap_or(Ok(Value::Null))
        .map_err(|_| "the server does not have this transaction")?;
    let tx = read_tx(&raw, txid)?;
    let about = answers.next().and_then(Result::ok);
    let tip = answers.next().and_then(Result::ok);
    let place = place(about.as_ref(), tip.as_ref());
    let prevouts = prevouts(ask, &tx)?;
    Ok(Looked {
        tx,
        prevouts,
        place,
    })
}

/// [`spender`], whoever answers.
pub fn load_spender(
    ask: &mut Ask,
    coin: &OutPoint,
    spk: &ScriptBuf,
) -> Result<Option<Looked>, String> {
    let all = candidates(listed(ask, spk)?, &coin.txid);
    for ids in all[..all.len().min(MAX_CANDIDATES)].chunks(CHUNK) {
        let reqs: Vec<_> = ids.iter().map(get).collect();
        for (id, a) in ids.iter().zip(ask(&reqs)?) {
            let spends = a
                .ok()
                .and_then(|hex| read_tx(&hex, id).ok())
                .is_some_and(|tx| tx.input.iter().any(|i| i.previous_output == *coin));
            if spends {
                return load(ask, id).map(Some);
            }
        }
    }
    if all.len() > MAX_CANDIDATES {
        return Err(format!(
            "the address has {} later transactions, too many to look through",
            all.len()
        ));
    }
    Ok(None)
}

/// [`history`], whoever answers.
pub fn load_history(ask: &mut Ask, spk: &ScriptBuf) -> Result<Vec<Listed>, String> {
    let mut all = listed(ask, spk)?;
    all.sort_by_key(|(h, _)| std::cmp::Reverse(*h));
    let of = |(h, txid)| Listed {
        txid,
        height: u32::try_from(h).ok(),
    };
    Ok(all.into_iter().map(of).collect())
}

/// What the server lists of a script, each transaction once, with its block
/// or `i64::MAX` while it waits for one.
fn listed(ask: &mut Ask, spk: &ScriptBuf) -> Result<Vec<(i64, Txid)>, String> {
    // electrs wants it subscribed to first (it costs the same there).
    let script = json!([script_hash(spk)]);
    let history = ask(&[
        ("blockchain.scripthash.subscribe", script.clone()),
        ("blockchain.scripthash.get_history", script),
    ])?
    .pop()
    .unwrap_or(Ok(Value::Null))
    .map_err(|_| "the server did not list the address's transactions: there may be too many")?;
    Ok(each_once(&history))
}

fn each_once(history: &Value) -> Vec<(i64, Txid)> {
    let mut seen = HashSet::new();
    history
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| {
            let txid = Txid::from_str(h.get("tx_hash")?.as_str()?).ok()?;
            let height = h.get("height").and_then(Value::as_i64).unwrap_or(0);
            // 0 and -1: in the mempool.
            let height = if height > 0 { height } else { i64::MAX };
            seen.insert(txid).then_some((height, txid))
        })
        .collect()
}

fn get(txid: &Txid) -> (&'static str, Value) {
    ("blockchain.transaction.get", json!([txid.to_string()]))
}

/// The height and time from a verbose transaction and the server's tip.
fn place(about: Option<&Value>, tip: Option<&Value>) -> Place {
    let Some(about) = about.filter(|v| v.is_object()) else {
        return Place::Unknown;
    };
    let number = |k: &str| about.get(k).and_then(Value::as_u64).unwrap_or(0);
    let deep = number("confirmations");
    if deep == 0 {
        return Place::Mempool;
    }
    tip.and_then(|t| t.get("height")?.as_u64())
        .and_then(|t| t.checked_add(1)?.checked_sub(deep))
        .and_then(|h| u32::try_from(h).ok())
        .map_or(Place::Unknown, |height| Place::Block {
            height,
            time: number("blocktime"),
        })
}

/// The outputs `tx` spends.
fn prevouts(ask: &mut Ask, tx: &Transaction) -> Result<Vec<Option<TxOut>>, String> {
    let mut seen = HashSet::new();
    let parents: Vec<Txid> = tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .filter(|o| !o.is_null() && seen.insert(o.txid))
        .map(|o| o.txid)
        .take(MAX_PARENTS)
        .collect();
    let mut wanted: HashMap<Txid, Vec<usize>> = HashMap::new();
    for (i, input) in tx.input.iter().enumerate() {
        wanted
            .entry(input.previous_output.txid)
            .or_default()
            .push(i);
    }
    let mut out = vec![None; tx.input.len()];
    for ids in parents.chunks(CHUNK) {
        let reqs: Vec<_> = ids.iter().map(get).collect();
        for (id, a) in ids.iter().zip(ask(&reqs)?) {
            let Some(parent) = a.ok().and_then(|hex| read_tx(&hex, id).ok()) else {
                continue;
            };
            for &i in wanted.get(id).into_iter().flatten() {
                let vout = tx.input[i].previous_output.vout as usize;
                out[i] = parent.output.get(vout).cloned();
            }
        }
    }
    Ok(out)
}

/// Those of a script's transactions that can spend an output of `from`: confirmed ones from its block on, oldest first, then
/// those waiting.
fn candidates(mut all: Vec<(i64, Txid)>, from: &Txid) -> Vec<Txid> {
    let start = all.iter().find(|(_, t)| t == from).map_or(0, |(h, _)| *h);
    all.retain(|(h, t)| t != from && *h >= start);
    all.sort_by_key(|(h, _)| *h);
    all.into_iter().map(|(_, t)| t).collect()
}

#[cfg(test)]
mod tests {
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::{Amount, TxIn, absolute::LockTime, transaction::Version};

    use super::*;

    fn spk(n: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_raw_hash(
            bitcoin::hashes::Hash::from_byte_array([n; 20]),
        ))
    }

    fn tx(spends: &[OutPoint], pays: &[(u8, u64)]) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: spends
                .iter()
                .map(|o| TxIn {
                    previous_output: *o,
                    ..Default::default()
                })
                .collect(),
            output: pays
                .iter()
                .map(|(n, v)| TxOut {
                    value: Amount::from_sat(*v),
                    script_pubkey: spk(*n),
                })
                .collect(),
        }
    }

    /// A server with these transactions (height 0: waiting), at block 100,
    /// that counts what it is asked for.
    struct Server {
        txs: Vec<(Transaction, u64)>,
        verbose: bool,
        fetched: usize,
    }

    impl Server {
        fn ask(
            &mut self,
            reqs: &[(&'static str, Value)],
        ) -> Result<Vec<Result<Value, String>>, String> {
            Ok(reqs
                .iter()
                .map(|(method, p)| match *method {
                    "blockchain.headers.subscribe" => Ok(json!({"height": 100, "hex": ""})),
                    "blockchain.scripthash.subscribe" => Ok(json!("status")),
                    "blockchain.scripthash.get_history" => Ok(Value::Array(
                        self.txs
                            .iter()
                            .filter(|(t, _)| {
                                let pays = |o: &TxOut| p[0] == script_hash(&o.script_pubkey);
                                t.output.iter().any(pays)
                                    || t.input.iter().any(|i| {
                                        let op = i.previous_output;
                                        self.txs.iter().any(|(s, _)| {
                                            s.compute_txid() == op.txid
                                                && pays(&s.output[op.vout as usize])
                                        })
                                    })
                            })
                            .map(|(t, h)| json!({"tx_hash": t.compute_txid().to_string(), "height": h}))
                            .collect(),
                    )),
                    _ => {
                        self.fetched += 1;
                        let found = self
                            .txs
                            .iter()
                            .find(|(t, _)| p[0] == t.compute_txid().to_string());
                        match (found, p.get(1)) {
                            (None, _) => Err("no such transaction".into()),
                            (Some((t, _)), None) => Ok(json!(serialize_hex(t))),
                            (Some(_), _) if !self.verbose => Err("not supported".into()),
                            (Some((_, 0)), _) => Ok(json!({"txid": p[0]})),
                            (Some((_, h)), _) => {
                                Ok(json!({"confirmations": 101 - h, "blocktime": 1000 + h}))
                            }
                        }
                    }
                })
                .collect())
        }
    }

    /// first (block 10) → middle (20) → last (waiting); `middle`'s second
    /// output is not spent.
    fn chain() -> (Server, [Transaction; 3]) {
        let first = tx(&[OutPoint::null()], &[(1, 5000), (2, 7000)]);
        let coin = |t: &Transaction, n| OutPoint::new(t.compute_txid(), n);
        let middle = tx(&[coin(&first, 0), coin(&first, 1)], &[(3, 6000), (4, 5500)]);
        let last = tx(&[coin(&middle, 0)], &[(3, 5900)]);
        let server = Server {
            txs: vec![(first.clone(), 10), (middle.clone(), 20), (last.clone(), 0)],
            verbose: true,
            fetched: 0,
        };
        (server, [first, middle, last])
    }

    #[test]
    fn a_transaction_with_what_it_spends() {
        let (mut s, [first, middle, last]) = chain();
        let r = load(&mut |r| s.ask(r), &middle.compute_txid()).unwrap();
        assert_eq!(r.tx, middle);
        let amounts = |r: &Looked| -> Vec<Option<u64>> {
            r.prevouts
                .iter()
                .map(|p| Some(p.as_ref()?.value.to_sat()))
                .collect()
        };
        assert_eq!(amounts(&r), [Some(5000), Some(7000)]);
        let at = Place::Block {
            height: 20,
            time: 1020,
        };
        assert_eq!(r.place, at);
        // Both inputs are of one transaction, fetched once.
        assert_eq!(s.fetched, 3);

        let r = load(&mut |r| s.ask(r), &last.compute_txid()).unwrap();
        assert_eq!(r.place, Place::Mempool);
        // Newly mined coins come from nowhere.
        let r = load(&mut |r| s.ask(r), &first.compute_txid()).unwrap();
        assert_eq!(amounts(&r), [None]);

        s.verbose = false;
        let r = load(&mut |r| s.ask(r), &middle.compute_txid()).unwrap();
        assert_eq!(r.place, Place::Unknown);
        // What it spends is not known to the server: shown without amounts.
        s.txs.remove(0);
        let r = load(&mut |r| s.ask(r), &middle.compute_txid()).unwrap();
        assert_eq!(amounts(&r), [None, None]);
        assert!(load(&mut |r| s.ask(r), &first.compute_txid()).is_err());
    }

    #[test]
    fn what_spent_an_output() {
        let (mut s, [first, middle, last]) = chain();
        let mut of = |t: &Transaction, n: u32| {
            let coin = OutPoint::new(t.compute_txid(), n);
            let spk = t.output[n as usize].script_pubkey.clone();
            load_spender(&mut |r| s.ask(r), &coin, &spk)
                .unwrap()
                .map(|l| l.tx)
        };
        assert_eq!(of(&first, 0), Some(middle.clone()));
        assert_eq!(of(&first, 1), Some(middle.clone()));
        assert_eq!(of(&middle, 0), Some(last.clone()));
        assert_eq!(of(&middle, 1), None);
        // To the address its own coin came from.
        assert_eq!(of(&last, 0), None);
    }

    /// Another transaction than the one asked for is refused, or left out.
    #[test]
    fn a_swapped_transaction() {
        let (mut s, [first, middle, _]) = chain();
        let other = serialize_hex(&first);
        let mut lie = |reqs: &[(&'static str, Value)]| {
            let mut a = s.ask(reqs)?;
            if reqs[0].0 == "blockchain.transaction.get" {
                a[0] = Ok(json!(other));
            }
            Ok(a)
        };
        assert!(load(&mut lie, &middle.compute_txid()).is_err());
        let coin = OutPoint::new(first.compute_txid(), 0);
        assert!(matches!(load_spender(&mut lie, &coin, &spk(1)), Ok(None)));
    }

    /// Only what can come after is looked through, and not without an end.
    #[test]
    fn busy_addresses() {
        let id = |n: u32| tx(&[OutPoint::null()], &[(1, n as u64)]).compute_txid();
        let entry = |n: u32, h: i64| json!({"tx_hash": id(n).to_string(), "height": h});
        let history = json!([
            entry(1, 5),
            entry(2, 0),
            entry(3, 30),
            entry(4, 10),
            entry(5, 10),
            entry(3, 30),
            entry(6, -1),
            {"tx_hash": "nonsense"},
            7
        ]);
        assert_eq!(
            candidates(each_once(&history), &id(4)),
            [id(5), id(3), id(2), id(6)],
            "from block 10 on, the waiting ones last"
        );

        let many: Vec<Value> = (0..2000).map(|n| entry(n, 50)).collect();
        let mut asked = 0;
        let mut busy = |reqs: &[(&'static str, Value)]| {
            if reqs[0].0 == "blockchain.scripthash.subscribe" {
                return Ok(vec![Ok(json!("status")), Ok(Value::Array(many.clone()))]);
            }
            asked += reqs.len();
            Ok(vec![Err("none".to_string()); reqs.len()])
        };
        let coin = OutPoint::new(id(5000), 0);
        let e = load_spender(&mut busy, &coin, &spk(1)).unwrap_err();
        assert!(e.contains("2000 later transactions"), "{e}");
        assert_eq!(asked, MAX_CANDIDATES);
    }

    #[test]
    fn nonsense_about_the_block() {
        let tip = json!({"height": 100});
        for (about, tip) in [
            (json!({"confirmations": 102}), &tip),
            (json!({"confirmations": u64::MAX}), &tip),
            (json!({"confirmations": 1}), &json!({"height": u64::MAX})),
            (json!({"confirmations": 1}), &json!({})),
            (json!("0100"), &tip),
        ] {
            assert_eq!(place(Some(&about), Some(tip)), Place::Unknown, "{about}");
        }
    }

    #[test]
    fn an_addresss_transactions_newest_first() {
        let (mut server, [first, middle, last]) = chain();
        let mut of = |n| load_history(&mut |r| server.ask(r), &spk(n)).unwrap();
        let listed = |t: &Transaction, height| Listed {
            txid: t.compute_txid(),
            height,
        };
        assert_eq!(of(3), [listed(&last, None), listed(&middle, Some(20))]);
        assert_eq!(of(1), [listed(&middle, Some(20)), listed(&first, Some(10))]);
        assert_eq!(of(9), []);
        // Listed twice, or not with an ID.
        let id = first.compute_txid().to_string();
        let odd =
            json!([{"tx_hash": id, "height": 5}, {"tx_hash": id, "height": 6}, {"height": 1}, 7]);
        let mut ask = |_: &[(&'static str, Value)]| Ok(vec![Ok(Value::Null), Ok(odd.clone())]);
        assert_eq!(
            load_history(&mut ask, &spk(1)),
            Ok(vec![listed(&first, Some(5))])
        );
        let mut refused = |_: &[(&'static str, Value)]| Ok(vec![Err("no".to_string())]);
        assert!(load_history(&mut refused, &spk(1)).is_err());
    }
}
