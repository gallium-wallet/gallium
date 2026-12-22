//! A whole Electrum session against a hostile server. The server is
//! honest by default (a choice byte of 0, or the input ran out) and lies
//! wherever the fuzzer picks another byte: wrong ids, errors, junk lines,
//! forged headers and proofs, histories naming other transactions or
//! impossible heights, closed connections. What reaches the wallet is
//! checked against what the server could have proven, then applied to a
//! wallet, which must save and reopen.
//!
//! Input (see `gallium_fuzz::electrum_input`): flags (bit 0: mainnet,
//! confirmations checked against the shipped checkpoint, else regtest,
//! taken on the server's word; bit 1: the wallet resumes with the first
//! half of the pool), the pool size, the pool (u16 LE length, transaction
//! bytes, i32 LE height, ≤ 0: mempool), then the choice bytes the server
//! reads as it answers.
#![no_main]
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use bitcoin::block::{Header, Version};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, CompactTarget, ScriptBuf, Transaction, TxMerkleNode, Txid};
use gallium_chain::electrum::script_hash;
use gallium_chain::electrum::scripted::{Act, Server, run};
use gallium_chain::spv;
use gallium_core::events::{ChainEvent, TxStatus};
use gallium_core::persist::WalletData;
use gallium_core::types::Chain;
use gallium_core::wallet::Wallet;
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

fn base() -> &'static WalletData {
    static W: OnceLock<WalletData> = OnceLock::new();
    W.get_or_init(|| gallium_fuzz::single_wallet().0.snapshot("x"))
}

/// Regtest heights the honest server reports around.
const REGTEST_BASE: i64 = 1000;

struct Entry {
    raw: Vec<u8>,
    tx: Option<Transaction>,
    height: i64,
}

struct Fake {
    choices: Vec<u8>,
    at: usize,
    mainnet: bool,
    pool: Vec<Entry>,
    by_txid: HashMap<Txid, usize>,
    /// Script hash → pool transactions paying or spending it.
    touches: HashMap<String, Vec<usize>>,
    /// Scripts the wallet may add (the pool's outputs).
    extra: Vec<ScriptBuf>,
    /// Script hashes the client subscribed.
    hashes: Vec<String>,
    honest_tip: (u32, Header),
    dials: u32,
    // What the server said, for the checks.
    listed: HashMap<Txid, BTreeSet<i64>>,
    tips: BTreeSet<u32>,
    broadcast: Vec<Txid>,
}

fn line(v: Value) -> Act {
    let mut b = serde_json::to_vec(&v).expect("json");
    b.push(b'\n');
    Act::Line(b)
}

fn result(id: &Value, r: Value) -> Act {
    line(json!({"jsonrpc": "2.0", "id": id, "result": r}))
}

fn error(id: &Value, msg: &str) -> Act {
    line(json!({"jsonrpc": "2.0", "id": id, "error": {"code": 1, "message": msg}}))
}

fn hex_of(h: &Header) -> String {
    serialize(h).to_lower_hex_string()
}

impl Fake {
    fn new(data: &[u8]) -> Fake {
        let flags = data.first().copied().unwrap_or(0);
        let mainnet = flags & 1 == 1;
        let n = data.get(1).copied().unwrap_or(0) % 9;
        let mut r = data.get(2..).unwrap_or(&[]);
        let mut pool = Vec::new();
        while pool.len() < n as usize && r.len() >= 2 {
            let len = u16::from_le_bytes([r[0], r[1]]) as usize;
            r = &r[2..];
            if r.len() < len + 4 {
                break;
            }
            let raw = r[..len].to_vec();
            let height = i32::from_le_bytes(r[len..len + 4].try_into().expect("4")) as i64;
            r = &r[len + 4..];
            let tx = deserialize::<Transaction>(&raw).ok();
            pool.push(Entry { raw, tx, height });
        }
        let mut by_txid = HashMap::new();
        let mut paid: HashMap<(Txid, u32), String> = HashMap::new();
        let mut touches: HashMap<String, Vec<usize>> = HashMap::new();
        let mut extra = Vec::new();
        for (i, e) in pool.iter().enumerate() {
            let Some(tx) = &e.tx else { continue };
            let id = tx.compute_txid();
            by_txid.insert(id, i);
            for (v, o) in tx.output.iter().enumerate() {
                let h = script_hash(&o.script_pubkey);
                paid.insert((id, v as u32), h.clone());
                touches.entry(h).or_default().push(i);
                extra.push(o.script_pubkey.clone());
            }
        }
        for (i, e) in pool.iter().enumerate() {
            let Some(tx) = &e.tx else { continue };
            for inp in &tx.input {
                let op = inp.previous_output;
                if let Some(h) = paid.get(&(op.txid, op.vout)) {
                    touches.entry(h.clone()).or_default().push(i);
                }
            }
        }
        let honest_tip = if mainnet {
            let cp = spv::checkpoint(Chain::Mainnet).expect("checkpoint");
            (cp.height, cp.header)
        } else {
            let top = pool.iter().map(|e| e.height).max().unwrap_or(0);
            let g = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
            (top.clamp(REGTEST_BASE, u32::MAX as i64) as u32, g)
        };
        Fake {
            choices: r.to_vec(),
            at: 0,
            mainnet,
            pool,
            by_txid,
            touches,
            extra,
            hashes: Vec::new(),
            honest_tip,
            dials: 0,
            listed: HashMap::new(),
            tips: BTreeSet::new(),
            broadcast: Vec::new(),
        }
    }

    fn byte(&mut self) -> u8 {
        let b = self.choices.get(self.at).copied().unwrap_or(0);
        self.at = self.at.saturating_add(1);
        b
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes(4).try_into().expect("4"))
    }

    fn hash32(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().expect("32")
    }

    fn base_height(&self) -> i64 {
        self.honest_tip.0 as i64
    }

    fn height(&mut self) -> i64 {
        let b = self.byte();
        let base = self.base_height();
        match b {
            0 => 0,
            1 => -1,
            2 => -2,
            3 => i64::MAX,
            4 => i64::MIN,
            5 => u32::MAX as i64,
            6 => u32::MAX as i64 + 1 + self.byte() as i64,
            7 => base,
            8 => base - self.byte() as i64 * 1000,
            9 => base + 1 + self.byte() as i64,
            _ => base + b as i64 - 128,
        }
    }

    fn header(&mut self) -> Header {
        match self.byte() {
            0 => self.honest_tip.1,
            1 => bitcoin::constants::genesis_block(bitcoin::Network::Bitcoin).header,
            2 => bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
            b => {
                // On top of the honest tip, or anywhere, without the work.
                let prev = if b % 2 == 0 {
                    self.honest_tip.1.block_hash()
                } else {
                    BlockHash::from_byte_array(self.hash32())
                };
                Header {
                    version: Version::from_consensus(self.u32() as i32),
                    prev_blockhash: prev,
                    merkle_root: TxMerkleNode::from_byte_array(self.hash32()),
                    time: self.u32(),
                    bits: if b % 3 == 0 {
                        self.honest_tip.1.bits
                    } else {
                        CompactTarget::from_consensus(self.u32())
                    },
                    nonce: self.u32(),
                }
            }
        }
    }

    fn txid_str(&mut self) -> String {
        let b = self.byte();
        let ids: Vec<Txid> = self
            .pool
            .iter()
            .filter_map(|e| e.tx.as_ref())
            .map(|t| t.compute_txid())
            .collect();
        match b % 4 {
            0 | 1 if !ids.is_empty() => ids[self.byte() as usize % ids.len()].to_string(),
            2 => Txid::from_byte_array(self.hash32()).to_string(),
            _ => "zz".into(),
        }
    }

    fn value(&mut self, depth: u8) -> Value {
        match self.byte() % 9 {
            0 => Value::Null,
            1 => json!(self.byte() % 2 == 1),
            2 => json!(self.u32() as i32),
            3 => json!(self.height()),
            4 => json!(f32::from_bits(self.u32()) as f64),
            5 => {
                let n = self.byte() as usize % 70;
                json!(self.bytes(n).to_lower_hex_string())
            }
            6 => {
                let n = self.byte() as usize % 8;
                json!(String::from_utf8_lossy(&self.bytes(n)))
            }
            7 if depth > 0 => {
                let n = self.byte() as usize % 4;
                Value::Array((0..n).map(|_| self.value(depth - 1)).collect())
            }
            _ if depth > 0 => {
                const KEYS: [&str; 10] = [
                    "hex",
                    "height",
                    "merkle",
                    "pos",
                    "tx_hash",
                    "tx_pos",
                    "confirmed",
                    "unconfirmed",
                    "count",
                    "block_height",
                ];
                let n = self.byte() as usize % 4;
                let mut m = serde_json::Map::new();
                for _ in 0..n {
                    let k = KEYS[self.byte() as usize % KEYS.len()];
                    m.insert(k.into(), self.value(depth - 1));
                }
                Value::Object(m)
            }
            _ => Value::Null,
        }
    }

    fn history(&mut self, hash: &str, lie: u8) -> Value {
        let mut entries = Vec::new();
        if lie == 0 {
            for i in self.touches.get(hash).cloned().unwrap_or_default() {
                let e = &self.pool[i];
                let txid = e.tx.as_ref().expect("decoded").compute_txid();
                let h = if e.height > 0 { e.height } else { 0 };
                entries.push((txid.to_string(), h));
            }
        } else {
            for _ in 0..lie % 5 {
                let t = self.txid_str();
                let h = self.height();
                entries.push((t, h));
            }
        }
        let mut out = Vec::new();
        for (t, h) in entries {
            if let Ok(id) = t.parse::<Txid>() {
                self.listed.entry(id).or_default().insert(h);
            }
            out.push(json!({"tx_hash": t, "height": h}));
        }
        Value::Array(out)
    }

    fn tip_note(&mut self, height: i64, h: &Header) -> Value {
        if let Ok(t) = u32::try_from(height) {
            self.tips.insert(t);
        }
        json!({"height": height, "hex": hex_of(h)})
    }

    /// The answer to `method`: honest for 0, a lie otherwise.
    fn reply(&mut self, id: &Value, method: &str, params: &Value, lie: u8) -> Act {
        let p0 = params.get(0).cloned().unwrap_or(Value::Null);
        let r = match method {
            "server.version" => match lie % 4 {
                0 => json!(["fake", "1.4"]),
                1 => return error(id, "unsupported protocol version"),
                2 => json!("1.4"),
                _ => json!([]),
            },
            "server.ping" => Value::Null,
            "blockchain.headers.subscribe" => {
                if lie == 0 {
                    let (h, hd) = self.honest_tip;
                    self.tip_note(h as i64, &hd)
                } else {
                    let (h, hd) = (self.height(), self.header());
                    self.tip_note(h, &hd)
                }
            }
            "blockchain.block.headers" => {
                // Nothing honest to give: no real chain past the tip.
                let n = if lie == 0 { 0 } else { lie as usize % 5 };
                let mut hex: String = (0..n).map(|_| hex_of(&self.header())).collect();
                if lie % 7 == 6 {
                    hex.pop();
                }
                json!({"count": n, "hex": hex, "max": 2016})
            }
            "blockchain.block.header" => {
                if lie == 0 {
                    json!(hex_of(&self.honest_tip.1))
                } else if lie % 2 == 0 {
                    json!(hex_of(&self.header()))
                } else {
                    let n = self.byte() as usize % 90;
                    json!(self.bytes(n).to_lower_hex_string())
                }
            }
            "blockchain.estimatefee" => match lie % 6 {
                0 => json!(0.0001),
                1 => json!(-1),
                2 => json!(0),
                3 => json!(1e300),
                4 => json!(self.byte() as f64 * 1e-5),
                _ => json!("fast"),
            },
            "blockchain.scripthash.subscribe" => {
                let h = p0.as_str().unwrap_or("").to_string();
                if !self.hashes.contains(&h) {
                    self.hashes.push(h.clone());
                }
                match (lie, self.touches.contains_key(&h)) {
                    (0, true) => json!(format!("status-{h}")),
                    (0, false) => Value::Null,
                    (l, _) if l % 3 == 0 => Value::Null,
                    (l, _) if l % 3 == 1 => json!(format!("lie-{l}")),
                    _ => json!(lie),
                }
            }
            "blockchain.scripthash.get_history" => {
                let h = p0.as_str().unwrap_or("").to_string();
                self.history(&h, lie)
            }
            "blockchain.transaction.get" => {
                let t = p0.as_str().and_then(|s| s.parse::<Txid>().ok());
                let own = t.and_then(|t| self.by_txid.get(&t).copied());
                match (lie % 5, own) {
                    (0, Some(i)) => json!(self.pool[i].raw.to_lower_hex_string()),
                    (0, None) => return error(id, "No such mempool or blockchain transaction"),
                    (1, _) if !self.pool.is_empty() => {
                        let i = self.byte() as usize % self.pool.len();
                        json!(self.pool[i].raw.to_lower_hex_string())
                    }
                    (2, Some(i)) => {
                        let b = self.byte() as usize;
                        let raw = &self.pool[i].raw;
                        json!(raw[..b % raw.len().max(1)].to_lower_hex_string())
                    }
                    (3, _) => json!("not hex"),
                    _ => Value::Null,
                }
            }
            "blockchain.transaction.get_merkle" => {
                let height = params.get(1).cloned().unwrap_or(Value::Null);
                if lie == 0 {
                    json!({"block_height": height, "merkle": [], "pos": 0})
                } else {
                    let n = lie as usize % 14;
                    let merkle: Vec<String> = (0..n)
                        .map(|_| {
                            let b = self.hash32();
                            if b[0] == 0xFF {
                                "xx".into()
                            } else {
                                b.to_lower_hex_string()
                            }
                        })
                        .collect();
                    let pos = match self.byte() % 3 {
                        0 => json!(self.u32()),
                        1 => json!(u32::MAX as u64 + 1),
                        _ => json!(-1),
                    };
                    json!({"block_height": height, "merkle": merkle, "pos": pos})
                }
            }
            "blockchain.transaction.broadcast" => {
                let tx = p0
                    .as_str()
                    .and_then(|h| Vec::<u8>::from_hex(h).ok())
                    .and_then(|b| deserialize::<Transaction>(&b).ok());
                match (lie % 3, tx) {
                    (0, Some(tx)) => json!(tx.compute_txid().to_string()),
                    (1, _) => json!(self.txid_str()),
                    _ => return error(id, "bad-txns-inputs-missingorspent"),
                }
            }
            _ => Value::Null,
        };
        result(id, r)
    }

    /// Something unasked for, after an answer.
    fn extra(&mut self, kind: u8) -> Option<Act> {
        match kind % 6 {
            0 => {
                let (h, hd) = (self.height(), self.header());
                let note = self.tip_note(h, &hd);
                Some(line(
                    json!({"jsonrpc": "2.0", "method": "blockchain.headers.subscribe", "params": [note]}),
                ))
            }
            1 if !self.hashes.is_empty() => {
                let i = self.byte() as usize % self.hashes.len();
                let h = self.hashes[i].clone();
                let status = match self.byte() % 3 {
                    0 => Value::Null,
                    1 => json!(format!("moved-{}", self.byte())),
                    _ => json!(self.byte()),
                };
                Some(line(
                    json!({"jsonrpc": "2.0", "method": "blockchain.scripthash.subscribe", "params": [h, status]}),
                ))
            }
            2 if !self.extra.is_empty() => {
                let i = self.byte() as usize % self.extra.len();
                Some(Act::Watch(vec![self.extra[i].clone()]))
            }
            3 => {
                let txs: Vec<Transaction> = self.pool.iter().filter_map(|e| e.tx.clone()).collect();
                if txs.is_empty() {
                    return None;
                }
                let tx = txs[self.byte() as usize % txs.len()].clone();
                self.broadcast.push(tx.compute_txid());
                Some(Act::Broadcast(tx))
            }
            4 => Some(Act::Close),
            _ => {
                let v = self.value(2);
                Some(line(
                    json!({"jsonrpc": "2.0", "method": "blockchain.scripthash.subscribe", "params": v}),
                ))
            }
        }
    }
}

impl Server for Fake {
    fn dial(&mut self) -> bool {
        self.dials += 1;
        self.dials <= 3 && self.at <= self.choices.len()
    }

    fn answer(&mut self, req: &Value) -> Vec<Act> {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        let b = self.byte();
        let mut acts = Vec::new();
        if b < 0xF0 {
            acts.push(self.reply(&id, &method, &params, b));
        } else {
            match b & 0x0F {
                0 => acts.push(error(&id, "no")),
                1 => acts.push(line(json!({"jsonrpc": "2.0", "id": id, "error": "bad"}))),
                2 => {
                    let v = self.value(3);
                    acts.push(result(&id, v));
                }
                // An answer to a question not asked: this one times out.
                3 => acts.push(result(&json!(id.as_u64().unwrap_or(0) + 1000), Value::Null)),
                4 => acts.push(result(&json!("x"), Value::Null)),
                5 => {}
                6 => {
                    let n = self.byte() as usize % 16;
                    let mut raw = self.bytes(n);
                    raw.push(b'\n');
                    acts.push(Act::Line(raw));
                }
                7 => acts.push(Act::Close),
                8 => {
                    // Twice: a lie first, then the truth.
                    let l = self.byte() | 1;
                    acts.push(self.reply(&id, &method, &params, l));
                    acts.push(self.reply(&id, &method, &params, 0));
                }
                9 => acts.push(result(&json!(u64::MAX), Value::Null)),
                _ => acts.push(self.reply(&id, &method, &params, 0)),
            }
        }
        let e = self.byte();
        if e != 0
            && let Some(a) = self.extra(e)
        {
            acts.push(a);
        }
        acts
    }
}

fn check_status(
    mainnet: bool,
    fake: &Fake,
    known: &HashMap<Txid, TxStatus>,
    txid: &Txid,
    st: &TxStatus,
) {
    if let TxStatus::Confirmed { height, .. } = st {
        assert!(*height > 0, "confirmed at height 0");
        let was_known =
            matches!(known.get(txid), Some(TxStatus::Confirmed { height: h, .. }) if h == height);
        if mainnet {
            // Nothing past the checkpoint can be proven without real blocks.
            assert!(was_known, "{txid} confirmed at {height} without a proof");
        } else {
            let said = fake
                .listed
                .get(txid)
                .is_some_and(|s| s.contains(&(*height as i64)));
            assert!(
                was_known || said,
                "{txid} confirmed at {height}, which the server never said"
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let fake = Fake::new(data);
    let mainnet = fake.mainnet;
    let resume = data.first().is_some_and(|f| f & 2 == 2);
    let pool_ids: HashSet<Txid> = fake.by_txid.keys().copied().collect();
    let mut known = Vec::new();
    if resume {
        for e in &fake.pool[..fake.pool.len() / 2] {
            if let Some(tx) = &e.tx {
                let st = if e.height > 0 {
                    TxStatus::Confirmed {
                        height: e.height as u32,
                        time: 0,
                    }
                } else {
                    TxStatus::Mempool
                };
                known.push((tx.clone(), st));
            }
        }
    }
    let known_map: HashMap<Txid, TxStatus> =
        known.iter().map(|(t, s)| (t.compute_txid(), *s)).collect();

    let (mut w, _) = Wallet::restore(base(), "x").expect("fixture");
    let chain = if mainnet {
        Chain::Mainnet
    } else {
        Chain::Regtest
    };
    // The wallet's scripts the pool touches, and a few without history
    // (all of them would be hundreds of subscriptions a run).
    let scripts: Vec<ScriptBuf> = w
        .watched_scripts()
        .into_iter()
        .enumerate()
        .filter(|(i, s)| *i < 4 || fake.touches.contains_key(&script_hash(s)))
        .map(|(_, s)| s)
        .collect();
    let fake = Arc::new(Mutex::new(fake));
    let out = run(chain, scripts, known, fake.clone());
    let fake = fake.lock().expect("fake");

    let cp_height = spv::checkpoint(Chain::Mainnet).expect("checkpoint").height;
    let mut reported: HashSet<Txid> = known_map.keys().copied().collect();
    for e in &out.events {
        match e {
            ChainEvent::Tip { height, .. } => {
                if mainnet {
                    assert_eq!(
                        *height, cp_height,
                        "a tip past the checkpoint without the work"
                    );
                } else {
                    assert!(fake.tips.contains(height), "tip {height} never sent");
                }
            }
            ChainEvent::Tx {
                tx,
                parents,
                status,
                ..
            } => {
                let id = tx.compute_txid();
                assert!(
                    pool_ids.contains(&id),
                    "{id} is not a transaction the server had"
                );
                assert!(reported.insert(id), "{id} reported twice");
                for p in parents {
                    let pid = p.compute_txid();
                    assert!(pool_ids.contains(&pid), "parent {pid} is not the server's");
                    assert!(
                        tx.input.iter().any(|i| i.previous_output.txid == pid),
                        "{pid} is not a parent of {id}"
                    );
                }
                check_status(mainnet, &fake, &known_map, &id, status);
            }
            ChainEvent::Status { txid, status } => {
                assert!(reported.contains(txid), "status of {txid}, never reported");
                check_status(mainnet, &fake, &known_map, txid, status);
            }
            ChainEvent::Dropped { txid } => {
                assert!(reported.remove(txid), "{txid} dropped, never reported");
            }
            // Only checked headers can show a proof false.
            ChainEvent::BadProof { txid, server, .. } => {
                assert!(mainnet, "bad proof for {txid} without checked headers");
                assert!(pool_ids.contains(txid), "bad proof for {txid}, not the server's");
                assert!(!server.is_empty());
            }
        }
    }
    if let Some(f) = out.fees {
        assert!(
            1.0 <= f.slow && f.slow <= f.normal && f.normal <= f.fast && f.fast <= 10_000.0,
            "fees {f:?}"
        );
    }
    assert!(out.broadcasts.len() <= fake.broadcast.len());
    // Answered in no fixed order (offline ones at once, queued ones after
    // a reconnect); each must be the txid of a transaction sent.
    for t in out.broadcasts.iter().flatten() {
        assert!(
            fake.broadcast.contains(t),
            "the server's txid {t} taken for a broadcast"
        );
    }
    let _ = out.status;

    w.apply(out.events);
    let _ = w.total_balance();
    let snap = w.snapshot("x");
    let _ = Wallet::restore(&snap, "x").expect("a saved wallet reopens");
});
