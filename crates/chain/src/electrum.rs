//! An Electrum-protocol client (protocol 1.4, e.g. electrs or Fulcrum).
//!
//! Runs on its own thread; the GUI polls it like any `ChainSource`. Plain
//! TCP for now (TLS and Tor come next). Requests are pipelined: a batch of
//! JSON-RPC lines is written at once and the answers are matched by id.
//!
//! What it does with the server's answers:
//! - every script the wallet watches is subscribed by its script hash; a
//!   changed status means its history is fetched again;
//! - transactions are fetched by txid and dropped unless the computed txid
//!   matches, so the server cannot alter them; their parents are fetched
//!   too, so the wallet can take input amounts from verified data;
//! - a transaction that is in no history any more is reported dropped
//!   (the wallet keeps its own ones anyway);
//! - confirmation times come from block headers.
//!
//! A reopened wallet hands over the transactions from its file
//! ([`ChainSource::resume`]): they are not fetched or reported again, so a
//! restart costs one subscription and one history per used script, plus
//! only the new transactions.
//!
//! Not yet: merkle proofs against a checked header chain (until then a
//! confirmation is the server's word), TLS, Tor.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{ScriptBuf, Transaction, Txid};
use illidium_core::events::{ChainEvent, FeeEstimates, TxStatus};
use serde_json::{Value, json};

use crate::ChainSource;

/// Requests written before waiting for answers.
const CHUNK: usize = 500;
/// Longest wait for an answer before the connection is given up.
const TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(60);
/// Lines longer than this end the connection (hostile server).
const MAX_LINE: usize = 64 * 1024 * 1024;

const CLIENT: &str = concat!("Illidium ", env!("CARGO_PKG_VERSION"));

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The Electrum script hash: sha256 of the script, byte-reversed, hex.
pub fn script_hash(spk: &ScriptBuf) -> String {
    let mut h = sha256::Hash::hash(spk.as_bytes()).to_byte_array();
    h.reverse();
    h.to_lower_hex_string()
}

#[derive(Clone, Debug, Default)]
struct Shared {
    status: String,
    connected: bool,
    fees: Option<FeeEstimates>,
}

enum Input {
    /// A line from connection `conn_gen`.
    Line(u64, Value),
    /// Connection `conn_gen` ended.
    Closed(u64, String),
    Watch(Vec<ScriptBuf>),
    /// Transactions the wallet already has, with what it knows of them.
    Known(Vec<(Transaction, TxStatus)>),
    Broadcast(Transaction, Sender<Result<Txid, String>>),
    Stop,
}

pub struct ElectrumClient {
    server: String,
    input: Sender<Input>,
    events: Receiver<ChainEvent>,
    shared: Arc<Mutex<Shared>>,
}

impl ElectrumClient {
    /// Starts connecting to `host:port` in the background.
    pub fn new(host: &str, port: u16, tls: bool) -> Self {
        let server = format!("{host}:{port}");
        let (input, rx) = channel();
        let (ev_tx, events) = channel();
        let shared = Arc::new(Mutex::new(Shared {
            status: "connecting…".into(),
            ..Default::default()
        }));
        let w = Worker {
            host: host.into(),
            port,
            tls,
            input_tx: input.clone(),
            input: rx,
            events: ev_tx,
            shared: shared.clone(),
            conn_gen: 0,
            stream: None,
            next_id: 0,
            answers: HashMap::new(),
            later: Vec::new(),
            scripts: HashMap::new(),
            status: HashMap::new(),
            history: HashMap::new(),
            txs: HashMap::new(),
            reported: HashMap::new(),
            header_time: HashMap::new(),
            dirty: HashSet::new(),
        };
        thread::Builder::new()
            .name("electrum".into())
            .spawn(move || w.run())
            .expect("spawn electrum thread");
        ElectrumClient {
            server,
            input,
            events,
            shared,
        }
    }
}

impl Drop for ElectrumClient {
    fn drop(&mut self) {
        let _ = self.input.send(Input::Stop);
    }
}

impl ChainSource for ElectrumClient {
    fn description(&self) -> String {
        let status = self
            .shared
            .lock()
            .map(|s| s.status.clone())
            .unwrap_or_default();
        format!("{} · {status}", self.server)
    }

    fn watch(&mut self, scripts: &[ScriptBuf]) {
        let _ = self.input.send(Input::Watch(scripts.to_vec()));
    }

    fn resume(&mut self, known: Vec<(Transaction, TxStatus)>) {
        if !known.is_empty() {
            let _ = self.input.send(Input::Known(known));
        }
    }

    fn poll(&mut self) -> Vec<ChainEvent> {
        self.events.try_iter().collect()
    }

    fn broadcast(&mut self, tx: &Transaction) -> Result<Txid, String> {
        let (tx_r, rx) = channel();
        self.input
            .send(Input::Broadcast(tx.clone(), tx_r))
            .map_err(|_| "the connection thread stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(30))
            .map_err(|_| "no answer from the server".to_string())?
    }

    fn connected(&self) -> bool {
        self.shared.lock().map(|s| s.connected).unwrap_or(false)
    }

    fn fee_estimates(&self) -> FeeEstimates {
        self.shared
            .lock()
            .ok()
            .and_then(|s| s.fees)
            .unwrap_or(FeeEstimates {
                fast: 10.0,
                normal: 5.0,
                slow: 2.0,
            })
    }
}

#[derive(Debug)]
enum Error {
    /// The connection is unusable: reconnect.
    Conn(String),
    Stop,
}

type Res<T> = Result<T, Error>;

fn conn(e: impl std::fmt::Display) -> Error {
    Error::Conn(e.to_string())
}

struct Worker {
    host: String,
    port: u16,
    tls: bool,
    input_tx: Sender<Input>,
    input: Receiver<Input>,
    events: Sender<ChainEvent>,
    shared: Arc<Mutex<Shared>>,
    /// Connection generation: lines of older connections are ignored.
    conn_gen: u64,
    stream: Option<TcpStream>,
    next_id: u64,
    answers: HashMap<u64, Result<Value, String>>,
    /// Notifications and commands that arrived while waiting for answers.
    later: Vec<Input>,
    /// Watched scripts by script hash.
    scripts: HashMap<String, ScriptBuf>,
    /// Last subscription status per script hash (None: no history).
    status: HashMap<String, Option<String>>,
    /// History per script hash: txid → height (≤ 0: mempool).
    history: HashMap<String, HashMap<Txid, i64>>,
    /// Every transaction fetched (wallet transactions and their parents).
    txs: HashMap<Txid, Transaction>,
    /// What the wallet was told about each transaction.
    reported: HashMap<Txid, TxStatus>,
    header_time: HashMap<u32, u64>,
    /// Script hashes whose history must be fetched again.
    dirty: HashSet<String>,
}

impl Worker {
    fn set_status(&self, s: impl Into<String>, connected: bool) {
        if let Ok(mut g) = self.shared.lock() {
            g.status = s.into();
            g.connected = connected;
        }
    }

    fn run(mut self) {
        loop {
            let r = self.connect().and_then(|()| self.session());
            self.stream = None;
            match r {
                Err(Error::Stop) => return,
                Err(Error::Conn(e)) => {
                    self.set_status(format!("disconnected: {e}"), false);
                    if self.wait(RETRY).is_err() {
                        return;
                    }
                }
                Ok(()) => return,
            }
        }
    }

    /// Waits `d` while answering commands (offline).
    fn wait(&mut self, d: Duration) -> Res<()> {
        let until = Instant::now() + d;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            match self.input.recv_timeout(left) {
                Ok(Input::Stop) | Err(RecvTimeoutError::Disconnected) => return Err(Error::Stop),
                Ok(Input::Watch(s)) => {
                    self.add_scripts(s);
                }
                Ok(Input::Known(k)) => self.add_known(k),
                Ok(Input::Broadcast(_, reply)) => {
                    let _ = reply.send(Err("not connected to the server".into()));
                }
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    /// Records new scripts; returns their hashes.
    fn add_scripts(&mut self, scripts: Vec<ScriptBuf>) -> Vec<String> {
        let mut new = Vec::new();
        for s in scripts {
            let h = script_hash(&s);
            if !self.scripts.contains_key(&h) {
                self.scripts.insert(h.clone(), s);
                new.push(h);
            }
        }
        new
    }

    /// Takes the wallet's own transactions as fetched and reported: only
    /// a different status (or their absence from every history) is sent
    /// back. Their confirmation times also stand in for header lookups.
    fn add_known(&mut self, known: Vec<(Transaction, TxStatus)>) {
        for (tx, st) in known {
            let txid = tx.compute_txid();
            if let TxStatus::Confirmed { height, time } = st
                && time > 0
            {
                self.header_time.entry(height).or_insert(time);
            }
            self.reported.entry(txid).or_insert(st);
            self.txs.entry(txid).or_insert(tx);
        }
    }

    fn connect(&mut self) -> Res<()> {
        if self.tls {
            return Err(conn(
                "TLS is not supported yet: use the server's TCP port (e.g. 50001)",
            ));
        }
        self.set_status("connecting…", false);
        let addrs: Vec<_> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| conn(format!("cannot resolve {}: {e}", self.host)))?
            .collect();
        let mut last = String::from("no address");
        let mut stream = None;
        for a in addrs {
            match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = e.to_string(),
            }
        }
        let stream = stream.ok_or_else(|| conn(last))?;
        stream.set_nodelay(true).map_err(conn)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .map_err(conn)?;
        self.conn_gen += 1;
        let conn_gen = self.conn_gen;
        let reader = stream.try_clone().map_err(conn)?;
        let tx = self.input_tx.clone();
        thread::Builder::new()
            .name("electrum-reader".into())
            .spawn(move || read_lines(reader, conn_gen, tx))
            .map_err(conn)?;
        self.stream = Some(stream);
        self.answers.clear();
        self.later.clear();
        Ok(())
    }

    // ---- requests

    /// Sends `reqs` (pipelined) and returns each answer in order.
    fn call_many(&mut self, reqs: &[(&str, Value)]) -> Res<Vec<Result<Value, String>>> {
        let mut out = Vec::with_capacity(reqs.len());
        for chunk in reqs.chunks(CHUNK) {
            let first = self.next_id;
            let mut buf = Vec::new();
            for (method, params) in chunk {
                let id = self.next_id;
                self.next_id += 1;
                serde_json::to_writer(
                    &mut buf,
                    &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
                )
                .map_err(conn)?;
                buf.push(b'\n');
            }
            let s = self.stream.as_mut().ok_or_else(|| conn("not connected"))?;
            s.write_all(&buf).map_err(conn)?;
            let ids = first..self.next_id;
            let mut last_progress = Instant::now();
            while ids.clone().any(|i| !self.answers.contains_key(&i)) {
                let left = TIMEOUT.saturating_sub(last_progress.elapsed());
                if left.is_zero() {
                    return Err(conn("the server stopped answering"));
                }
                match self.input.recv_timeout(left) {
                    Ok(Input::Line(g, v)) if g == self.conn_gen => {
                        if self.take_answer(v) {
                            last_progress = Instant::now();
                        }
                    }
                    Ok(Input::Closed(g, e)) if g == self.conn_gen => return Err(conn(e)),
                    Ok(Input::Stop) | Err(RecvTimeoutError::Disconnected) => {
                        return Err(Error::Stop);
                    }
                    Ok(Input::Line(..) | Input::Closed(..)) => {}
                    Ok(other) => self.later.push(other),
                    Err(RecvTimeoutError::Timeout) => {}
                }
            }
            for i in ids {
                out.push(self.answers.remove(&i).expect("checked above"));
            }
        }
        Ok(out)
    }

    fn call(&mut self, method: &str, params: Value) -> Res<Result<Value, String>> {
        Ok(self
            .call_many(&[(method, params)])?
            .pop()
            .expect("one answer"))
    }

    /// Files an answer by id; anything else (notifications) is kept for
    /// later. Returns whether it was an answer.
    fn take_answer(&mut self, v: Value) -> bool {
        if let Some(id) = v.get("id").and_then(Value::as_u64) {
            let r = match v.get("error") {
                Some(e) if !e.is_null() => Err(e
                    .get("message")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| e.to_string())),
                _ => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
            };
            self.answers.insert(id, r);
            true
        } else {
            self.later.push(Input::Line(self.conn_gen, v));
            false
        }
    }

    // ---- session

    fn session(&mut self) -> Res<()> {
        let v = self
            .call("server.version", json!([CLIENT, "1.4"]))?
            .map_err(|e| conn(format!("server.version: {e}")))?;
        let version = v.get(1).and_then(Value::as_str).unwrap_or("?").to_string();
        let tip = self
            .call("blockchain.headers.subscribe", json!([]))?
            .map_err(conn)?;
        self.on_header(&tip)?;
        self.update_fees()?;
        // Everything is subscribed again after a reconnect.
        self.status.clear();
        let all: Vec<String> = self.scripts.keys().cloned().collect();
        self.subscribe(&all)?;
        self.refresh()?;
        let mut last_ping = Instant::now();
        loop {
            self.set_status(
                format!(
                    "connected (protocol {version}), {} scripts",
                    self.scripts.len()
                ),
                true,
            );
            let next = match (!self.later.is_empty()).then(|| self.later.remove(0)) {
                Some(i) => Some(i),
                None => match self.input.recv_timeout(Duration::from_millis(500)) {
                    Ok(i) => Some(i),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => return Err(Error::Stop),
                },
            };
            match next {
                Some(Input::Stop) => return Err(Error::Stop),
                Some(Input::Line(g, v)) if g == self.conn_gen => self.on_notification(v)?,
                Some(Input::Closed(g, e)) if g == self.conn_gen => return Err(conn(e)),
                Some(Input::Line(..) | Input::Closed(..)) => {}
                Some(Input::Watch(s)) => {
                    let new = self.add_scripts(s);
                    if !new.is_empty() {
                        self.set_status(format!("subscribing {} scripts…", new.len()), true);
                        self.subscribe(&new)?;
                    }
                }
                Some(Input::Known(k)) => self.add_known(k),
                Some(Input::Broadcast(tx, reply)) => {
                    let r = self.broadcast(&tx)?;
                    let _ = reply.send(r);
                }
                None => {}
            }
            // Fetch once a burst of notifications is in.
            if !self.dirty.is_empty() && self.later.is_empty() {
                self.refresh()?;
            }
            if last_ping.elapsed() >= PING {
                self.call("server.ping", json!([]))?.map_err(conn)?;
                last_ping = Instant::now();
            }
        }
    }

    fn on_notification(&mut self, v: Value) -> Res<()> {
        let method = v.get("method").and_then(Value::as_str).unwrap_or("");
        let params = v.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "blockchain.headers.subscribe" => {
                if let Some(h) = params.get(0) {
                    self.on_header(h)?;
                    self.update_fees()?;
                }
            }
            "blockchain.scripthash.subscribe" => {
                let sh = params.get(0).and_then(Value::as_str).unwrap_or("");
                if self.scripts.contains_key(sh) {
                    let st = params.get(1).and_then(Value::as_str).map(String::from);
                    if self.status.get(sh) != Some(&st) {
                        self.status.insert(sh.to_string(), st);
                        self.dirty.insert(sh.to_string());
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn on_header(&mut self, v: &Value) -> Res<()> {
        let height = v
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| conn("bad header notification"))? as u32;
        let hex = v.get("hex").and_then(Value::as_str).unwrap_or("");
        let time = header_time(hex).ok_or_else(|| conn("bad header"))?;
        self.header_time.insert(height, time);
        let _ = self.events.send(ChainEvent::Tip { height, time });
        Ok(())
    }

    fn update_fees(&mut self) -> Res<()> {
        let targets = [2, 6, 24];
        let reqs: Vec<(&str, Value)> = targets
            .iter()
            .map(|t| ("blockchain.estimatefee", json!([t])))
            .collect();
        let r = self.call_many(&reqs)?;
        // BTC per kvB → sat/vB; -1: the server does not know.
        let rate = |i: usize| {
            r[i].as_ref()
                .ok()
                .and_then(Value::as_f64)
                .filter(|v| *v > 0.0)
                .map(|v| (v * 1e5).clamp(1.0, 10_000.0))
        };
        if let (Some(fast), normal, slow) = (rate(0), rate(1), rate(2)) {
            let normal = normal.unwrap_or(fast).min(fast);
            let slow = slow.unwrap_or(normal).min(normal);
            if let Ok(mut g) = self.shared.lock() {
                g.fees = Some(FeeEstimates { fast, normal, slow });
            }
        }
        Ok(())
    }

    fn subscribe(&mut self, hashes: &[String]) -> Res<()> {
        let reqs: Vec<(&str, Value)> = hashes
            .iter()
            .map(|h| ("blockchain.scripthash.subscribe", json!([h])))
            .collect();
        let answers = self.call_many(&reqs)?;
        for (h, a) in hashes.iter().zip(answers) {
            let st = a.map_err(conn)?.as_str().map(String::from);
            let changed = self.status.get(h) != Some(&st);
            self.status.insert(h.clone(), st.clone());
            if changed {
                if st.is_some() {
                    self.dirty.insert(h.clone());
                } else if self.history.remove(h).is_some() {
                    // Its history is gone (reorg or server change).
                    self.dirty.insert(h.clone());
                }
            }
        }
        if !self.dirty.is_empty() {
            self.refresh()?;
        }
        Ok(())
    }

    /// Fetches the histories of dirty scripts, the transactions and
    /// parents not seen yet, and reports what changed.
    fn refresh(&mut self) -> Res<()> {
        let dirty: Vec<String> = self.dirty.drain().collect();
        if dirty.is_empty() {
            return Ok(());
        }
        self.set_status(format!("fetching {} histories…", dirty.len()), true);
        let reqs: Vec<(&str, Value)> = dirty
            .iter()
            .filter(|h| self.status.get(*h).is_some_and(|s| s.is_some()))
            .map(|h| ("blockchain.scripthash.get_history", json!([h])))
            .collect();
        let with_history: Vec<&String> = dirty
            .iter()
            .filter(|h| self.status.get(*h).is_some_and(|s| s.is_some()))
            .collect();
        let answers = self.call_many(&reqs)?;
        for h in &dirty {
            self.history.remove(h);
        }
        for (h, a) in with_history.into_iter().zip(answers) {
            let list = a.map_err(conn)?;
            let mut m = HashMap::new();
            for e in list.as_array().into_iter().flatten() {
                let (Some(txid), Some(height)) = (
                    e.get("tx_hash")
                        .and_then(Value::as_str)
                        .and_then(|s| Txid::from_str(s).ok()),
                    e.get("height").and_then(Value::as_i64),
                ) else {
                    return Err(conn("bad history entry"));
                };
                m.insert(txid, height);
            }
            self.history.insert(h.clone(), m);
        }

        // Every transaction in any history, with its height.
        let mut all: HashMap<Txid, i64> = HashMap::new();
        for m in self.history.values() {
            for (t, h) in m {
                all.insert(*t, *h);
            }
        }
        let missing: Vec<Txid> = all
            .keys()
            .filter(|t| !self.txs.contains_key(*t))
            .copied()
            .collect();
        self.fetch_txs(&missing)?;
        let parents: Vec<Txid> = missing
            .iter()
            .filter_map(|t| self.txs.get(t))
            .flat_map(|tx| tx.input.iter().map(|i| i.previous_output.txid))
            .filter(|p| *p != Txid::all_zeros() && !self.txs.contains_key(p))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !parents.is_empty() {
            self.set_status(
                format!("fetching {} parent transactions…", parents.len()),
                true,
            );
        }
        self.fetch_txs(&parents)?;
        let heights: Vec<u32> = all
            .values()
            .filter(|h| **h > 0)
            .map(|h| *h as u32)
            .filter(|h| !self.header_time.contains_key(h))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        self.fetch_headers(&heights)?;

        // Report.
        let mut events = Vec::new();
        let mut order: Vec<(&Txid, &i64)> = all.iter().collect();
        // Parents before children, roughly: by height, mempool last.
        order.sort_by_key(|(t, h)| (if **h > 0 { **h } else { i64::MAX }, **t));
        for (txid, h) in order {
            let Some(tx) = self.txs.get(txid) else {
                continue;
            };
            let status = if *h > 0 {
                TxStatus::Confirmed {
                    height: *h as u32,
                    time: self.header_time.get(&(*h as u32)).copied().unwrap_or(0),
                }
            } else {
                TxStatus::Mempool
            };
            match self.reported.get(txid) {
                Some(s) if *s == status => {}
                Some(_) => events.push(ChainEvent::Status {
                    txid: *txid,
                    status,
                }),
                None => {
                    let parents = tx
                        .input
                        .iter()
                        .filter_map(|i| self.txs.get(&i.previous_output.txid).cloned())
                        .collect();
                    let seen = match status {
                        TxStatus::Confirmed { time, .. } if time > 0 => time,
                        _ => now(),
                    };
                    events.push(ChainEvent::Tx {
                        tx: tx.clone(),
                        parents,
                        status,
                        seen,
                    });
                }
            }
            self.reported.insert(*txid, status);
        }
        let gone: Vec<Txid> = self
            .reported
            .keys()
            .filter(|t| !all.contains_key(*t))
            .copied()
            .collect();
        for t in gone {
            self.reported.remove(&t);
            events.push(ChainEvent::Dropped { txid: t });
        }
        for e in events {
            let _ = self.events.send(e);
        }
        Ok(())
    }

    /// Fetches transactions by txid; keeps only those whose computed txid
    /// matches.
    fn fetch_txs(&mut self, ids: &[Txid]) -> Res<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let reqs: Vec<(&str, Value)> = ids
            .iter()
            .map(|t| ("blockchain.transaction.get", json!([t.to_string()])))
            .collect();
        let answers = self.call_many(&reqs)?;
        for (id, a) in ids.iter().zip(answers) {
            let Ok(Value::String(hex)) = a else {
                continue;
            };
            let Ok(bytes) = Vec::<u8>::from_hex(&hex) else {
                continue;
            };
            let Ok(tx) = deserialize::<Transaction>(&bytes) else {
                continue;
            };
            if tx.compute_txid() == *id {
                self.txs.insert(*id, tx);
            }
        }
        Ok(())
    }

    fn fetch_headers(&mut self, heights: &[u32]) -> Res<()> {
        if heights.is_empty() {
            return Ok(());
        }
        let reqs: Vec<(&str, Value)> = heights
            .iter()
            .map(|h| ("blockchain.block.header", json!([h])))
            .collect();
        let answers = self.call_many(&reqs)?;
        for (h, a) in heights.iter().zip(answers) {
            if let Some(t) = a
                .ok()
                .as_ref()
                .and_then(Value::as_str)
                .and_then(header_time)
            {
                self.header_time.insert(*h, t);
            }
        }
        Ok(())
    }

    /// The server must answer with the txid we computed.
    fn broadcast(&mut self, tx: &Transaction) -> Res<Result<Txid, String>> {
        let hex = serialize(tx).to_lower_hex_string();
        let r = self.call("blockchain.transaction.broadcast", json!([hex]))?;
        Ok(r.and_then(|v| {
            v.as_str()
                .and_then(|s| Txid::from_str(s).ok())
                .ok_or_else(|| format!("unexpected answer {v}"))
        }))
    }
}

/// The timestamp of an 80-byte block header (hex).
fn header_time(hex: &str) -> Option<u64> {
    let b = Vec::<u8>::from_hex(hex).ok()?;
    if b.len() != 80 {
        return None;
    }
    Some(u32::from_le_bytes(b[68..72].try_into().ok()?) as u64)
}

fn read_lines(stream: TcpStream, conn_gen: u64, tx: Sender<Input>) {
    let mut r = BufReader::with_capacity(1 << 16, stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        let res = (&mut r)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line);
        let end = match res {
            Ok(0) => Some("the server closed the connection".to_string()),
            Ok(_) if line.len() > MAX_LINE => Some("oversized answer".into()),
            Ok(_) => match serde_json::from_slice::<Value>(&line) {
                Ok(v) => {
                    if tx.send(Input::Line(conn_gen, v)).is_err() {
                        return;
                    }
                    None
                }
                Err(e) => Some(format!("bad answer: {e}")),
            },
            Err(e) => Some(e.to_string()),
        };
        if let Some(e) = end {
            let _ = tx.send(Input::Closed(conn_gen, e));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_hash_matches_the_protocol_docs() {
        // Electrum protocol docs: P2PKH of 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.
        let spk =
            ScriptBuf::from_hex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac").unwrap();
        assert_eq!(
            script_hash(&spk),
            "8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161"
        );
    }

    #[test]
    fn genesis_header_time() {
        let h = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        assert_eq!(header_time(h), Some(1_231_006_505));
    }
}
