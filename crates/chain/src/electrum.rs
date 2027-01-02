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
//! - confirmations are checked (SPV, see [`crate::spv`]): block headers
//!   must extend the shipped checkpoint under the consensus rules (older
//!   ones must link to its list of hashes), and each confirmed transaction
//!   needs a merkle branch to its block's header. Until that holds, a
//!   transaction is reported unconfirmed. Networks without a checkpoint
//!   take confirmations on the server's word (the status line says so).
//!
//! A reopened wallet hands over the transactions from its file
//! ([`ChainSource::resume`]): they are not fetched or reported again, so a
//! restart costs one subscription and one history per used script, plus
//! only the new transactions.
//!
//! Several servers at once, decoy addresses and comparing them: see
//! [`crate::multi`], which drives one of these workers per server.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::str::FromStr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::block::Header;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{Hash, sha256, sha256d};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, ScriptBuf, Transaction, Txid};
use gallium_core::events::{ChainEvent, FeeEstimates, TxStatus};
use gallium_core::types::Chain;
use serde_json::{Value, json};

use crate::ChainSource;
use crate::net::{self, Conn, Target};
use crate::spv::{self, Checkpoint, HeaderChain, INTERVAL, SpvError};

/// Requests written before waiting for answers.
const CHUNK: usize = 500;
/// Longest wait for an answer before the connection is given up.
const TIMEOUT: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(60);
/// How long the session waits for news before checking the time again.
const IDLE: Duration = Duration::from_millis(500);
/// Proofs for blocks this close to the tip are checked again on every
/// connection (a reorg may have replaced them while the app was closed).
const RECHECK_DEPTH: u32 = 6;
/// Lines longer than this end the connection (hostile server).
const MAX_LINE: usize = 64 * 1024 * 1024;

const CLIENT: &str = concat!("Gallium ", env!("CARGO_PKG_VERSION"));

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
    /// The last checked block hashes, up to the tip (for comparing
    /// servers).
    recent: Vec<(u32, BlockHash)>,
}

/// Answers to a batch of requests, or why there are none (not connected).
pub(crate) type CallReply = Result<Vec<Result<Value, String>>, String>;

/// Recent block hashes kept for comparing servers.
const RECENT: u32 = 12;
/// How often a client waiting for a certificate decision looks for one.
const CERT_POLL: Duration = Duration::from_millis(500);
/// Decoy scripts with longer histories get no transactions fetched.
const DECOY_MAX_HISTORY: usize = 20;

pub(crate) enum Input {
    /// A line from connection `conn_gen`.
    Line(u64, Value),
    /// Connection `conn_gen` ended.
    Closed(u64, String),
    Watch(Vec<ScriptBuf>),
    /// Scripts of the wallet and decoys (not the wallet's: subscribed and
    /// fetched like the wallet's, never reported), subscribed together.
    WatchMixed(Vec<ScriptBuf>, Vec<ScriptBuf>),
    /// Requests for another part of the app (decoy lookups).
    Call(Vec<(String, Value)>, Sender<CallReply>),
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
    /// Starts connecting in the background, for a wallet on `chain` (whose
    /// checkpoint the server's chain must contain).
    pub fn new(mut target: Target, chain: Chain) -> Self {
        let server = format!("{}:{}", target.host, target.port);
        if target.isolation.is_empty() {
            // Its own Tor circuit (see `net`).
            target.isolation =
                format!("gallium-{:016x}", bitcoin::secp256k1::rand::random::<u64>());
        }
        let (w, events) = Worker::new(target, chain, Box::new(dial_tcp), Pace::LIVE);
        let (input, shared) = (w.input_tx.clone(), w.shared.clone());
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

impl ElectrumClient {
    /// Where commands for its worker go.
    pub(crate) fn input(&self) -> Sender<Input> {
        self.input.clone()
    }
    /// The status line of this connection.
    pub(crate) fn status(&self) -> String {
        self.shared
            .lock()
            .map(|s| s.status.clone())
            .unwrap_or_default()
    }
    /// The last checked block hashes (height ascending).
    pub(crate) fn recent(&self) -> Vec<(u32, BlockHash)> {
        self.shared
            .lock()
            .map(|s| s.recent.clone())
            .unwrap_or_default()
    }
    pub(crate) fn fees(&self) -> Option<FeeEstimates> {
        self.shared.lock().ok().and_then(|s| s.fees)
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

    fn servers(&self, _: &Transaction) -> Vec<String> {
        vec![self.server.clone()]
    }

    fn broadcast(&mut self, tx: &Transaction, _: usize) -> Result<Txid, String> {
        let (tx_r, rx) = channel();
        self.input
            .send(Input::Broadcast(tx.clone(), tx_r))
            .map_err(|_| "the connection thread stopped".to_string())?;
        rx.recv_timeout(Duration::from_secs(30))
            .map_err(|_| crate::NO_ANSWER.to_string())?
    }

    fn connected(&self) -> bool {
        self.shared.lock().map(|s| s.connected).unwrap_or(false)
    }

    fn fees_known(&self) -> bool {
        self.fees().is_some()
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
    /// The server's certificate is undecided or rejected: wait for a
    /// decision before trying again (see `certs`).
    Cert(String),
    Stop,
}

type Res<T> = Result<T, Error>;

fn conn(e: impl std::fmt::Display) -> Error {
    Error::Conn(e.to_string())
}

/// One open connection, as the worker sees it: answers arrive as
/// [`Input::Line`]s of its generation.
struct Link {
    writer: Box<dyn Write + Send>,
    /// Shown in the status line.
    summary: String,
    /// A certificate seen for the first time: to be pinned.
    /// Ends the connection (and with it the reader).
    close: Box<dyn FnOnce() + Send>,
}

/// Opens connection `conn_gen` to the target; its lines go to the sender.
type Dial = Box<dyn FnMut(&Target, u64, &Sender<Input>) -> Res<Link> + Send>;

/// A TCP (TLS, proxy) connection with a reader thread.
fn dial_tcp(target: &Target, conn_gen: u64, tx: &Sender<Input>) -> Res<Link> {
    let Conn {
        reader,
        writer,
        sock,
        summary,
    } = net::connect(target).map_err(|e| match e {
        net::ConnError::Other(e) => Error::Conn(e),
        e => Error::Cert(e.to_string()),
    })?;
    let tx = tx.clone();
    thread::Builder::new()
        .name("electrum-reader".into())
        .spawn(move || read_lines(reader, conn_gen, tx))
        .map_err(conn)?;
    Ok(Link {
        writer,
        summary,
        close: Box::new(move || {
            let _ = sock.shutdown(std::net::Shutdown::Both);
        }),
    })
}

/// How long the worker waits for things.
struct Pace {
    /// Before reconnecting.
    retry: Duration,
    /// For an answer, before the connection is given up.
    answer: Duration,
    /// For news in a session; None: a session with nothing to do ends
    /// the worker (a scripted server: everything it sends is queued).
    idle: Option<Duration>,
}

impl Pace {
    const LIVE: Pace = Pace {
        retry: RETRY,
        answer: TIMEOUT,
        idle: Some(IDLE),
    };
}

struct Worker {
    target: Target,
    input_tx: Sender<Input>,
    input: Receiver<Input>,
    events: Sender<ChainEvent>,
    shared: Arc<Mutex<Shared>>,
    dial: Dial,
    pace: Pace,
    /// Connection generation: lines of older connections are ignored.
    conn_gen: u64,
    /// The open connection (closed on reconnect, so its reader ends).
    link: Option<Link>,
    next_id: u64,
    answers: HashMap<u64, Result<Value, String>>,
    /// Notifications and commands that arrived while waiting for answers.
    later: Vec<Input>,
    // Ordered maps where the order decides what is asked next: the same
    // answers then always lead to the same requests.
    /// Watched scripts by script hash.
    scripts: BTreeMap<String, ScriptBuf>,
    /// Which of them are decoys: never reported to the wallet.
    decoys: BTreeSet<String>,
    /// Decoy transactions fetched already.
    decoy_seen: HashSet<Txid>,
    /// Sessions in a row that failed before they were up, with decoys.
    stalls: u32,
    /// This connection got through its first sync.
    live: bool,
    /// Decoys were given up on (see `drop_decoys`); later ones are refused.
    decoys_dropped: bool,
    /// Last subscription status per script hash (None: no history).
    status: BTreeMap<String, Option<String>>,
    /// History per script hash: txid → height (≤ 0: mempool).
    history: BTreeMap<String, BTreeMap<Txid, i64>>,
    /// Every transaction fetched (wallet transactions and their parents).
    txs: HashMap<Txid, Transaction>,
    /// What the wallet was told about each transaction.
    reported: BTreeMap<Txid, TxStatus>,
    header_time: HashMap<u32, u64>,
    /// Script hashes whose history must be fetched again.
    dirty: BTreeSet<String>,
    /// None: no checkpoint for this network, confirmations unchecked.
    checkpoint: Option<&'static Checkpoint>,
    /// Checked headers from the checkpoint to the server's tip.
    headers: Option<HeaderChain>,
    /// Checked headers below the checkpoint, where transactions are.
    old_headers: HashMap<u32, Header>,
    /// Transactions whose merkle branch was checked, with the height.
    proven: HashMap<Txid, u32>,
    /// Confirmations whose proof failed, with the checked header it failed
    /// against. A second failure against the same header is reported
    /// (`ChainEvent::BadProof`), once: the first may be a reorg our headers
    /// have not caught up with.
    bad_proofs: HashMap<(Txid, u32), (BlockHash, bool)>,
    /// Confirmed (says the server) but not proven.
    unproven: usize,
    /// Histories were fetched at least once: reporting may begin.
    synced: bool,
}

impl Worker {
    /// A worker for a wallet on `chain`, and where its events go.
    fn new(target: Target, chain: Chain, dial: Dial, pace: Pace) -> (Self, Receiver<ChainEvent>) {
        let (input_tx, input) = channel();
        let (events, ev_rx) = channel();
        let shared = Arc::new(Mutex::new(Shared {
            status: "connecting…".into(),
            ..Default::default()
        }));
        let w = Worker {
            target,
            input_tx,
            input,
            events,
            shared,
            dial,
            pace,
            conn_gen: 0,
            link: None,
            next_id: 0,
            answers: HashMap::new(),
            later: Vec::new(),
            scripts: BTreeMap::new(),
            decoys: BTreeSet::new(),
            decoy_seen: HashSet::new(),
            stalls: 0,
            live: false,
            decoys_dropped: false,
            status: BTreeMap::new(),
            history: BTreeMap::new(),
            txs: HashMap::new(),
            reported: BTreeMap::new(),
            header_time: HashMap::new(),
            dirty: BTreeSet::new(),
            checkpoint: spv::checkpoint(chain),
            headers: spv::checkpoint(chain)
                .map(|cp| HeaderChain::new(chain.network(), cp.height, cp.header)),
            old_headers: HashMap::new(),
            proven: HashMap::new(),
            bad_proofs: HashMap::new(),
            unproven: 0,
            synced: false,
        };
        (w, ev_rx)
    }

    fn set_status(&self, s: impl Into<String>, connected: bool) {
        if let Ok(mut g) = self.shared.lock() {
            g.status = s.into();
            g.connected = connected;
        }
    }

    fn run(mut self) {
        loop {
            let r = self.connect().and_then(|()| self.session());
            if let Some(l) = self.link.take() {
                (l.close)();
            }
            match r {
                Err(Error::Stop) => return,
                Err(Error::Conn(e)) => {
                    // A server that fails twice before it is up while it
                    // has decoys may be choking on one (a busy address):
                    // it keeps only the wallet's scripts.
                    if self.live || self.decoys.is_empty() {
                        self.stalls = 0;
                    } else {
                        self.stalls += 1;
                        if self.stalls >= 2 {
                            self.drop_decoys();
                        }
                    }
                    self.set_status(format!("disconnected: {e}"), false);
                    if self.wait(self.pace.retry).is_err() {
                        return;
                    }
                }
                Err(Error::Cert(e)) => {
                    // Not again until the user decides (or changes a
                    // decision): asking would only repeat the question.
                    self.set_status(e, false);
                    let since = self.target.certs.generation();
                    while self.target.certs.generation() == since {
                        if self.wait(CERT_POLL).is_err() {
                            return;
                        }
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
                    self.add_scripts(s, false);
                }
                Ok(Input::WatchMixed(s, d)) => {
                    self.add_scripts(s, false);
                    self.add_scripts(d, true);
                }
                Ok(Input::Known(k)) => self.add_known(k),
                Ok(Input::Broadcast(_, reply)) => {
                    let _ = reply.send(Err("not connected to the server".into()));
                }
                Ok(Input::Call(_, reply)) => {
                    let _ = reply.send(Err("not connected to the server".into()));
                }
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    fn drop_decoys(&mut self) {
        for h in std::mem::take(&mut self.decoys) {
            self.scripts.remove(&h);
            self.status.remove(&h);
            self.history.remove(&h);
            self.dirty.remove(&h);
        }
        self.decoys_dropped = true;
    }

    /// Records new scripts (decoys: never reported); returns their
    /// hashes. A wallet script given as a decoy before stays a decoy
    /// until given as the wallet's.
    fn add_scripts(&mut self, scripts: Vec<ScriptBuf>, decoy: bool) -> Vec<String> {
        let mut new = Vec::new();
        if decoy && self.decoys_dropped {
            return new;
        }
        for s in scripts {
            let h = script_hash(&s);
            if !decoy && self.decoys.remove(&h) {
                // Ours after all: fetch it as the wallet's.
                self.dirty.insert(h.clone());
            }
            if !self.scripts.contains_key(&h) {
                self.scripts.insert(h.clone(), s);
                if decoy {
                    self.decoys.insert(h.clone());
                }
                new.push(h);
            }
        }
        new
    }

    /// Takes the wallet's own transactions as fetched, proven and reported: only
    /// a different status (or their absence from every history) is sent
    /// back. Their confirmation times also stand in for header lookups.
    fn add_known(&mut self, known: Vec<(Transaction, TxStatus)>) {
        for (tx, st) in known {
            let txid = tx.compute_txid();
            if let TxStatus::Confirmed { height, time } = st {
                // Proven before it was saved (the cache only holds what
                // this client reported).
                self.proven.entry(txid).or_insert(height);
                if time > 0 {
                    self.header_time.entry(height).or_insert(time);
                }
            }
            self.reported.entry(txid).or_insert(st);
            self.txs.entry(txid).or_insert(tx);
        }
    }

    fn connect(&mut self) -> Res<()> {
        self.set_status(
            match &self.target.proxy {
                Some(p) => format!("connecting via proxy {p}…"),
                None => "connecting…".into(),
            },
            false,
        );
        let conn_gen = self.conn_gen + 1;
        let link = (self.dial)(&self.target, conn_gen, &self.input_tx)?;
        self.conn_gen = conn_gen;
        self.link = Some(link);
        self.live = false;
        self.answers.clear();
        // The old connection's lines go; the wallet's commands stay.
        self.later
            .retain(|i| !matches!(i, Input::Line(..) | Input::Closed(..)));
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
            let l = self.link.as_mut().ok_or_else(|| conn("not connected"))?;
            l.writer.write_all(&buf).map_err(conn)?;
            let ids = first..self.next_id;
            let mut last_progress = Instant::now();
            while ids.clone().any(|i| !self.answers.contains_key(&i)) {
                let left = self.pace.answer.saturating_sub(last_progress.elapsed());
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
                    Err(RecvTimeoutError::Timeout) => {
                        if last_progress.elapsed() >= self.pace.answer {
                            return Err(conn("the server stopped answering"));
                        }
                    }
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
        let transport = self
            .link
            .as_ref()
            .map(|c| c.summary.clone())
            .unwrap_or_default();
        let tip = self
            .call("blockchain.headers.subscribe", json!([]))?
            .map_err(conn)?;
        self.on_header(&tip)?;
        if let Some(c) = &self.headers {
            let t = c.tip_height();
            self.proven.retain(|_, h| *h + RECHECK_DEPTH <= t);
        }
        self.update_fees()?;
        // Everything is subscribed again after a reconnect.
        self.status.clear();
        let all: Vec<String> = self.scripts.keys().cloned().collect();
        self.subscribe(&all)?;
        self.refresh()?;
        let mut last_ping = Instant::now();
        self.live = true;
        loop {
            let checks = match &self.headers {
                None => ", confirmations not checked (no checkpoint)".to_string(),
                Some(c) if self.unproven > 0 => format!(
                    ", headers checked to {}, {} confirmations not proven",
                    c.tip_height(),
                    self.unproven
                ),
                Some(c) => format!(", headers checked to {}", c.tip_height()),
            };
            self.set_status(
                format!(
                    "connected ({transport}, protocol {version}), {} scripts{decoys}{checks}",
                    self.scripts.len() - self.decoys.len(),
                    decoys = if self.decoys_dropped {
                        " (decoys dropped: the server choked on one)".to_string()
                    } else if self.decoys.is_empty() {
                        String::new()
                    } else {
                        format!(" + {} decoys", self.decoys.len())
                    }
                ),
                true,
            );
            let next = match (!self.later.is_empty()).then(|| self.later.remove(0)) {
                Some(i) => Some(i),
                None => match self.pace.idle {
                    Some(d) => match self.input.recv_timeout(d) {
                        Ok(i) => Some(i),
                        Err(RecvTimeoutError::Timeout) => None,
                        Err(RecvTimeoutError::Disconnected) => return Err(Error::Stop),
                    },
                    None => Some(self.input.try_recv().map_err(|_| Error::Stop)?),
                },
            };
            match next {
                Some(Input::Stop) => return Err(Error::Stop),
                Some(Input::Line(g, v)) if g == self.conn_gen => self.on_notification(v)?,
                Some(Input::Closed(g, e)) if g == self.conn_gen => return Err(conn(e)),
                Some(Input::Line(..) | Input::Closed(..)) => {}
                Some(Input::Watch(s)) => {
                    let new = self.add_scripts(s, false);
                    if !new.is_empty() {
                        self.set_status(format!("subscribing {} scripts…", new.len()), true);
                        self.subscribe(&new)?;
                    }
                }
                Some(Input::WatchMixed(s, d)) => {
                    let mut new = self.add_scripts(s, false);
                    new.extend(self.add_scripts(d, true));
                    // One batch in hash order: decoys and the wallet's
                    // scripts look alike.
                    new.sort();
                    if !new.is_empty() {
                        self.set_status(format!("subscribing {} scripts…", new.len()), true);
                        self.subscribe(&new)?;
                    }
                }
                Some(Input::Call(reqs, reply)) => {
                    let r: Vec<(&str, Value)> =
                        reqs.iter().map(|(m, p)| (m.as_str(), p.clone())).collect();
                    let answers = self.call_many(&r)?;
                    let _ = reply.send(Ok(answers));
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

    /// A new tip from the server. With a checkpoint, the tip reported to
    /// the wallet is the end of the checked header chain.
    fn on_header(&mut self, v: &Value) -> Res<()> {
        let height = v
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| conn("bad header notification"))?;
        let hex = v.get("hex").and_then(Value::as_str).unwrap_or("");
        let header: Header = Vec::<u8>::from_hex(hex)
            .ok()
            .and_then(|b| deserialize(&b).ok())
            .ok_or_else(|| conn("bad header"))?;
        let Some(mut chain) = self.headers.take() else {
            let time = header.time as u64;
            self.header_time.insert(height, time);
            if let Ok(mut g) = self.shared.lock() {
                g.recent = vec![(height, header.block_hash())];
            }
            let _ = self.events.send(ChainEvent::Tip { height, time });
            return Ok(());
        };
        let r = self.sync_headers(&mut chain, height, &header);
        let (tip, time) = (chain.tip_height(), chain.tip().time as u64);
        let from = tip.saturating_sub(RECENT - 1).max(chain.start());
        let recent = (from..=tip)
            .filter_map(|h| chain.hash(h).map(|b| (h, b)))
            .collect();
        if let Ok(mut g) = self.shared.lock() {
            g.recent = recent;
        }
        self.headers = Some(chain);
        if let Some(fork) = r? {
            // Proofs above the fork were for blocks that may be gone.
            self.proven.retain(|_, h| *h <= fork);
            self.header_time.retain(|h, _| *h <= fork);
            let _ = self.events.send(ChainEvent::Tip { height: tip, time });
            self.report()?;
        }
        Ok(())
    }

    /// Brings `chain` up to the server's tip (`height`, `header`). Returns
    /// the height below which nothing changed, if anything did.
    fn sync_headers(
        &mut self,
        chain: &mut HeaderChain,
        height: u32,
        header: &Header,
    ) -> Res<Option<u32>> {
        if height <= chain.tip_height() && chain.hash(height) == Some(header.block_hash()) {
            return Ok(None);
        }
        let old_tip = chain.tip_height();
        let mut fork = old_tip.min(height.saturating_sub(1));
        chain.truncate(fork);
        let mut back = 1;
        loop {
            let from = chain.tip_height() + 1;
            self.set_status(format!("checking headers from {from}…"), true);
            let res = self
                .call("blockchain.block.headers", json!([from, INTERVAL]))?
                .map_err(conn)?;
            let headers = res
                .get("hex")
                .and_then(Value::as_str)
                .and_then(|h| Vec::<u8>::from_hex(h).ok())
                .and_then(|b| spv::parse_headers(&b).ok())
                .ok_or_else(|| conn("bad headers answer"))?;
            if headers.is_empty() {
                break;
            }
            match chain.extend(&headers) {
                Ok(()) if headers.len() < INTERVAL as usize => break,
                Ok(()) => {}
                // The server's chain forked below our tip: step back.
                Err(SpvError::Unlinked(h)) if h == from => {
                    if chain.tip_height() == chain.start() {
                        return Err(conn("the server's chain does not contain our checkpoint"));
                    }
                    let t = chain.tip_height().saturating_sub(back);
                    chain.truncate(t);
                    fork = fork.min(chain.tip_height());
                    back *= 2;
                }
                Err(e) => return Err(conn(format!("the server sent an invalid header: {e}"))),
            }
        }
        Ok((fork < old_tip || chain.tip_height() != old_tip).then_some(fork))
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
            let st = match a {
                Ok(v) => v.as_str().map(String::from),
                // A decoy the server will not serve (too long a
                // history): left alone, the connection stays.
                Err(_) if self.decoys.contains(h) => continue,
                Err(e) => return Err(conn(e)),
            };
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
        let dirty: Vec<String> = std::mem::take(&mut self.dirty).into_iter().collect();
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
            let list = match a {
                Ok(l) => l,
                Err(_) if self.decoys.contains(h.as_str()) => continue,
                Err(e) => return Err(conn(e)),
            };
            let mut m = BTreeMap::new();
            for e in list.as_array().into_iter().flatten() {
                let (Some(txid), Some(height)) = (
                    e.get("tx_hash")
                        .and_then(Value::as_str)
                        .and_then(|s| Txid::from_str(s).ok()),
                    // A block height, or ≤ 0 for the mempool (-1: with
                    // unconfirmed parents).
                    e.get("height")
                        .and_then(Value::as_i64)
                        .filter(|h| *h >= -1 && *h <= u32::MAX as i64),
                ) else {
                    return Err(conn("bad history entry"));
                };
                m.insert(txid, height);
            }
            self.history.insert(h.clone(), m);
        }

        // Decoys get their transactions fetched like the wallet's would
        // (short histories only), and then forgotten.
        let decoy_txs: Vec<Txid> = self
            .history
            .iter()
            .filter(|(sh, m)| self.decoys.contains(*sh) && m.len() <= DECOY_MAX_HISTORY)
            .flat_map(|(_, m)| m.keys().copied())
            .filter(|t| !self.decoy_seen.contains(t) && !self.txs.contains_key(t))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !decoy_txs.is_empty() {
            self.fetch_decoys(&decoy_txs)?;
        }

        let all = self.listed();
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
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !parents.is_empty() {
            self.set_status(
                format!("fetching {} parent transactions…", parents.len()),
                true,
            );
        }
        self.fetch_txs(&parents)?;
        if self.headers.is_none() {
            // Unchecked: times from the server's headers.
            let heights: Vec<u32> = all
                .values()
                .filter(|h| **h > 0)
                .map(|h| *h as u32)
                .filter(|h| !self.header_time.contains_key(h))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            self.fetch_headers(&heights)?;
        }
        self.synced = true;
        self.report()
    }

    /// Every transaction in any history, with its height (≤ 0: mempool).
    fn listed(&self) -> BTreeMap<Txid, i64> {
        let mut all = BTreeMap::new();
        for (sh, m) in &self.history {
            if self.decoys.contains(sh) {
                continue;
            }
            for (t, h) in m {
                all.insert(*t, *h);
            }
        }
        all
    }

    /// Proves what needs it and tells the wallet what changed.
    fn report(&mut self) -> Res<()> {
        if !self.synced {
            return Ok(());
        }
        let all = self.listed();
        if self.headers.is_some() {
            self.prove(&all)?;
        }
        let checked = self.headers.is_some();
        let mut unproven = 0;
        let mut events = Vec::new();
        let mut order: Vec<(&Txid, &i64)> = all.iter().collect();
        // Parents before children, roughly: by height, mempool last.
        order.sort_by_key(|(t, h)| (if **h > 0 { **h } else { i64::MAX }, **t));
        for (txid, h) in order {
            let Some(tx) = self.txs.get(txid) else {
                continue;
            };
            let proven = !checked || self.proven.get(txid) == Some(&(*h as u32));
            if *h > 0 && !proven {
                unproven += 1;
            }
            let status = if *h > 0 && proven {
                TxStatus::Confirmed {
                    height: *h as u32,
                    time: self.block_time(*h as u32),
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
        self.unproven = unproven;
        Ok(())
    }

    /// The timestamp of block `h`: from a checked header where there is
    /// one, else as saved or fetched.
    fn block_time(&self, h: u32) -> u64 {
        self.headers
            .as_ref()
            .and_then(|c| c.get(h))
            .or_else(|| self.old_headers.get(&h))
            .map(|hd| hd.time as u64)
            .or_else(|| self.header_time.get(&h).copied())
            .unwrap_or(0)
    }

    /// Checks merkle branches for confirmed transactions not proven at
    /// their current height. Headers below the checkpoint are fetched up to
    /// the next listed hash and must link to it.
    fn prove(&mut self, all: &BTreeMap<Txid, i64>) -> Res<()> {
        let (Some(chain), Some(cp)) = (&self.headers, self.checkpoint) else {
            return Ok(());
        };
        let (start, tip) = (chain.start(), chain.tip_height());
        let need: Vec<(Txid, u32)> = all
            .iter()
            .filter(|(_, h)| **h > 0 && **h as u32 <= tip)
            .map(|(t, h)| (*t, *h as u32))
            .filter(|(t, h)| self.proven.get(t) != Some(h) && self.txs.contains_key(t))
            .collect();
        if need.is_empty() {
            return Ok(());
        }
        self.set_status(format!("proving {} confirmations…", need.len()), true);

        // Old headers: one request per difficulty period, from the lowest
        // height needed up to the period's listed hash.
        let mut periods: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (_, h) in &need {
            if *h < start && !self.old_headers.contains_key(h) {
                periods.entry(spv::next_anchor(*h)).or_default().push(*h);
            }
        }
        let ranges: Vec<(u32, u32, Vec<u32>)> = periods
            .into_iter()
            .map(|(end, hs)| (*hs.iter().min().expect("non-empty"), end, hs))
            .collect();
        let reqs: Vec<(&str, Value)> = ranges
            .iter()
            .map(|(from, end, _)| ("blockchain.block.headers", json!([from, end - from + 1])))
            .collect();
        let answers = self.call_many(&reqs)?;
        for ((from, _, hs), a) in ranges.into_iter().zip(answers) {
            let headers = a
                .ok()
                .as_ref()
                .and_then(|v| v.get("hex"))
                .and_then(Value::as_str)
                .and_then(|h| Vec::<u8>::from_hex(h).ok())
                .and_then(|b| spv::parse_headers(&b).ok());
            if let Some(headers) = headers
                && spv::link_to_anchor(cp, from, &headers).is_ok()
            {
                for h in hs {
                    self.old_headers.insert(h, headers[(h - from) as usize]);
                }
            }
        }

        // Merkle branches.
        let reqs: Vec<(&str, Value)> = need
            .iter()
            .map(|(t, h)| {
                (
                    "blockchain.transaction.get_merkle",
                    json!([t.to_string(), h]),
                )
            })
            .collect();
        let answers = self.call_many(&reqs)?;
        for ((txid, h), a) in need.into_iter().zip(answers) {
            let Ok(v) = a else { continue };
            let branch: Option<Vec<sha256d::Hash>> = v
                .get("merkle")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .map(|x| x.as_str().and_then(|s| sha256d::Hash::from_str(s).ok()))
                        .collect()
                })
                .and_then(|l: Vec<Option<_>>| l.into_iter().collect());
            let pos = v.get("pos").and_then(Value::as_u64);
            let header = self
                .headers
                .as_ref()
                .and_then(|c| c.get(h))
                .or_else(|| self.old_headers.get(&h));
            let (Some(branch), Some(pos), Some(header), Some(tx)) =
                (branch, pos, header, self.txs.get(&txid))
            else {
                continue;
            };
            if pos <= u32::MAX as u64 && spv::tx_in_block(tx, header, &branch, pos as u32) {
                self.proven.insert(txid, h);
                self.bad_proofs.remove(&(txid, h));
            } else {
                // A whole answer that fails against our own header, twice: a lie.
                let block = header.block_hash();
                let seen = self.bad_proofs.insert((txid, h), (block, false));
                match seen {
                    Some((b, false)) if b == block => {
                        self.bad_proofs.insert((txid, h), (block, true));
                        let server = format!("{}:{}", self.target.host, self.target.port);
                        let _ = self.events.send(ChainEvent::BadProof {
                            txid,
                            height: h,
                            server,
                        });
                    }
                    Some((b, true)) if b == block => {
                        self.bad_proofs.insert((txid, h), (block, true));
                    }
                    _ => {}
                }
            }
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

    /// Fetches decoy transactions (as a wallet would) without keeping them.
    fn fetch_decoys(&mut self, ids: &[Txid]) -> Res<()> {
        let reqs: Vec<(&str, Value)> = ids
            .iter()
            .map(|t| ("blockchain.transaction.get", json!([t.to_string()])))
            .collect();
        self.call_many(&reqs)?;
        self.decoy_seen.extend(ids.iter().copied());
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
        let txid = tx.compute_txid();
        Ok(match r {
            Ok(v) => match v.as_str().and_then(|s| Txid::from_str(s).ok()) {
                Some(t) if t == txid => Ok(t),
                _ => Err(format!("unexpected answer {v}")),
            },
            Err(e) if already_there(&e) => Ok(txid),
            Err(e) => Err(e),
        })
    }
}

/// Whether a server refused a transaction because its node has this very one,
/// waiting or confirmed (the messages of Bitcoin Core, old and new): sent
/// again, it is sent.
fn already_there(e: &str) -> bool {
    let e = e.to_ascii_lowercase();
    [
        "txn-already-in-mempool",
        "txn-already-known",
        "txn-same-nonwitness-data-in-mempool",
        "transaction already in block chain",
        "transaction outputs already in utxo set",
        "transaction already in mempool",
    ]
    .iter()
    .any(|m| e.contains(m))
}

/// What the server says about one script: the transactions in its
/// history and its balance. Unverified: only for showing which accounts
/// a seed has used, before a wallet exists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptUse {
    pub txids: Vec<Txid>,
    /// Confirmed plus unconfirmed, in sats.
    pub balance: i64,
}

/// An answer, by the id of its request.
type Answer = (u64, Result<Value, String>);

/// A connection of its own for a few questions, closed when dropped.
/// Blocking; everything asked on it must be answered within its limit.
pub(crate) struct OneShot {
    writer: Box<dyn Write + Send>,
    sock: std::net::TcpStream,
    lines: Receiver<Input>,
    deadline: Instant,
    next: u64,
    /// The answer to `server.version` (id 0): the server's program and the
    /// protocol version agreed on.
    hello: Option<(String, String)>,
}

impl Drop for OneShot {
    fn drop(&mut self) {
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
    }
}

impl OneShot {
    pub(crate) fn open(target: &Target, limit: Duration) -> Result<OneShot, String> {
        OneShot::open_as(target, json!("1.4"), limit)
    }

    /// [`OneShot::open`], offering these protocol versions: one, or the
    /// lowest and the highest.
    pub(crate) fn open_as(
        target: &Target,
        versions: Value,
        limit: Duration,
    ) -> Result<OneShot, String> {
        let deadline = Instant::now() + limit;
        let mut target = target.clone();
        if target.isolation.is_empty() {
            // Its own Tor circuit, like every client (see `net`).
            target.isolation = format!(
                "gallium-lookup-{:016x}",
                bitcoin::secp256k1::rand::random::<u64>()
            );
        }
        let Conn {
            reader,
            writer,
            sock,
            ..
        } = net::connect(&target).map_err(|e| e.to_string())?;
        let (tx, lines) = channel();
        let mut c = OneShot {
            writer,
            sock,
            lines,
            deadline,
            next: 0,
            hello: None,
        };
        thread::Builder::new()
            .name("electrum-lookup".into())
            .spawn(move || read_lines(reader, 0, tx))
            .map_err(|e| e.to_string())?;
        c.send(&[("server.version", json!([CLIENT, versions]))])?;
        Ok(c)
    }

    /// The server's program and the protocol version agreed on.
    pub(crate) fn server(&mut self) -> Result<(String, String), String> {
        loop {
            if let Some(h) = &self.hello {
                return Ok(h.clone());
            }
            self.read()?;
        }
    }

    /// The next answer with its id; that to `server.version` is kept.
    fn read(&mut self) -> Result<Option<Answer>, String> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        let v = match self.lines.recv_timeout(left) {
            Ok(Input::Line(_, v)) => v,
            Ok(Input::Closed(_, e)) => return Err(e),
            Ok(_) => return Ok(None),
            Err(_) => return Err("the server took too long".into()),
        };
        let Some(id) = v.get("id").and_then(Value::as_u64) else {
            return Ok(None);
        };
        let r = match v.get("error") {
            Some(e) if !e.is_null() => Err(e.to_string()),
            _ => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
        };
        if id == 0 {
            let v = r.map_err(|e| format!("server.version: {e}"))?;
            let text = |i: usize| v.get(i).and_then(Value::as_str).unwrap_or("").to_string();
            self.hello = Some((text(0), text(1)));
            return Ok(None);
        }
        Ok(Some((id, r)))
    }

    /// Writes `reqs` with the next ids.
    fn send(&mut self, reqs: &[(&'static str, Value)]) -> Result<(), String> {
        let mut buf = Vec::new();
        for (method, params) in reqs {
            serde_json::to_writer(
                &mut buf,
                &json!({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params}),
            )
            .map_err(|e| e.to_string())?;
            buf.push(b'\n');
            self.next += 1;
        }
        self.writer
            .write_all(&buf)
            .and_then(|()| self.writer.flush())
            .map_err(|e| e.to_string())
    }

    /// Asks `reqs` and waits for the answers, in the same order.
    pub(crate) fn ask(
        &mut self,
        reqs: &[(&'static str, Value)],
    ) -> Result<Vec<Result<Value, String>>, String> {
        let mut out = Vec::with_capacity(reqs.len());
        for chunk in reqs.chunks(CHUNK) {
            let first = self.next;
            self.send(chunk)?;
            let mut got: Vec<Option<Result<Value, String>>> = vec![None; chunk.len()];
            let mut missing = chunk.len();
            while missing > 0 || self.hello.is_none() {
                let Some((id, r)) = self.read()? else {
                    continue;
                };
                let slot = id
                    .checked_sub(first)
                    .and_then(|i| got.get_mut(usize::try_from(i).ok()?));
                if let Some(slot) = slot
                    && slot.replace(r).is_none()
                {
                    missing -= 1;
                }
            }
            out.extend(got.into_iter().flatten());
        }
        Ok(out)
    }
}

/// Sends `reqs` on a connection of its own and returns the answers by id,
/// from 1 in the order asked. Blocking; must finish within `limit`.
fn one_shot(
    target: &Target,
    reqs: Vec<(&'static str, Value)>,
    limit: Duration,
) -> Result<HashMap<u64, Result<Value, String>>, String> {
    let answers = OneShot::open(target, limit)?.ask(&reqs)?;
    Ok((1..).zip(answers).collect())
}

/// Asks the server once for the history and balance of each of
/// `scripts`, on a connection of its own that is closed afterwards.
/// Blocking: run it off the UI thread. The whole lookup must finish
/// within `limit`.
pub fn look_up(
    target: &Target,
    scripts: &[ScriptBuf],
    limit: Duration,
) -> Result<Vec<ScriptUse>, String> {
    let mut reqs = Vec::new();
    for spk in scripts {
        let h = script_hash(spk);
        reqs.push(("blockchain.scripthash.get_history", json!([h])));
        reqs.push(("blockchain.scripthash.get_balance", json!([h])));
    }
    let answers = one_shot(target, reqs, limit)?;
    script_uses(scripts.len(), answers)
}

/// The answers to [`look_up`]'s requests (history and balance of each of
/// `n` scripts, ids from 1), read.
fn script_uses(
    n: usize,
    mut answers: HashMap<u64, Result<Value, String>>,
) -> Result<Vec<ScriptUse>, String> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n as u64 {
        let history = answers
            .remove(&(1 + 2 * i))
            .unwrap_or(Ok(Value::Null))
            .map_err(|e| format!("history: {e}"))?;
        let txids = history
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|h| h.get("tx_hash")?.as_str())
                    .filter_map(|t| Txid::from_str(t).ok())
                    .collect()
            })
            .unwrap_or_default();
        let balance = answers
            .remove(&(2 + 2 * i))
            .and_then(Result::ok)
            .map(|b| {
                let n = |k: &str| b.get(k).and_then(Value::as_i64).unwrap_or(0);
                n("confirmed").saturating_add(n("unconfirmed"))
            })
            .unwrap_or(0);
        out.push(ScriptUse { txids, balance });
    }
    Ok(out)
}

/// An unspent output of one of the scripts asked for, with its whole
/// parent transaction (whose txid was checked, so the amount is real).
#[derive(Clone, Debug)]
pub struct Coin {
    /// Index into the scripts asked for.
    pub script: usize,
    pub outpoint: bitcoin::OutPoint,
    pub parent: bitcoin::Transaction,
    /// Confirmed (block height), or in the mempool.
    pub height: Option<u32>,
}

impl Coin {
    pub fn txout(&self) -> &bitcoin::TxOut {
        &self.parent.output[self.outpoint.vout as usize]
    }
}

/// The unspent outputs of `scripts` (for a sweep), with their parents.
/// The server can hide coins, but not invent or change them: each parent
/// must hash to its txid and pay the script.
pub fn unspent(
    target: &Target,
    scripts: &[ScriptBuf],
    limit: Duration,
) -> Result<Vec<Coin>, String> {
    let start = Instant::now();
    let reqs = scripts
        .iter()
        .map(|s| ("blockchain.scripthash.listunspent", json!([script_hash(s)])))
        .collect();
    let found = listed_coins(scripts.len(), one_shot(target, reqs, limit)?)?;
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let txids = coin_parents(&found);
    let reqs = txids
        .iter()
        .map(|t| ("blockchain.transaction.get", json!([t.to_string()])))
        .collect();
    let left = limit.saturating_sub(start.elapsed());
    checked_coins(scripts, found, &txids, one_shot(target, reqs, left)?)
}

/// A coin the server listed: script index, outpoint, confirmed height.
type Listed = (usize, bitcoin::OutPoint, Option<u32>);

/// The answers to `listunspent` for each of `n` scripts (ids from 1),
/// read; unchecked.
fn listed_coins(
    n: usize,
    mut answers: HashMap<u64, Result<Value, String>>,
) -> Result<Vec<Listed>, String> {
    let mut found: Vec<Listed> = Vec::new();
    for i in 0..n {
        let list = answers
            .remove(&(1 + i as u64))
            .unwrap_or(Ok(Value::Null))
            .map_err(|e| format!("listunspent: {e}"))?;
        for u in list.as_array().into_iter().flatten() {
            let (Some(txid), Some(vout)) = (
                u.get("tx_hash")
                    .and_then(Value::as_str)
                    .and_then(|t| Txid::from_str(t).ok()),
                u.get("tx_pos")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
            ) else {
                continue;
            };
            let height = u
                .get("height")
                .and_then(Value::as_i64)
                .filter(|h| *h > 0)
                .and_then(|h| u32::try_from(h).ok());
            let op = bitcoin::OutPoint::new(txid, vout);
            if !found.iter().any(|f| f.1 == op) {
                found.push((i, op, height));
            }
        }
    }
    Ok(found)
}

/// The transactions that hold the listed coins, each once.
fn coin_parents(found: &[Listed]) -> Vec<Txid> {
    let mut txids: Vec<Txid> = found.iter().map(|f| f.1.txid).collect();
    txids.sort();
    txids.dedup();
    txids
}

/// The answer to `transaction.get` for `txid`, which it must hash to.
pub(crate) fn read_tx(hex: &Value, txid: &Txid) -> Result<Transaction, String> {
    let tx: Transaction = hex
        .as_str()
        .and_then(|h| Vec::<u8>::from_hex(h).ok())
        .and_then(|b| deserialize(&b).ok())
        .ok_or("the server sent an unreadable transaction")?;
    if tx.compute_txid() != *txid {
        return Err("the server sent a transaction that does not match its id".into());
    }
    Ok(tx)
}

/// The listed coins, checked against their transactions (the answers to
/// `transaction.get` for each of `txids`, ids from 1).
fn checked_coins(
    scripts: &[ScriptBuf],
    found: Vec<Listed>,
    txids: &[Txid],
    mut answers: HashMap<u64, Result<Value, String>>,
) -> Result<Vec<Coin>, String> {
    let mut parents = HashMap::new();
    for (i, t) in txids.iter().enumerate() {
        let hex = answers
            .remove(&(1 + i as u64))
            .unwrap_or(Ok(Value::Null))
            .map_err(|e| format!("transaction: {e}"))?;
        let tx = read_tx(&hex, t)?;
        parents.insert(*t, tx);
    }
    let mut coins = Vec::new();
    for (i, op, height) in found {
        let parent = parents[&op.txid].clone();
        match parent.output.get(op.vout as usize) {
            Some(o) if o.script_pubkey == scripts[i] => coins.push(Coin {
                script: i,
                outpoint: op,
                parent,
                height,
            }),
            _ => return Err("the server named a coin its transaction does not have".into()),
        }
    }
    Ok(coins)
}

/// The timestamp of an 80-byte block header (hex).
fn header_time(hex: &str) -> Option<u64> {
    let b = Vec::<u8>::from_hex(hex).ok()?;
    if b.len() != 80 {
        return None;
    }
    Some(u32::from_le_bytes(b[68..72].try_into().ok()?) as u64)
}

/// One line from the server; an error ends the connection.
fn parse_line(line: &[u8]) -> Result<Value, String> {
    if line.len() > MAX_LINE {
        return Err("oversized answer".into());
    }
    serde_json::from_slice(line).map_err(|e| format!("bad answer: {e}"))
}

fn read_lines(stream: Box<dyn Read + Send>, conn_gen: u64, tx: Sender<Input>) {
    let mut r = BufReader::with_capacity(1 << 16, stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        let res = (&mut r)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line);
        let end = match res {
            Ok(0) => Some("the server closed the connection".to_string()),
            Ok(_) => match parse_line(&line) {
                Ok(v) => {
                    if tx.send(Input::Line(conn_gen, v)).is_err() {
                        return;
                    }
                    None
                }
                Err(e) => Some(e),
            },
            Err(e) => Some(e.to_string()),
        };
        if let Some(e) = end {
            let _ = tx.send(Input::Closed(conn_gen, e));
            return;
        }
    }
}

/// The client against a scripted server, in the calling thread, for
/// fuzzing: the same session code, with connections that answer each
/// request as it is written, and no waiting (a session ends once nothing
/// is left to do).
#[cfg(feature = "fuzz")]
pub mod scripted {
    use super::*;

    /// What the server (or the wallet) does when a request comes in.
    pub enum Act {
        /// A line from the server, read as one from a socket.
        Line(Vec<u8>),
        /// The server ends the connection.
        Close,
        /// The wallet adds scripts to watch.
        Watch(Vec<ScriptBuf>),
        /// The wallet broadcasts a transaction.
        Broadcast(Transaction),
    }

    pub trait Server: Send {
        /// A new connection; false refuses it, which ends the run.
        fn dial(&mut self) -> bool;
        /// What happens on `request` (a JSON-RPC call from the client).
        fn answer(&mut self, request: &Value) -> Vec<Act>;
    }

    pub struct Outcome {
        /// What the wallet was told, in order.
        pub events: Vec<ChainEvent>,
        /// The last status line.
        pub status: String,
        pub fees: Option<FeeEstimates>,
        /// The answers to [`Act::Broadcast`].
        pub broadcasts: Vec<Result<Txid, String>>,
    }

    struct Wire<S> {
        server: Arc<Mutex<S>>,
        conn_gen: u64,
        to_client: Sender<Input>,
        broadcasts: Sender<Result<Txid, String>>,
        buf: Vec<u8>,
        closed: bool,
    }

    impl<S: Server> Wire<S> {
        fn act(&mut self, a: Act) {
            let send = |i| {
                let _ = self.to_client.send(i);
            };
            match a {
                Act::Line(_) | Act::Close if self.closed => {}
                Act::Line(l) => match parse_line(&l) {
                    Ok(v) => send(Input::Line(self.conn_gen, v)),
                    Err(e) => {
                        self.closed = true;
                        send(Input::Closed(self.conn_gen, e));
                    }
                },
                Act::Close => {
                    self.closed = true;
                    send(Input::Closed(self.conn_gen, "closed".into()));
                }
                Act::Watch(s) => send(Input::Watch(s)),
                Act::Broadcast(tx) => send(Input::Broadcast(tx, self.broadcasts.clone())),
            }
        }
    }

    impl<S: Server> Write for Wire<S> {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if self.closed {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.buf.extend_from_slice(b);
            while let Some(n) = self.buf.iter().position(|c| *c == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=n).collect();
                let req: Value = serde_json::from_slice(&line).expect("the client writes JSON");
                let acts = self.server.lock().expect("server").answer(&req);
                for a in acts {
                    self.act(a);
                }
            }
            Ok(b.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Runs a client for a wallet on `chain` watching `scripts` (after
    /// [`ChainSource::resume`] with `known`) against `server`, until the
    /// server refuses a connection or a session has nothing left to do.
    pub fn run<S: Server + 'static>(
        chain: Chain,
        scripts: Vec<ScriptBuf>,
        known: Vec<(Transaction, TxStatus)>,
        server: Arc<Mutex<S>>,
    ) -> Outcome {
        let (b_tx, b_rx) = channel();
        let dial: Dial = Box::new(move |_, conn_gen, to_client| {
            if !server.lock().expect("server").dial() {
                return Err(Error::Stop);
            }
            Ok(Link {
                writer: Box::new(Wire {
                    server: server.clone(),
                    conn_gen,
                    to_client: to_client.clone(),
                    broadcasts: b_tx.clone(),
                    buf: Vec::new(),
                    closed: false,
                }),
                summary: "scripted".into(),
                close: Box::new(|| {}),
            })
        });
        let pace = Pace {
            retry: Duration::ZERO,
            answer: Duration::ZERO,
            idle: None,
        };
        let target = Target {
            host: "scripted".into(),
            port: 0,
            tls: false,
            certs: net::CertStore::new(),
            proxy: None,
            isolation: String::new(),
        };
        let (mut w, events) = Worker::new(target, chain, dial, pace);
        w.add_scripts(scripts, false);
        w.add_known(known);
        let shared = w.shared.clone();
        w.run();
        let s = shared.lock().expect("status").clone();
        Outcome {
            events: events.try_iter().collect(),
            status: s.status,
            fees: s.fees,
            broadcasts: b_rx.try_iter().collect(),
        }
    }

    /// [`look_up`] on the answers to its requests (ids from 1: history,
    /// then balance, for each of `n` scripts).
    pub fn look_up_answers(
        n: usize,
        answers: HashMap<u64, Result<Value, String>>,
    ) -> Result<Vec<ScriptUse>, String> {
        script_uses(n, answers)
    }

    /// [`unspent`] on the answers to its two rounds of requests:
    /// `listunspent` for each script, then `transaction.get` for each
    /// transaction the first round named (given to `second`).
    pub fn unspent_answers(
        scripts: &[ScriptBuf],
        first: HashMap<u64, Result<Value, String>>,
        second: impl FnOnce(&[Txid]) -> HashMap<u64, Result<Value, String>>,
    ) -> Result<Vec<Coin>, String> {
        let found = listed_coins(scripts.len(), first)?;
        if found.is_empty() {
            return Ok(Vec::new());
        }
        let txids = coin_parents(&found);
        let answers = second(&txids);
        checked_coins(scripts, found, &txids, answers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sent_again_is_sent() {
        for e in [
            "the transaction was rejected by network rules.\n\ntxn-already-in-mempool",
            "Transaction already in block chain",
            "Transaction outputs already in utxo set",
        ] {
            assert!(already_there(e), "{e}");
        }
        for e in [
            "txn-mempool-conflict",
            "bad-txns-inputs-missingorspent",
            "min relay fee not met",
            crate::NO_ANSWER,
        ] {
            assert!(!already_there(e), "{e}");
        }
    }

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

    use std::net::TcpListener;

    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, TxIn, TxOut, Witness};

    /// A server that lies: it claims `tx` confirmed at `tx_height`, offers
    /// `tip` (at `tip_height`) as its chain, and an empty merkle branch.
    fn lying_server(tip_height: u32, tip: Header, tx: Transaction, tx_height: u32) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(stream) = stream else { return };
                let mut w = stream.try_clone().unwrap();
                let tx = tx.clone();
                thread::spawn(move || {
                    let tip_hex = serialize(&tip).to_lower_hex_string();
                    for line in BufReader::new(stream).lines() {
                        let Ok(line) = line else { return };
                        let v: Value = serde_json::from_str(&line).unwrap();
                        let result = match v["method"].as_str().unwrap() {
                            "server.version" => json!(["fake", "1.4"]),
                            "blockchain.headers.subscribe" => {
                                json!({"height": tip_height, "hex": tip_hex})
                            }
                            "blockchain.block.headers" => {
                                let from = v["params"][0].as_u64().unwrap() as u32;
                                let hex = if from == tip_height {
                                    tip_hex.clone()
                                } else {
                                    String::new()
                                };
                                json!({"count": hex.len() / 160, "hex": hex, "max": 2016})
                            }
                            "blockchain.estimatefee" => json!(-1),
                            "blockchain.scripthash.subscribe" => json!("status"),
                            "blockchain.scripthash.get_history" => json!([
                                {"tx_hash": tx.compute_txid().to_string(), "height": tx_height}
                            ]),
                            "blockchain.transaction.get" => {
                                if v["params"][0] == json!(tx.compute_txid().to_string()) {
                                    json!(serialize(&tx).to_lower_hex_string())
                                } else {
                                    Value::Null
                                }
                            }
                            "blockchain.scripthash.listunspent" => json!([
                                {"tx_hash": tx.compute_txid().to_string(), "tx_pos": 0, "height": tx_height, "value": 1},
                                // A coin its transaction does not have.
                                {"tx_hash": tx.compute_txid().to_string(), "tx_pos": 9, "height": tx_height, "value": 1}
                            ]),
                            "blockchain.transaction.get_merkle" => {
                                json!({"block_height": tx_height, "merkle": [], "pos": 0})
                            }
                            _ => Value::Null,
                        };
                        let mut out = serde_json::to_vec(
                            &json!({"jsonrpc": "2.0", "id": v["id"], "result": result}),
                        )
                        .unwrap();
                        out.push(b'\n');
                        if w.write_all(&out).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    fn local(port: u16) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port,
            tls: false,
            certs: net::CertStore::new(),
            proxy: None,
            isolation: String::new(),
        }
    }

    fn payment(spk: &ScriptBuf) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: spk.clone(),
            }],
        }
    }

    /// Polls until `done` holds for the events and description so far.
    fn wait_for(
        c: &mut ElectrumClient,
        done: impl Fn(&[ChainEvent], &str) -> bool,
    ) -> (Vec<ChainEvent>, String) {
        let mut events = Vec::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            events.extend(c.poll());
            let d = c.description();
            if done(&events, &d) {
                return (events, d);
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("timed out: {events:?} / {}", c.description());
    }

    /// A regtest server: the wallet's script pays in `ours`, one decoy has a
    /// payment too, another is refused (too long a history).
    fn decoy_server(ours: Transaction, theirs: Transaction, refused: String) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let tip = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header;
        let by_hash: HashMap<String, Transaction> = [&ours, &theirs]
            .into_iter()
            .map(|t| (script_hash(&t.output[0].script_pubkey), t.clone()))
            .collect();
        thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(stream) = stream else { return };
                let mut w = stream.try_clone().unwrap();
                let (by_hash, refused) = (by_hash.clone(), refused.clone());
                thread::spawn(move || {
                    for line in BufReader::new(stream).lines() {
                        let Ok(line) = line else { return };
                        let v: Value = serde_json::from_str(&line).unwrap();
                        let p0 = v["params"][0].as_str().unwrap_or("").to_string();
                        let answer = match v["method"].as_str().unwrap() {
                            "server.version" => Ok(json!(["fake", "1.4"])),
                            "blockchain.headers.subscribe" => Ok(json!({
                                "height": 0,
                                "hex": serialize(&tip).to_lower_hex_string()
                            })),
                            "blockchain.estimatefee" => Ok(json!(-1)),
                            "blockchain.scripthash.subscribe"
                            | "blockchain.scripthash.get_history"
                                if p0 == refused =>
                            {
                                Err("history too large")
                            }
                            "blockchain.scripthash.subscribe" => Ok(if by_hash.contains_key(&p0) {
                                json!("s")
                            } else {
                                Value::Null
                            }),
                            "blockchain.scripthash.get_history" => Ok(json!([
                                {"tx_hash": by_hash[&p0].compute_txid().to_string(), "height": 0}
                            ])),
                            "blockchain.transaction.get" => Ok(by_hash
                                .values()
                                .find(|t| t.compute_txid().to_string() == p0)
                                .map(|t| json!(serialize(t).to_lower_hex_string()))
                                .unwrap_or(Value::Null)),
                            _ => Ok(Value::Null),
                        };
                        let msg = match answer {
                            Ok(r) => json!({"jsonrpc": "2.0", "id": v["id"], "result": r}),
                            Err(e) => json!({"jsonrpc": "2.0", "id": v["id"],
                                "error": {"code": 1, "message": e}}),
                        };
                        let mut out = serde_json::to_vec(&msg).unwrap();
                        out.push(b'\n');
                        if w.write_all(&out).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    #[test]
    fn decoys_are_fetched_but_never_reported() {
        use bitcoin::WPubkeyHash;
        let spk = |n| ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([n; 20]));
        let (ours, decoy, busy) = (spk(1), spk(2), spk(3));
        let (pay_ours, pay_decoy) = (payment(&ours), payment(&decoy));
        let port = decoy_server(pay_ours.clone(), pay_decoy, script_hash(&busy));
        let mut c = ElectrumClient::new(local(port), Chain::Regtest);
        c.input()
            .send(Input::WatchMixed(vec![ours], vec![decoy, busy]))
            .unwrap();
        let (events, desc) = wait_for(&mut c, |ev, d| {
            !ev.is_empty() && d.contains("1 scripts + 2 decoys")
        });
        // Only the wallet's own transaction; the refused decoy did not end
        // the connection.
        let txs: Vec<Txid> = events
            .iter()
            .filter_map(|e| match e {
                ChainEvent::Tx { tx, .. } => Some(tx.compute_txid()),
                _ => None,
            })
            .collect();
        assert_eq!(txs, vec![pay_ours.compute_txid()], "{desc}");
        assert!(c.connected(), "{desc}");
    }

    #[test]
    fn unproven_confirmations_are_reported_unconfirmed() {
        let cp = spv::checkpoint(Chain::Mainnet).unwrap();
        let spk = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let tx = payment(&spk);
        // Claimed in the checkpoint block, whose header we trust: but the
        // transaction is not under its merkle root.
        let port = lying_server(cp.height, cp.header, tx.clone(), cp.height);
        let mut c = ElectrumClient::new(local(port), Chain::Mainnet);
        c.watch(std::slice::from_ref(&spk));
        let (events, d) = wait_for(&mut c, |e, d| {
            d.contains("not proven") && e.iter().any(|e| matches!(e, ChainEvent::Tx { .. }))
        });
        let status = events.iter().find_map(|e| match e {
            ChainEvent::Tx { status, .. } => Some(*status),
            _ => None,
        });
        assert_eq!(status, Some(TxStatus::Mempool), "{d}");
        assert!(d.contains("1 confirmations not proven"), "{d}");
        // One failed proof may be a reorg in flight: not reported yet.
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ChainEvent::BadProof { .. })),
            "{events:?}"
        );
        // Checked again against the same header (here: a new script makes
        // the client sync and report): the claim is false, said once.
        let other = ScriptBuf::from_hex("0014000000000000000000000000000000000000000a").unwrap();
        c.watch(&[spk, other]);
        let (events, d) = wait_for(&mut c, |e, _| {
            e.iter().any(|e| matches!(e, ChainEvent::BadProof { .. }))
        });
        let bad: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                ChainEvent::BadProof {
                    txid,
                    height,
                    server,
                } => Some((*txid, *height, server.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(bad.len(), 1, "{d}");
        assert_eq!((bad[0].0, bad[0].1), (tx.compute_txid(), cp.height), "{d}");
        assert!(bad[0].2.starts_with("127.0.0.1:"), "{d}");
    }

    #[test]
    fn forged_headers_are_refused() {
        let cp = spv::checkpoint(Chain::Mainnet).unwrap();
        // A block on top of the checkpoint, without the work.
        let forged = Header {
            prev_blockhash: cp.header.block_hash(),
            time: cp.header.time + 600,
            nonce: 0,
            ..cp.header
        };
        let spk = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let tx = payment(&spk);
        let port = lying_server(cp.height + 1, forged, tx, cp.height + 1);
        let mut c = ElectrumClient::new(local(port), Chain::Mainnet);
        c.watch(std::slice::from_ref(&spk));
        let (events, d) = wait_for(&mut c, |_, d| d.contains("disconnected"));
        assert!(d.contains("does not meet its proof of work"), "{d}");
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ChainEvent::Tip { .. } | ChainEvent::Tx { .. })),
            "{events:?}"
        );
    }

    #[test]
    fn look_up_reports_each_script() {
        let spk = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let tx = payment(&spk);
        let genesis =
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Bitcoin).header;
        let port = lying_server(10, genesis, tx.clone(), 5);
        let r = look_up(&local(port), &[spk.clone(), spk], Duration::from_secs(10)).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].txids, vec![tx.compute_txid()]);
        assert_eq!(r[1].balance, 0);
        // Nobody listening.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = l.local_addr().unwrap().port();
        drop(l);
        assert!(look_up(&local(closed), &[], Duration::from_secs(5)).is_err());
    }

    #[test]
    fn unspent_checks_what_the_server_says() {
        let spk = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let tx = payment(&spk);
        let genesis =
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Bitcoin).header;
        let port = lying_server(10, genesis, tx.clone(), 5);
        // The server names output 9, which does not exist: refused.
        let e = unspent(
            &local(port),
            std::slice::from_ref(&spk),
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(e.contains("does not have"), "{e}");
        // Another script: the coin does not pay it.
        let other = ScriptBuf::from_hex("0014000000000000000000000000000000000000ffff").unwrap();
        assert!(unspent(&local(port), &[other], Duration::from_secs(10)).is_err());
    }

    #[test]
    fn genesis_header_time() {
        let h = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        assert_eq!(header_time(h), Some(1_231_006_505));
    }
}
