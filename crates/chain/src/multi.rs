//! Several Electrum servers at once, for one wallet.
//!
//! Each server gets its own [`ElectrumClient`] (connection, checked header
//! chain, Tor circuit). What they report is merged into one event stream:
//! a transaction is new once any server lists it, confirmed once any
//! server proves it (every server checks its own headers and merkle
//! proofs), and dropped only once no server lists it any more. The tip is
//! the highest checked one; fee estimates are the median.
//!
//! Two ways to use them:
//! - **compare**: every server is asked about every address, so one
//!   server alone can no longer hide a transaction;
//! - **split**: each address is asked of one server only, so no server
//!   sees the whole wallet. Which one is decided by a keyed hash
//!   (rendezvous hashing with a per-installation key): nothing is stored,
//!   yet every session asks the same server, and adding or removing a
//!   server moves only that server's share.
//!
//! **Decoys** (two servers or more): real addresses from past blocks,
//! subscribed and fetched like the wallet's own but never reported. They
//! are picked by the same key, so each session asks for the same ones and
//! comparing sessions does not tell them apart from the wallet's. The
//! transaction a decoy comes from is looked up on another server than the
//! one that subscribes it, which would otherwise see the lookup.
//!
//! The servers' checked chains are compared too: a server behind the
//! others, or on another branch below the tip, is named in the status.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::consensus::deserialize;
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256};
use bitcoin::hex::FromHex;
use bitcoin::{ScriptBuf, Transaction, Txid};
use gallium_core::events::{ChainEvent, FeeEstimates, TxStatus};
use gallium_core::types::Chain;
use serde_json::{Value, json};

use crate::ChainSource;
use crate::electrum::{CallReply, ElectrumClient, Input};
use crate::net::Target;

/// How the servers are used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Every server sees every address.
    Compare,
    /// Each address goes to one server.
    Split,
}

/// Privacy settings of a [`MultiClient`].
#[derive(Clone, Debug)]
pub struct Privacy {
    /// Per installation: decides the split and the decoys.
    pub key: [u8; 32],
    /// Per wallet, so two wallets get different decoys.
    pub wallet: [u8; 32],
    pub mode: Mode,
    /// Decoys per address of the wallet (0: none). Needs two servers.
    pub decoys_per_address: u32,
    /// Decoys found in earlier sessions (see [`ChainSource::decoys`]):
    /// the same ones would be found again, only slower.
    pub cached_decoys: Vec<(u64, ScriptBuf)>,
}

/// Blocks a server may lag behind the others before it is named.
const LAG: u32 = 2;
/// How long the first decoys may take before the wallet's addresses are
/// subscribed without the rest of them.
const FIRST_DECOYS: Duration = Duration::from_secs(30);
const LATER_DECOYS: Duration = Duration::from_secs(10);
const CALL_WAIT: Duration = Duration::from_secs(60);

/// Heights decoys are taken from: past blocks, fixed so every session
/// picks the same ones.
fn decoy_window(chain: Chain) -> Option<(u32, u32)> {
    match chain {
        Chain::Mainnet => Some((900_000, 970_000)),
        Chain::Testnet4 => Some((10_000, 60_000)),
        Chain::Signet => Some((150_000, 250_000)),
        Chain::Regtest => None,
    }
}

fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut e = HmacEngine::<sha256::Hash>::new(key);
    for p in parts {
        e.input(&(p.len() as u32).to_le_bytes());
        e.input(p);
    }
    Hmac::<sha256::Hash>::from_engine(e).to_byte_array()
}

fn u32_at(h: &[u8; 32], i: usize) -> u32 {
    u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]])
}

/// The server (index into `servers`) that is asked about `spk` when
/// splitting: the highest keyed hash of (server, script).
pub fn owner(key: &[u8; 32], servers: &[String], spk: &ScriptBuf) -> usize {
    servers
        .iter()
        .enumerate()
        .max_by_key(|(_, s)| hmac(key, &[b"route", s.as_bytes(), spk.as_bytes()]))
        .map(|(i, _)| i)
        .unwrap_or(0)
}

/// What one server has reported.
#[derive(Default)]
struct View {
    tip: Option<(u32, u64)>,
    txs: HashMap<Txid, TxStatus>,
}

pub struct MultiClient {
    servers: Vec<ElectrumClient>,
    names: Vec<String>,
    views: Vec<View>,
    /// What the wallet was told.
    merged: HashMap<Txid, TxStatus>,
    tip: Option<(u32, u64)>,
    key: [u8; 32],
    mode: Mode,
    watched: HashSet<ScriptBuf>,
    coord: Sender<Vec<ScriptBuf>>,
    decoys: Arc<Mutex<Vec<(u64, ScriptBuf)>>>,
    want_decoys: bool,
}

impl MultiClient {
    /// Connects to every target (at least one) for a wallet on `chain`.
    pub fn new(targets: Vec<Target>, chain: Chain, privacy: Privacy) -> Self {
        assert!(!targets.is_empty(), "at least one server");
        let names: Vec<String> = targets
            .iter()
            .map(|t| format!("{}:{}", t.host, t.port))
            .collect();
        let servers: Vec<ElectrumClient> = targets
            .into_iter()
            .map(|t| ElectrumClient::new(t, chain))
            .collect();
        let inputs: Vec<Sender<Input>> = servers.iter().map(|s| s.input()).collect();
        let decoys = Arc::new(Mutex::new(Vec::new()));
        let (coord, rx) = channel();
        let want_decoys = privacy.decoys_per_address > 0 && servers.len() >= 2;
        let c = Coordinator {
            inputs,
            names: names.clone(),
            chain,
            cache: privacy.cached_decoys.iter().cloned().collect(),
            privacy: privacy.clone(),
            real: Vec::new(),
            real_set: HashSet::new(),
            decoys: HashSet::new(),
            next_index: 0,
            found: decoys.clone(),
        };
        thread::Builder::new()
            .name("electrum-servers".into())
            .spawn(move || c.run(rx))
            .expect("spawn coordinator");
        MultiClient {
            views: names.iter().map(|_| View::default()).collect(),
            servers,
            names,
            merged: HashMap::new(),
            tip: None,
            key: privacy.key,
            mode: privacy.mode,
            watched: HashSet::new(),
            coord,
            decoys,
            want_decoys,
        }
    }

    /// The best status any server reports for `txid`, if any lists it:
    /// confirmed (each server proved it) over unconfirmed; of two
    /// heights, the one of the server with the higher tip.
    fn best(&self, txid: &Txid) -> Option<TxStatus> {
        let mut best: Option<(TxStatus, u32)> = None;
        for v in &self.views {
            let Some(st) = v.txs.get(txid) else { continue };
            let tip = v.tip.map(|t| t.0).unwrap_or(0);
            best = match (best, st) {
                (None, _) => Some((*st, tip)),
                (Some((TxStatus::Mempool, _)), TxStatus::Confirmed { .. }) => Some((*st, tip)),
                (Some((TxStatus::Confirmed { .. }, t)), TxStatus::Confirmed { .. }) if tip > t => {
                    Some((*st, tip))
                }
                (b, _) => b,
            };
        }
        best.map(|b| b.0)
    }

    fn merge(&mut self, i: usize, ev: ChainEvent, out: &mut Vec<ChainEvent>) {
        match ev {
            ChainEvent::Tip { height, time } => {
                self.views[i].tip = Some((height, time));
                let top = self.views.iter().filter_map(|v| v.tip).max_by_key(|t| t.0);
                if let Some((height, time)) = top
                    && top != self.tip
                {
                    self.tip = top;
                    out.push(ChainEvent::Tip { height, time });
                }
            }
            ChainEvent::Tx {
                tx,
                parents,
                status,
                seen,
            } => {
                let txid = tx.compute_txid();
                self.views[i].txs.insert(txid, status);
                let best = self.best(&txid).unwrap_or(status);
                match self.merged.get(&txid) {
                    None => out.push(ChainEvent::Tx {
                        tx,
                        parents,
                        status: best,
                        seen,
                    }),
                    Some(s) if *s != best => out.push(ChainEvent::Status { txid, status: best }),
                    Some(_) => {}
                }
                self.merged.insert(txid, best);
            }
            ChainEvent::Status { txid, status } => {
                self.views[i].txs.insert(txid, status);
                self.update(txid, out);
            }
            ChainEvent::Dropped { txid } => {
                self.views[i].txs.remove(&txid);
                self.update(txid, out);
            }
            // Each server's own: passed on as it is.
            ev @ ChainEvent::BadProof { .. } => out.push(ev),
        }
    }

    /// Tells the wallet what changed about a transaction it knows.
    fn update(&mut self, txid: Txid, out: &mut Vec<ChainEvent>) {
        match (self.best(&txid), self.merged.get(&txid).copied()) {
            (None, Some(_)) => {
                self.merged.remove(&txid);
                out.push(ChainEvent::Dropped { txid });
            }
            (Some(b), Some(m)) if b != m => {
                self.merged.insert(txid, b);
                out.push(ChainEvent::Status { txid, status: b });
            }
            _ => {}
        }
    }

    /// What the servers disagree on: one behind the others, or two on
    /// different blocks below the lower tip.
    pub fn disagreements(&self) -> Vec<String> {
        let recent: Vec<Vec<(u32, bitcoin::BlockHash)>> =
            self.servers.iter().map(|s| s.recent()).collect();
        let tips: Vec<Option<u32>> = recent.iter().map(|r| r.last().map(|x| x.0)).collect();
        let top = tips.iter().flatten().max().copied();
        let mut out = Vec::new();
        for (i, t) in tips.iter().enumerate() {
            if let (Some(t), Some(top)) = (t, top)
                && self.servers[i].connected()
                && *t + LAG < top
            {
                out.push(format!("{} is {} blocks behind", self.names[i], top - t));
            }
        }
        for a in 0..recent.len() {
            for b in a + 1..recent.len() {
                let (Some(ta), Some(tb)) = (tips[a], tips[b]) else {
                    continue;
                };
                let below = ta.min(tb);
                let theirs: HashMap<u32, bitcoin::BlockHash> = recent[b].iter().copied().collect();
                if let Some((h, _)) = recent[a]
                    .iter()
                    .find(|(h, x)| *h < below && theirs.get(h).is_some_and(|y| y != x))
                {
                    out.push(format!(
                        "{} and {} are on different chains at block {h}",
                        self.names[a], self.names[b]
                    ));
                }
            }
        }
        out
    }
}

impl ChainSource for MultiClient {
    fn description(&self) -> String {
        let n = self.servers.len();
        let up = self.servers.iter().filter(|s| s.connected()).count();
        if n == 1 {
            return self.servers[0].description();
        }
        let mode = match self.mode {
            Mode::Compare => "compared",
            Mode::Split => "split",
        };
        let decoys = self.decoys.lock().map(|g| g.len()).unwrap_or(0);
        let decoys = match (self.want_decoys, decoys) {
            (false, _) => String::new(),
            (true, 0) => ", finding decoys…".into(),
            (true, d) => format!(", {d} decoys"),
        };
        let mut s = format!("{up} of {n} servers connected, addresses {mode}{decoys}");
        let problems = self.disagreements();
        if !problems.is_empty() {
            s.push_str(" · ⚠ ");
            s.push_str(&problems.join("; "));
        } else if let Some(c) = self.servers.iter().find(|c| c.connected()) {
            s.push_str(&format!(" · {}", c.description()));
        } else {
            s.push_str(&format!(" · {}", self.servers[0].status()));
        }
        s
    }

    fn watch(&mut self, scripts: &[ScriptBuf]) {
        let new: Vec<ScriptBuf> = scripts
            .iter()
            .filter(|s| self.watched.insert((*s).clone()))
            .cloned()
            .collect();
        if !new.is_empty() {
            let _ = self.coord.send(new);
        }
    }

    fn resume(&mut self, known: Vec<(Transaction, TxStatus)>) {
        // Local data: every server's worker may skip fetching it.
        for s in &mut self.servers {
            s.resume(known.clone());
        }
        for (tx, st) in known {
            self.merged.insert(tx.compute_txid(), st);
        }
    }

    fn poll(&mut self) -> Vec<ChainEvent> {
        let mut out = Vec::new();
        for i in 0..self.servers.len() {
            for ev in self.servers[i].poll() {
                self.merge(i, ev, &mut out);
            }
        }
        out
    }

    /// Through the server already asked about the transaction's first
    /// output of ours (it learns nothing new about the wallet), the others
    /// only when that one is not reachable.
    fn broadcast(&mut self, tx: &Transaction) -> Result<Txid, String> {
        let first = tx
            .output
            .iter()
            .find(|o| self.watched.contains(&o.script_pubkey))
            .map(|o| owner(&self.key, &self.names, &o.script_pubkey))
            .unwrap_or(0);
        let mut order: Vec<usize> = vec![first];
        order.extend((0..self.servers.len()).filter(|i| *i != first));
        let mut last = String::new();
        for i in order {
            match self.servers[i].broadcast(tx) {
                Ok(t) => return Ok(t),
                Err(e) if is_offline(&e) => last = format!("{}: {e}", self.names[i]),
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    fn fee_estimates(&self) -> FeeEstimates {
        let all: Vec<FeeEstimates> = self.servers.iter().filter_map(|s| s.fees()).collect();
        if all.is_empty() {
            return self.servers[0].fee_estimates();
        }
        let median = |f: fn(&FeeEstimates) -> f64| {
            let mut v: Vec<f64> = all.iter().map(f).collect();
            v.sort_by(|a, b| a.total_cmp(b));
            v[v.len() / 2]
        };
        FeeEstimates {
            fast: median(|e| e.fast),
            normal: median(|e| e.normal),
            slow: median(|e| e.slow),
        }
    }

    fn learned_pins(&self) -> Vec<(String, String)> {
        self.servers.iter().flat_map(|s| s.learned_pins()).collect()
    }

    fn decoys(&self) -> Vec<(u64, ScriptBuf)> {
        self.decoys.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn connected(&self) -> bool {
        self.servers.iter().any(|s| s.connected())
    }
}

fn is_offline(e: &str) -> bool {
    e.contains("not connected") || e.contains("no answer") || e.contains("thread stopped")
}

/// Sends requests to several servers' workers at once; returns a receiver
/// per batch (`None`: that server's thread is gone).
fn send_calls(
    inputs: &[Sender<Input>],
    batches: Vec<(usize, Vec<(String, Value)>)>,
) -> Vec<(usize, Option<Receiver<CallReply>>)> {
    batches
        .into_iter()
        .map(|(f, reqs)| {
            let (tx, rx) = channel();
            let ok = inputs[f].send(Input::Call(reqs, tx)).is_ok();
            (f, ok.then_some(rx))
        })
        .collect()
}

fn wait_call(rx: Option<Receiver<CallReply>>) -> CallReply {
    rx.ok_or("the connection thread stopped")?
        .recv_timeout(CALL_WAIT)
        .map_err(|_| "no answer from the server".to_string())?
}

/// Lookups per server in one round of the background search.
const ROUND: usize = 25;

/// Routes the wallet's scripts to servers and finds decoys, on its own
/// thread (lookups wait for answers).
struct Coordinator {
    inputs: Vec<Sender<Input>>,
    names: Vec<String>,
    chain: Chain,
    privacy: Privacy,
    real: Vec<ScriptBuf>,
    real_set: HashSet<ScriptBuf>,
    /// Decoys in use.
    decoys: HashSet<ScriptBuf>,
    /// Decoys found in earlier sessions, by index, not used yet.
    cache: std::collections::VecDeque<(u64, ScriptBuf)>,
    /// The next decoy index to try.
    next_index: u64,
    /// Every decoy in use, by index (for the app to cache).
    found: Arc<Mutex<Vec<(u64, ScriptBuf)>>>,
}

/// A decoy being looked up.
struct Pending {
    index: u64,
    hash: [u8; 32],
    subscriber: usize,
    fetcher: usize,
    height: u32,
    pos: u32,
    retried: bool,
}

impl Coordinator {
    fn enabled(&self) -> bool {
        self.privacy.decoys_per_address > 0
            && self.inputs.len() >= 2
            && decoy_window(self.chain).is_some()
    }

    /// Decoys still wanted.
    fn need(&self) -> usize {
        if !self.enabled() {
            return 0;
        }
        (self.real.len() * self.privacy.decoys_per_address as usize)
            .saturating_sub(self.decoys.len())
    }

    fn run(mut self, rx: Receiver<Vec<ScriptBuf>>) {
        let mut first = true;
        // Lookups that found nothing in a row: the servers cannot serve
        // them (no `id_from_pos`, pruned): stop trying.
        let mut barren = 0;
        loop {
            // Wait for the wallet unless there are decoys to find.
            let mut new = Vec::new();
            if self.need() == 0 || self.real.is_empty() || barren >= 3 {
                match rx.recv() {
                    Ok(v) => new = v,
                    Err(_) => return,
                }
            }
            loop {
                match rx.try_recv() {
                    Ok(more) => new.extend(more),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                }
            }
            new.retain(|s| self.real_set.insert(s.clone()));
            self.real.extend(new.iter().cloned());

            // Decoys to go out together with these: cached ones first; on
            // the first batch also a search, for a while.
            let mut fresh = self.take_cached(self.need());
            let still = self.need().saturating_sub(fresh.len());
            if first && !new.is_empty() && still > 0 {
                fresh.extend(self.find_decoys(still, Instant::now() + FIRST_DECOYS));
            }
            if !new.is_empty() {
                first = false;
            }
            self.send(&new, fresh);

            // The rest in the background, a round at a time.
            if self.need() > 0 && barren < 3 {
                let round = self.need().min(ROUND * self.inputs.len());
                let found = self.find_decoys(round, Instant::now() + LATER_DECOYS);
                barren = if found.is_empty() { barren + 1 } else { 0 };
                self.send(&[], found);
            }
        }
    }

    /// Sends the wallet's new scripts to the servers that are asked about
    /// them, each with its share of `decoys` (subscriber, index, script).
    fn send(&mut self, new: &[ScriptBuf], decoys: Vec<(usize, u64, ScriptBuf)>) {
        let mut decoys_for: Vec<Vec<ScriptBuf>> = vec![Vec::new(); self.inputs.len()];
        if let Ok(mut f) = self.found.lock() {
            for (srv, i, d) in decoys {
                if self.decoys.insert(d.clone()) {
                    f.push((i, d.clone()));
                    decoys_for[srv].push(d);
                }
            }
        }
        for (i, input) in self.inputs.iter().enumerate() {
            let real: Vec<ScriptBuf> = new
                .iter()
                .filter(|s| {
                    self.privacy.mode == Mode::Compare
                        || owner(&self.privacy.key, &self.names, s) == i
                })
                .cloned()
                .collect();
            let decoys = std::mem::take(&mut decoys_for[i]);
            if !real.is_empty() || !decoys.is_empty() {
                let _ = input.send(Input::WatchMixed(real, decoys));
            }
        }
    }

    /// The keyed hash behind decoy `index`: where it comes from and which
    /// servers look it up and subscribe it.
    fn pending(&self, index: u64) -> Pending {
        let (lo, hi) = decoy_window(self.chain).unwrap_or((0, 1));
        let servers = self.inputs.len();
        let h = hmac(
            &self.privacy.key,
            &[
                b"decoy",
                &self.privacy.wallet,
                self.chain.name().as_bytes(),
                &index.to_le_bytes(),
            ],
        );
        let subscriber = h[8] as usize % servers;
        let fetcher = (subscriber + 1 + h[9] as usize % (servers - 1).max(1)) % servers;
        Pending {
            index,
            hash: h,
            subscriber,
            fetcher,
            height: lo + u32_at(&h, 0) % (hi - lo),
            // Most blocks hold more than this many transactions.
            pos: 1 + u32_at(&h, 4) % 120,
            retried: false,
        }
    }

    /// Up to `n` cached decoys (same indices, so the same servers).
    fn take_cached(&mut self, n: usize) -> Vec<(usize, u64, ScriptBuf)> {
        let mut out = Vec::new();
        while out.len() < n {
            let Some((i, d)) = self.cache.pop_front() else {
                break;
            };
            self.next_index = self.next_index.max(i + 1);
            if !self.real_set.contains(&d) && !self.decoys.contains(&d) {
                out.push((self.pending(i).subscriber, i, d));
            }
        }
        out
    }

    /// Script kinds the wallet uses, so decoys look like its addresses.
    fn kinds(&self) -> BTreeSet<u8> {
        self.real.iter().filter_map(kind).collect()
    }

    /// Up to `n` new decoys: (subscriber, index, script).
    fn find_decoys(&mut self, n: usize, deadline: Instant) -> Vec<(usize, u64, ScriptBuf)> {
        if n == 0 || !self.enabled() {
            return Vec::new();
        }
        let kinds = self.kinds();
        let mut found: Vec<(usize, u64, ScriptBuf)> = Vec::new();
        let mut queue: Vec<Pending> = Vec::new();
        // Give up after a generous number of failed indices (many
        // transactions are not used, see `pick_output`).
        let budget = self.next_index + (n as u64) * 8 + 16;
        while found.len() < n && Instant::now() < deadline {
            while queue.len() + found.len() < n && self.next_index < budget {
                queue.push(self.pending(self.next_index));
                self.next_index += 1;
            }
            if queue.is_empty() {
                break;
            }
            let (results, unreached) = self.look_up(std::mem::take(&mut queue), &kinds);
            let reached = results.len();
            for (p, r) in results {
                match r {
                    Some(spk) => {
                        let dup = self.real_set.contains(&spk)
                            || self.decoys.contains(&spk)
                            || found.iter().any(|f| f.2 == spk);
                        if !dup {
                            found.push((p.subscriber, p.index, spk));
                        }
                    }
                    // Fewer transactions in that block: once more, near
                    // its start.
                    None if !p.retried => queue.push(Pending {
                        pos: 1 + u32_at(&p.hash, 12) % 20,
                        retried: true,
                        ..p
                    }),
                    None => {}
                }
            }
            if reached == 0 && !unreached.is_empty() {
                // Nothing reachable right now.
                thread::sleep(Duration::from_secs(2));
            }
            queue.extend(unreached);
        }
        found.truncate(n);
        found
    }

    /// Looks up the pending decoys' transactions, every server's share at
    /// once, and picks an output of each. Returns the results and the
    /// lookups whose server was not reachable.
    #[allow(clippy::type_complexity)]
    fn look_up(
        &self,
        queue: Vec<Pending>,
        kinds: &BTreeSet<u8>,
    ) -> (Vec<(Pending, Option<ScriptBuf>)>, Vec<Pending>) {
        let mut by_server: HashMap<usize, Vec<Pending>> = HashMap::new();
        for p in queue {
            by_server.entry(p.fetcher).or_default().push(p);
        }
        // Positions → txids, on every server at once.
        let calls = send_calls(
            &self.inputs,
            by_server
                .iter()
                .map(|(f, ps)| {
                    let reqs = ps
                        .iter()
                        .map(|p| {
                            (
                                "blockchain.transaction.id_from_pos".to_string(),
                                json!([p.height, p.pos]),
                            )
                        })
                        .collect();
                    (*f, reqs)
                })
                .collect(),
        );
        let mut ids: HashMap<usize, Vec<Option<Txid>>> = HashMap::new();
        let mut unreached = Vec::new();
        for (f, rx) in calls {
            match wait_call(rx) {
                Ok(answers) => {
                    ids.insert(
                        f,
                        answers
                            .into_iter()
                            .map(|a| {
                                a.ok()
                                    .and_then(|v| v.as_str().and_then(|s| Txid::from_str(s).ok()))
                            })
                            .collect(),
                    );
                }
                Err(_) => unreached.extend(by_server.remove(&f).unwrap_or_default()),
            }
        }
        // Txids → transactions.
        let calls = send_calls(
            &self.inputs,
            ids.iter()
                .map(|(f, l)| {
                    let reqs = l
                        .iter()
                        .flatten()
                        .map(|t| {
                            (
                                "blockchain.transaction.get".to_string(),
                                json!([t.to_string()]),
                            )
                        })
                        .collect();
                    (*f, reqs)
                })
                .collect(),
        );
        let mut txs: HashMap<Txid, Transaction> = HashMap::new();
        for (f, rx) in calls {
            let wanted: Vec<Txid> = ids[&f].iter().flatten().copied().collect();
            match wait_call(rx) {
                Ok(answers) => {
                    for (id, a) in wanted.into_iter().zip(answers) {
                        let tx = a.ok().and_then(|v| {
                            let b = Vec::<u8>::from_hex(v.as_str()?).ok()?;
                            deserialize::<Transaction>(&b).ok()
                        });
                        if let Some(tx) = tx.filter(|t| t.compute_txid() == id) {
                            txs.insert(id, tx);
                        }
                    }
                }
                Err(_) => {
                    ids.remove(&f);
                    unreached.extend(by_server.remove(&f).unwrap_or_default());
                }
            }
        }
        let mut out = Vec::new();
        for (f, ps) in by_server {
            let Some(l) = ids.get(&f) else { continue };
            for (p, id) in ps.into_iter().zip(l) {
                let spk = id
                    .and_then(|id| txs.get(&id))
                    .and_then(|tx| pick_output(tx, kinds, u32_at(&p.hash, 16)));
                out.push((p, spk));
            }
        }
        (out, unreached)
    }
}

/// A coarse script kind: 0 P2PKH, 1 P2SH, 2 P2WPKH, 3 P2WSH, 4 P2TR.
fn kind(s: &ScriptBuf) -> Option<u8> {
    if s.is_p2pkh() {
        Some(0)
    } else if s.is_p2sh() {
        Some(1)
    } else if s.is_p2wpkh() {
        Some(2)
    } else if s.is_p2wsh() {
        Some(3)
    } else if s.is_p2tr() {
        Some(4)
    } else {
        None
    }
}

/// Scripts of the keys `tx`'s inputs reveal (P2WPKH, P2SH-P2WPKH,
/// P2PKH): an output paying one of them reuses its address.
fn input_scripts(tx: &Transaction) -> HashSet<ScriptBuf> {
    use bitcoin::{CompressedPublicKey, PublicKey};
    let mut out = HashSet::new();
    for i in &tx.input {
        let w: Vec<&[u8]> = i.witness.iter().collect();
        if w.len() == 2
            && let Ok(pk) = CompressedPublicKey::from_slice(w[1])
        {
            let wpkh = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
            out.insert(ScriptBuf::new_p2sh(&wpkh.script_hash()));
            out.insert(wpkh);
        }
        let pushes: Vec<Vec<u8>> = i
            .script_sig
            .instructions()
            .filter_map(|x| x.ok()?.push_bytes().map(|b| b.as_bytes().to_vec()))
            .collect();
        if pushes.len() == 2
            && let Ok(pk) = PublicKey::from_slice(&pushes[1])
        {
            out.insert(ScriptBuf::new_p2pkh(&pk.pubkey_hash()));
        }
    }
    out
}

/// Transactions with more inputs or outputs than this (consolidations,
/// batch payouts) are not used for decoys: they come from busy wallets
/// whose addresses have long histories.
const DECOY_MAX_INPUTS: usize = 4;
const DECOY_MAX_OUTPUTS: usize = 3;

/// One output of `tx` to use as a decoy: from an ordinary payment, not
/// back to an address its inputs spend from (reuse, typical of busy
/// wallets), of a kind the wallet uses where there is one, chosen by `r`.
fn pick_output(tx: &Transaction, kinds: &BTreeSet<u8>, r: u32) -> Option<ScriptBuf> {
    if tx.is_coinbase() || tx.input.len() > DECOY_MAX_INPUTS || tx.output.len() > DECOY_MAX_OUTPUTS
    {
        return None;
    }
    let reused = input_scripts(tx);
    if tx.output.iter().any(|o| reused.contains(&o.script_pubkey)) {
        // A wallet that reuses addresses: its change address is busy, and
        // the payment went to someone who may be too.
        return None;
    }
    let usable: Vec<&ScriptBuf> = tx
        .output
        .iter()
        .map(|o| &o.script_pubkey)
        .filter(|s| kind(s).is_some())
        .collect();
    let alike: Vec<&ScriptBuf> = usable
        .iter()
        .copied()
        .filter(|s| kind(s).is_some_and(|k| kinds.contains(&k)))
        .collect();
    let from = if alike.is_empty() { usable } else { alike };
    (!from.is_empty()).then(|| from[r as usize % from.len()].clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::WPubkeyHash;

    fn spk(n: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([n; 20]))
    }

    #[test]
    fn split_is_stable_and_spread() {
        let key = [7; 32];
        let three: Vec<String> = ["a:1", "b:2", "c:3"].map(String::from).to_vec();
        let mut counts = [0; 3];
        for n in 0..=255 {
            counts[owner(&key, &three, &spk(n))] += 1;
        }
        assert!(counts.iter().all(|c| *c > 50), "{counts:?}");
        // Same answer every time; another key splits differently.
        assert_eq!(owner(&key, &three, &spk(1)), owner(&key, &three, &spk(1)));
        assert!(
            (0..=255).any(|n| owner(&key, &three, &spk(n)) != owner(&[8; 32], &three, &spk(n)))
        );
        // Removing a server moves only its own share.
        let two: Vec<String> = three[..2].to_vec();
        for n in 0..=255 {
            let o = owner(&key, &three, &spk(n));
            if o < 2 {
                assert_eq!(owner(&key, &two, &spk(n)), o);
            }
        }
    }

    #[test]
    fn decoys_look_like_the_wallets_addresses() {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1),
                    script_pubkey: ScriptBuf::new_op_return([1u8; 4]),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1),
                    script_pubkey: ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array(
                        [2; 20],
                    )),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1),
                    script_pubkey: spk(3),
                },
            ],
        };
        for r in 0..10 {
            assert_eq!(pick_output(&tx, &BTreeSet::from([2]), r), Some(spk(3)));
            assert_ne!(
                pick_output(&tx, &BTreeSet::from([4]), r).map(|s| s.is_op_return()),
                Some(true)
            );
        }
    }

    fn event_tx(n: u8) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: spk(n),
            }],
        }
    }

    /// The merge, without servers: views fed by hand.
    fn merger(n: usize) -> MultiClient {
        let (coord, _rx) = channel();
        MultiClient {
            servers: Vec::new(),
            names: (0..n).map(|i| format!("s{i}:1")).collect(),
            views: (0..n).map(|_| View::default()).collect(),
            merged: HashMap::new(),
            tip: None,
            key: [0; 32],
            mode: Mode::Compare,
            watched: HashSet::new(),
            coord,
            decoys: Arc::new(Mutex::new(Vec::new())),
            want_decoys: false,
        }
    }

    #[test]
    fn merged_events() {
        let mut m = merger(2);
        let tx = event_tx(1);
        let txid = tx.compute_txid();
        let ev = |st| ChainEvent::Tx {
            tx: tx.clone(),
            parents: vec![],
            status: st,
            seen: 1,
        };
        let conf = TxStatus::Confirmed {
            height: 10,
            time: 5,
        };
        let mut out = Vec::new();
        m.merge(0, ev(TxStatus::Mempool), &mut out);
        assert!(matches!(out[..], [ChainEvent::Tx { .. }]));
        out.clear();
        // The second server says the same: nothing new.
        m.merge(1, ev(TxStatus::Mempool), &mut out);
        assert!(out.is_empty());
        // One proves it confirmed: confirmed.
        m.merge(1, ChainEvent::Status { txid, status: conf }, &mut out);
        assert!(matches!(out[..], [ChainEvent::Status { status, .. }] if status == conf));
        out.clear();
        // That one drops it, the other still lists it: back to unconfirmed,
        // not dropped.
        m.merge(1, ChainEvent::Dropped { txid }, &mut out);
        assert!(
            matches!(
                out[..],
                [ChainEvent::Status {
                    status: TxStatus::Mempool,
                    ..
                }]
            ),
            "{out:?}"
        );
        out.clear();
        // Gone from every server: dropped.
        m.merge(0, ChainEvent::Dropped { txid }, &mut out);
        assert!(matches!(out[..], [ChainEvent::Dropped { .. }]));
        out.clear();
        // Tips: the highest.
        m.merge(0, ChainEvent::Tip { height: 5, time: 1 }, &mut out);
        m.merge(1, ChainEvent::Tip { height: 7, time: 2 }, &mut out);
        m.merge(0, ChainEvent::Tip { height: 6, time: 3 }, &mut out);
        let tips: Vec<u32> = out
            .iter()
            .filter_map(|e| match e {
                ChainEvent::Tip { height, .. } => Some(*height),
                _ => None,
            })
            .collect();
        assert_eq!(tips, vec![5, 7]);
    }
}
