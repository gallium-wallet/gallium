//! A simulated chain for `--demo`: fake incoming payments, mining, fee
//! spikes, dust attacks and bulk history. Transactions the wallet broadcasts
//! are really signed; the demo chain only checks that their inputs exist and
//! are unspent.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::OP_PUSHNUM_1;
use bitcoin::secp256k1::rand::{Rng, RngCore, seq::SliceRandom, thread_rng};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, OutPoint, PubkeyHash, ScriptBuf, ScriptHash, Sequence, Transaction, TxIn, TxOut, Txid,
    WPubkeyHash, Witness,
};
use gallium_core::events::{ChainEvent, FeeEstimates, TxStatus};
use gallium_core::types::{CompartmentId, ScriptType};

use crate::ChainSource;
use crate::explore::{Listed, Looked, Place};

/// Roughly the mainnet height when this was written, so heights look real.
pub const DEMO_START_HEIGHT: u32 = 980_538;

struct DemoTx {
    tx: Transaction,
    height: Option<u32>,
}

pub struct DemoChain {
    height: u32,
    tip_time: u64,
    txs: HashMap<Txid, DemoTx>,
    spent: HashMap<OutPoint, Txid>,
    mempool: Vec<Txid>,
    /// Everything that happened, in order. Each client reads it with its own cursor.
    log: Vec<ChainEvent>,
    pub fee_spike: bool,
    pub offline: bool,
}

/// A generated historical transaction.
pub struct GenTx {
    pub tx: Transaction,
    /// Parent transactions the wallet does not have (senders' coins).
    pub parents: Vec<Transaction>,
    pub height: u32,
    pub time: u64,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A random script of someone else, of the given type. Random hashes are
/// enough: nobody ever spends these.
pub fn random_external_spk(t: ScriptType) -> ScriptBuf {
    let mut rng = thread_rng();
    let mut b20 = [0u8; 20];
    rng.fill_bytes(&mut b20);
    match t {
        ScriptType::P2pkh => ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(b20)),
        ScriptType::P2shP2wpkh | ScriptType::P2shP2wshMulti => {
            ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(b20))
        }
        ScriptType::P2wshMulti => {
            let mut b32 = [0u8; 32];
            rng.fill_bytes(&mut b32);
            ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array(b32))
        }
        ScriptType::P2wpkh => ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(b20)),
        ScriptType::P2tr => {
            let mut b32 = [0u8; 32];
            rng.fill_bytes(&mut b32);
            ScriptBuf::builder()
                .push_opcode(OP_PUSHNUM_1)
                .push_slice(b32)
                .into_script()
        }
    }
}

fn random_type() -> ScriptType {
    let r: f64 = thread_rng().r#gen();
    match r {
        r if r < 0.55 => ScriptType::P2wpkh,
        r if r < 0.75 => ScriptType::P2tr,
        r if r < 0.88 => ScriptType::P2shP2wpkh,
        _ => ScriptType::P2pkh,
    }
}

fn random_outpoint() -> OutPoint {
    let mut b = [0u8; 32];
    thread_rng().fill_bytes(&mut b);
    OutPoint::new(Txid::from_byte_array(b), thread_rng().gen_range(0..4))
}

fn txin(op: OutPoint) -> TxIn {
    TxIn {
        previous_output: op,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    }
}

fn txout(spk: ScriptBuf, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: spk,
    }
}

fn tx(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    }
}

impl Default for DemoChain {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoChain {
    pub fn new() -> Self {
        let tip_time = now();
        DemoChain {
            height: DEMO_START_HEIGHT,
            tip_time,
            txs: HashMap::new(),
            spent: HashMap::new(),
            mempool: Vec::new(),
            log: vec![ChainEvent::Tip {
                height: DEMO_START_HEIGHT,
                time: tip_time,
            }],
            fee_spike: false,
            offline: false,
        }
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn tip_time(&self) -> u64 {
        self.tip_time
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    fn prevouts_of(&self, tx: &Transaction) -> Vec<Option<TxOut>> {
        tx.input
            .iter()
            .map(|i| {
                self.txs
                    .get(&i.previous_output.txid)
                    .and_then(|t| t.tx.output.get(i.previous_output.vout as usize).cloned())
            })
            .collect()
    }

    /// Parents of `tx` known to the chain, as an honest server sends them.
    fn parents_of(&self, tx: &Transaction) -> Vec<Transaction> {
        tx.input
            .iter()
            .filter_map(|i| self.txs.get(&i.previous_output.txid).map(|t| t.tx.clone()))
            .collect()
    }

    /// What [`crate::explore::transaction`] finds on this chain.
    pub fn transaction(&self, txid: &Txid) -> Result<Looked, String> {
        if self.offline {
            return Err("not connected".into());
        }
        let t = self
            .txs
            .get(txid)
            .ok_or("the demo chain does not have this transaction")?;
        let place = t.height.map_or(Place::Mempool, |height| Place::Block {
            height,
            time: self.time_of(height),
        });
        Ok(Looked {
            tx: t.tx.clone(),
            prevouts: self.prevouts_of(&t.tx),
            place,
        })
    }

    /// What [`crate::explore::spender`] finds on this chain.
    pub fn spender(&self, coin: &OutPoint) -> Result<Option<Looked>, String> {
        if self.offline {
            return Err("not connected".into());
        }
        self.spent
            .get(coin)
            .map(|t| self.transaction(t))
            .transpose()
    }

    /// What [`crate::explore::history`] finds on this chain.
    pub fn history(&self, spk: &ScriptBuf) -> Result<Vec<Listed>, String> {
        if self.offline {
            return Err("not connected".into());
        }
        let here = |o: &TxOut| o.script_pubkey == *spk;
        let mut all: Vec<Listed> = self
            .txs
            .iter()
            .filter(|(_, t)| {
                t.tx.output.iter().any(here) || self.prevouts_of(&t.tx).iter().flatten().any(here)
            })
            .map(|(txid, t)| Listed {
                txid: *txid,
                height: t.height,
            })
            .collect();
        all.sort_by_key(|l| (std::cmp::Reverse(l.height.unwrap_or(u32::MAX)), l.txid));
        Ok(all)
    }

    /// Roughly when block `height` was found.
    fn time_of(&self, height: u32) -> u64 {
        self.tip_time
            .saturating_sub(self.height.saturating_sub(height) as u64 * 600)
    }

    /// Stores a transaction; `notify` sends it to the wallet.
    fn add(&mut self, tx: Transaction, height: Option<u32>, time: u64, notify: bool) -> Txid {
        let txid = tx.compute_txid();
        for i in &tx.input {
            self.spent.insert(i.previous_output, txid);
        }
        if notify {
            let status = match height {
                Some(h) => TxStatus::Confirmed { height: h, time },
                None => TxStatus::Mempool,
            };
            self.log.push(ChainEvent::Tx {
                parents: self.parents_of(&tx),
                tx: tx.clone(),
                status,
                seen: time,
            });
        }
        if height.is_none() {
            self.mempool.push(txid);
        }
        self.txs.insert(txid, DemoTx { tx, height });
        txid
    }

    /// A confirmed transaction of someone else with one output of `sats` to
    /// `spk`: the source of a payment we receive.
    fn external_coin(&mut self, spk: ScriptBuf, sats: u64) -> OutPoint {
        let parent = tx(vec![txin(random_outpoint())], vec![txout(spk, sats)]);
        let h = self.height.saturating_sub(thread_rng().gen_range(1..200));
        let txid = self.add(parent, Some(h), self.tip_time, false);
        OutPoint::new(txid, 0)
    }

    /// Someone pays `amount` to `to`, from an address of type `from`. Lands in the mempool.
    pub fn incoming(&mut self, to: &ScriptBuf, amount: Amount, from: ScriptType) -> Txid {
        self.incoming_many(&[(to.clone(), amount)], from)
    }

    /// One external transaction paying several of our scripts.
    pub fn incoming_many(&mut self, to: &[(ScriptBuf, Amount)], from: ScriptType) -> Txid {
        let mut rng = thread_rng();
        let total: u64 = to.iter().map(|(_, a)| a.to_sat()).sum();
        let sender_change = rng.gen_range(0..=total.max(10_000) * 2);
        let rate = self.fee_estimates().normal;
        let fee =
            ((from.input_vbytes() + 11.0 + 31.0 * (to.len() as f64 + 1.0)) * rate).ceil() as u64;
        let sender_spk = random_external_spk(from);
        let coin = self.external_coin(sender_spk.clone(), total + sender_change + fee);
        let mut outs: Vec<TxOut> = to
            .iter()
            .map(|(s, a)| txout(s.clone(), a.to_sat()))
            .collect();
        if sender_change > 1000 {
            outs.push(txout(sender_spk, sender_change));
        }
        outs.shuffle(&mut rng);
        self.add(tx(vec![txin(coin)], outs), None, now(), true)
    }

    /// Takes over the history of a reopened wallet, so its coins exist on
    /// this chain and can be spent. Known transactions are skipped.
    pub fn adopt(&mut self, mut txs: Vec<(Transaction, Option<u32>)>, tip: u32) {
        if tip > self.height {
            self.height = tip;
            self.tip_time = now().max(self.tip_time);
            self.log.push(ChainEvent::Tip {
                height: self.height,
                time: self.tip_time,
            });
        }
        txs.sort_by_key(|(_, h)| h.unwrap_or(u32::MAX));
        for (tx, height) in txs {
            if self.txs.contains_key(&tx.compute_txid()) {
                continue;
            }
            let time = match height {
                Some(h) => self.time_of(h),
                None => now(),
            };
            self.add(tx, height, time, true);
        }
    }

    // ---------------------------------------------------------- lying server
    // These only change what the server *says*; the chain itself is honest.

    /// A real payment to `to`, but the server inflates the sender's coin in
    /// the parent transaction it sends (to fake a smaller fee).
    pub fn lie_tampered_parent(&mut self, to: &ScriptBuf, amount: Amount) -> Txid {
        let txid = self.incoming(to, amount, ScriptType::P2wpkh);
        if let Some(ChainEvent::Tx { parents, .. }) = self.log.last_mut() {
            for p in parents {
                p.output[0].value = Amount::from_sat(p.output[0].value.to_sat() / 2);
            }
        }
        txid
    }

    /// The server claims an unsigned transaction moved one of our coins
    /// (a fake "replacement").
    pub fn lie_forged_spend(&mut self, coin: OutPoint) -> Option<Txid> {
        let prev = self
            .txs
            .get(&coin.txid)?
            .tx
            .output
            .get(coin.vout as usize)?
            .clone();
        let mut spend = tx(
            vec![txin(coin)],
            vec![txout(
                random_external_spk(ScriptType::P2wpkh),
                prev.value.to_sat().saturating_sub(500),
            )],
        );
        // A plausible-looking but invalid witness.
        spend.input[0].witness = Witness::from_slice(&[vec![0x30; 71], vec![0x02; 33]]);
        let txid = spend.compute_txid();
        self.log.push(ChainEvent::Tx {
            parents: self.parents_of(&spend),
            tx: spend,
            status: TxStatus::Mempool,
            seen: now(),
        });
        Some(txid)
    }

    /// The server claims a transaction disappeared from the mempool.
    pub fn lie_dropped(&mut self, txid: Txid) {
        self.log.push(ChainEvent::Dropped { txid });
    }

    /// Mines `n` blocks; the first one confirms the whole mempool.
    pub fn mine(&mut self, n: u32) {
        for _ in 0..n {
            self.height += 1;
            self.tip_time = now().max(self.tip_time + 1);
            for txid in std::mem::take(&mut self.mempool) {
                if let Some(t) = self.txs.get_mut(&txid) {
                    t.height = Some(self.height);
                }
                self.log.push(ChainEvent::Status {
                    txid,
                    status: TxStatus::Confirmed {
                        height: self.height,
                        time: self.tip_time,
                    },
                });
            }
            self.log.push(ChainEvent::Tip {
                height: self.height,
                time: self.tip_time,
            });
        }
    }

    /// Adds generated history (see `generate_history`).
    pub fn inject_history(&mut self, txs: Vec<GenTx>) {
        for g in txs {
            let txid = g.tx.compute_txid();
            for i in &g.tx.input {
                self.spent.insert(i.previous_output, txid);
            }
            for p in &g.parents {
                self.txs.insert(
                    p.compute_txid(),
                    DemoTx {
                        tx: p.clone(),
                        height: Some(g.height.saturating_sub(1)),
                    },
                );
            }
            self.log.push(ChainEvent::Tx {
                tx: g.tx.clone(),
                parents: g.parents,
                status: TxStatus::Confirmed {
                    height: g.height,
                    time: g.time,
                },
                seen: g.time,
            });
            self.txs.insert(
                txid,
                DemoTx {
                    tx: g.tx,
                    height: Some(g.height),
                },
            );
        }
    }
}

impl DemoChain {
    pub fn description(&self) -> String {
        if self.offline {
            "demo chain (simulated disconnect)".into()
        } else {
            "demo chain".into()
        }
    }

    pub fn broadcast(&mut self, tx: &Transaction) -> Result<Txid, String> {
        if self.offline {
            return Err("not connected".into());
        }
        let txid = tx.compute_txid();
        if self.txs.contains_key(&txid) {
            return Ok(txid);
        }
        let mut replaced = Vec::new();
        for i in &tx.input {
            let op = i.previous_output;
            let parent = self
                .txs
                .get(&op.txid)
                .ok_or_else(|| format!("missing input {op}"))?;
            if op.vout as usize >= parent.tx.output.len() {
                return Err(format!("missing input {op}"));
            }
            if let Some(other) = self.spent.get(&op) {
                match self.txs.get(other) {
                    Some(t) if t.height.is_none() && t.tx.is_explicitly_rbf() => {
                        replaced.push(*other)
                    }
                    _ => return Err(format!("input {op} already spent by {other}")),
                }
            }
        }
        if !replaced.is_empty() {
            let fee = |t: &Transaction, p: &[Option<TxOut>]| {
                let i: u64 = p.iter().flatten().map(|o| o.value.to_sat()).sum();
                let o: u64 = t.output.iter().map(|o| o.value.to_sat()).sum();
                i.saturating_sub(o)
            };
            let new_fee = fee(tx, &self.prevouts_of(tx));
            for r in &replaced {
                let old = &self.txs[r].tx;
                if new_fee <= fee(old, &self.prevouts_of(old)) {
                    return Err(format!("replacement must pay a higher fee than {r}"));
                }
            }
            for r in replaced {
                if let Some(old) = self.txs.remove(&r) {
                    for i in &old.tx.input {
                        self.spent.remove(&i.previous_output);
                    }
                }
                self.mempool.retain(|t| *t != r);
                self.log.push(ChainEvent::Dropped { txid: r });
            }
        }
        self.add(tx.clone(), None, now(), true);
        Ok(txid)
    }

    pub fn fee_estimates(&self) -> FeeEstimates {
        let m = if self.fee_spike { 9.0 } else { 1.0 };
        FeeEstimates {
            fast: 12.0 * m,
            normal: 6.0 * m,
            slow: 2.0 * m,
        }
    }
}

/// One wallet's connection to the shared demo chain: sees only events that
/// touch its scripts, like an Electrum server subscription.
pub struct DemoClient {
    chain: Rc<RefCell<DemoChain>>,
    cursor: usize,
    watched: HashSet<ScriptBuf>,
    known: HashSet<Txid>,
}

impl DemoClient {
    pub fn new(chain: Rc<RefCell<DemoChain>>) -> Self {
        DemoClient {
            chain,
            cursor: 0,
            watched: HashSet::new(),
            known: HashSet::new(),
        }
    }

    pub fn chain(&self) -> &Rc<RefCell<DemoChain>> {
        &self.chain
    }
}

impl ChainSource for DemoClient {
    fn description(&self) -> String {
        self.chain.borrow().description()
    }

    fn watch(&mut self, scripts: &[ScriptBuf]) {
        let before = self.watched.len();
        self.watched.extend(scripts.iter().cloned());
        if self.watched.len() != before {
            // New scripts: replay the log so their history shows up.
            self.cursor = 0;
        }
    }

    fn poll(&mut self) -> Vec<ChainEvent> {
        let chain = self.chain.borrow();
        if chain.offline {
            return Vec::new();
        }
        let mut out = Vec::new();
        for ev in &chain.log[self.cursor..] {
            match ev {
                ChainEvent::Tip { .. } => out.push(ev.clone()),
                ChainEvent::Tx { tx, .. } => {
                    let pays_us = tx
                        .output
                        .iter()
                        .any(|o| self.watched.contains(&o.script_pubkey));
                    let spends_ours = chain
                        .prevouts_of(tx)
                        .iter()
                        .flatten()
                        .any(|p| self.watched.contains(&p.script_pubkey));
                    if pays_us || spends_ours {
                        self.known.insert(tx.compute_txid());
                        out.push(ev.clone());
                    }
                }
                ChainEvent::Status { txid, .. }
                | ChainEvent::Dropped { txid }
                | ChainEvent::BadProof { txid, .. } => {
                    if self.known.contains(txid) {
                        out.push(ev.clone());
                    }
                }
            }
        }
        self.cursor = chain.log.len();
        out
    }

    fn broadcast(&mut self, tx: &Transaction, _: usize) -> Result<Txid, String> {
        self.chain.borrow_mut().broadcast(tx)
    }

    fn fee_estimates(&self) -> FeeEstimates {
        self.chain.borrow().fee_estimates()
    }

    fn connected(&self) -> bool {
        !self.chain.borrow().offline
    }
}

/// Generates `count` confirmed transactions of history ending a few blocks
/// below `tip`: receives from outside and spends to outside with change,
/// each spend using coins of a single compartment. `ours` are the wallet's
/// scripts as (script, compartment, is_change).
pub fn generate_history(
    ours: &[(ScriptBuf, CompartmentId, bool)],
    count: usize,
    tip: u32,
    tip_time: u64,
) -> Vec<GenTx> {
    let mut rng = thread_rng();
    let mut receive: HashMap<CompartmentId, Vec<&ScriptBuf>> = HashMap::new();
    let mut change: HashMap<CompartmentId, Vec<&ScriptBuf>> = HashMap::new();
    for (spk, c, is_change) in ours {
        if *is_change {
            &mut change
        } else {
            &mut receive
        }
        .entry(*c)
        .or_default()
        .push(spk);
    }
    let owner: HashMap<&ScriptBuf, CompartmentId> = ours.iter().map(|(s, c, _)| (s, *c)).collect();
    let comps: Vec<CompartmentId> = receive.keys().copied().collect();
    if comps.is_empty() {
        return Vec::new();
    }
    let mut pool: HashMap<CompartmentId, Vec<(OutPoint, TxOut)>> = HashMap::new();
    let blocks = (count as u32 / 2).max(1);
    let start = tip.saturating_sub(blocks + 6);
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let height = start + (i as u32 * blocks) / count as u32;
        let time = tip_time.saturating_sub((tip - height) as u64 * 600) + rng.gen_range(0..600);
        let c = *comps.choose(&mut rng).expect("non-empty");
        let coins = pool.entry(c).or_default();
        let rate: f64 = rng.gen_range(1.0..40.0);

        let spend = !coins.is_empty() && rng.gen_bool(0.45) && change.contains_key(&c);
        let g = if spend {
            let k = rng.gen_range(1..=coins.len().min(3));
            let mut ins = Vec::with_capacity(k);
            for _ in 0..k {
                let j = rng.gen_range(0..coins.len());
                ins.push(coins.swap_remove(j));
            }
            let total: u64 = ins.iter().map(|(_, o)| o.value.to_sat()).sum();
            let fee = ((11.0 + 68.0 * k as f64 + 2.0 * 37.0) * rate).ceil() as u64;
            if total < fee + 5_000 {
                // Too small to spend: put the coins back and receive instead.
                coins.extend(ins);
                None
            } else {
                let avail = total - fee;
                let mut pay = (avail as f64 * rng.gen_range(0.15..0.95)) as u64;
                let mut chg = avail - pay;
                if chg < 1_000 {
                    pay += chg;
                    chg = 0;
                }
                let mut outs = vec![txout(random_external_spk(random_type()), pay)];
                if chg > 0 {
                    let spk = (*change[&c].choose(&mut rng).expect("non-empty")).clone();
                    outs.push(txout(spk, chg));
                }
                outs.shuffle(&mut rng);
                let t = tx(ins.iter().map(|(op, _)| txin(*op)).collect(), outs);
                // Parents are earlier wallet transactions: the wallet has them.
                Some((t, Vec::new()))
            }
        } else {
            None
        };
        let (t, parents) = g.unwrap_or_else(|| {
            // Receive: log-uniform between 10k sat and ~0.3 BTC.
            let amount = 10f64.powf(rng.gen_range(4.0..7.5)) as u64;
            let spk = (*receive[&c].choose(&mut rng).expect("non-empty")).clone();
            let from = random_type();
            let sender_change = rng.gen_range(0..amount * 3);
            let fee = ((from.input_vbytes() + 11.0 + 2.0 * 31.0) * rate).ceil() as u64;
            let sender = random_external_spk(from);
            let mut outs = vec![
                txout(spk, amount),
                txout(sender.clone(), sender_change + 1000),
            ];
            outs.shuffle(&mut rng);
            let parent = tx(
                vec![txin(random_outpoint())],
                vec![txout(sender, amount + sender_change + 1000 + fee)],
            );
            let input = txin(OutPoint::new(parent.compute_txid(), 0));
            (tx(vec![input], outs), vec![parent])
        });
        let txid = t.compute_txid();
        for (vout, o) in t.output.iter().enumerate() {
            if let Some(&oc) = owner.get(&o.script_pubkey) {
                pool.entry(oc)
                    .or_default()
                    .push((OutPoint::new(txid, vout as u32), o.clone()));
            }
        }
        out.push(GenTx {
            tx: t,
            parents,
            height,
            time,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use bitcoin::Address;
    use gallium_core::builder::{CoinChoice, Recipient, SendRequest};
    use gallium_core::sign::SoftwareSigner;
    use gallium_core::types::Chain;
    use gallium_core::wallet::{DEFAULT_COMPARTMENT, Wallet};

    use super::*;

    #[test]
    fn receive_mine_spend_replace() {
        let (mut w, w_secrets) = Wallet::demo(Chain::Mainnet);
        let chain = Rc::new(RefCell::new(DemoChain::new()));
        let mut client = DemoClient::new(chain.clone());
        client.watch(&w.watched_scripts());
        let kc = w.keychains()[0].id;
        let a = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
        let spk = w.addr(a).spk.clone();
        chain
            .borrow_mut()
            .incoming(&spk, Amount::from_sat(1_000_000), ScriptType::P2pkh);
        w.apply(client.poll());
        assert_eq!(w.balance(DEFAULT_COMPARTMENT).unconfirmed, 1_000_000);
        chain.borrow_mut().mine(1);
        w.apply(client.poll());
        assert_eq!(w.balance(DEFAULT_COMPARTMENT).confirmed, 1_000_000);
        assert_eq!(w.confirmations(w.history()[0].height), 1);

        let dest =
            Address::from_script(&random_external_spk(ScriptType::P2tr), w.network()).unwrap();
        let mut req = SendRequest {
            compartment: DEFAULT_COMPARTMENT,
            coins: CoinChoice::Auto,
            recipients: vec![Recipient {
                address: dest,
                amount: Some(Amount::from_sat(300_000)),
            }],
            fee_rate: 3.0,
            rbf: true,
            allow_mixing: false,
            policy: Default::default(),
        };
        let d = w.build(&req).unwrap();
        let tx = w
            .sign_draft(
                &d,
                &SoftwareSigner {
                    secrets: &w_secrets,
                },
            )
            .unwrap();
        client.broadcast(&tx, 0).unwrap();
        // Once more: there already, so sent.
        client.broadcast(&tx, 0).unwrap();
        w.apply(client.poll());
        let after_first = w.total_balance().total();
        assert_eq!(after_first, 1_000_000 - 300_000 - d.fee);

        // Fee bump by replacement: spend the same coin again at a higher rate.
        let coin = d.psbt.unsigned_tx.input[0].previous_output;
        req.coins = CoinChoice::Manual(vec![coin]);
        req.fee_rate = 10.0;
        // The coin is spent by the first tx in our view, so the builder refuses it;
        // RBF support in the builder comes with milestone 3.
        assert!(w.build(&req).is_err());
    }

    #[test]
    fn generated_history_is_consistent() {
        let (mut w, _w_secrets) = Wallet::demo(Chain::Mainnet);
        let ours = w.demo_addresses(20);
        let chain = Rc::new(RefCell::new(DemoChain::new()));
        let mut client = DemoClient::new(chain.clone());
        client.watch(&w.watched_scripts());
        let (h, t) = (chain.borrow().height(), chain.borrow().tip_time());
        let g = generate_history(&ours, 20_000, h, t);
        assert_eq!(g.len(), 20_000);
        chain.borrow_mut().inject_history(g);
        let t = Instant::now();
        w.apply(client.poll());
        eprintln!("applied 20k txs in {:?}", t.elapsed());
        assert_eq!(w.history().len(), 20_000);
        let last = w.history().last().unwrap().balance_after;
        let utxo_sum: u64 = w.utxos().map(|u| u.txout.value.to_sat()).sum();
        assert_eq!(last as u64, utxo_sum);
        assert_eq!(w.total_balance().total(), utxo_sum);
        assert!(
            w.history().iter().all(|s| !s.mixed),
            "generator never mixes compartments"
        );
    }

    #[test]
    fn two_wallets_share_the_chain() {
        let chain = Rc::new(RefCell::new(DemoChain::new()));
        let (mut a, a_secrets) = Wallet::demo(Chain::Mainnet);
        let (mut b, _b_secrets) = Wallet::demo(Chain::Mainnet);
        let mut ca = DemoClient::new(chain.clone());
        let mut cb = DemoClient::new(chain.clone());
        ca.watch(&a.watched_scripts());
        cb.watch(&b.watched_scripts());
        let kc = a.keychains()[0].id;
        let ia = a.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
        let spk = a.addr(ia).spk.clone();
        chain
            .borrow_mut()
            .incoming(&spk, Amount::from_sat(500_000), ScriptType::P2wpkh);
        chain.borrow_mut().mine(1);
        a.apply(ca.poll());
        b.apply(cb.poll());
        assert_eq!(a.total_balance().total(), 500_000);
        assert_eq!(b.total_balance().total(), 0);

        // A pays B.
        let kb = b.keychains()[0].id;
        let ib = b.reveal(kb, false, DEFAULT_COMPARTMENT).unwrap();
        let dest = b.addr(ib).address.clone();
        let d = a
            .build(&SendRequest {
                compartment: DEFAULT_COMPARTMENT,
                coins: CoinChoice::Auto,
                recipients: vec![Recipient {
                    address: dest,
                    amount: Some(Amount::from_sat(100_000)),
                }],
                fee_rate: 2.0,
                rbf: true,
                allow_mixing: false,
                policy: Default::default(),
            })
            .unwrap();
        let tx = a
            .sign_draft(
                &d,
                &SoftwareSigner {
                    secrets: &a_secrets,
                },
            )
            .unwrap();
        ca.broadcast(&tx, 0).unwrap();
        a.apply(ca.poll());
        b.apply(cb.poll());
        assert_eq!(b.total_balance().unconfirmed, 100_000);
        assert_eq!(a.total_balance().total(), 400_000 - d.fee);
    }

    #[test]
    fn reopened_wallet_can_spend_on_a_new_chain() {
        // Session 1: receive and confirm, then save.
        let chain = Rc::new(RefCell::new(DemoChain::new()));
        let (mut w, w_secrets) = Wallet::demo(Chain::Mainnet);
        let mut c = DemoClient::new(chain.clone());
        c.watch(&w.watched_scripts());
        let kc = w.keychains()[0].id;
        let id = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
        let spk = w.addr(id).spk.clone();
        chain
            .borrow_mut()
            .incoming(&spk, Amount::from_sat(800_000), ScriptType::P2tr);
        chain.borrow_mut().mine(3);
        w.apply(c.poll());
        let saved = w.snapshot("demo");

        // Session 2: a fresh chain adopts the reopened wallet's history.
        let chain = Rc::new(RefCell::new(DemoChain::new()));
        let (mut w, _) = Wallet::restore(&saved, "demo").unwrap();
        let txs: Vec<_> = w.transactions().map(|(t, h)| (t.clone(), h)).collect();
        chain.borrow_mut().adopt(txs, w.tip());
        let mut c = DemoClient::new(chain.clone());
        c.watch(&w.watched_scripts());
        w.apply(c.poll());
        assert_eq!(w.total_balance().confirmed, 800_000);
        assert!(w.alerts().is_empty(), "{:?}", w.alerts());

        let dest =
            Address::from_script(&random_external_spk(ScriptType::P2wpkh), w.network()).unwrap();
        let d = w
            .build(&SendRequest {
                compartment: DEFAULT_COMPARTMENT,
                coins: CoinChoice::Auto,
                recipients: vec![Recipient {
                    address: dest,
                    amount: Some(Amount::from_sat(100_000)),
                }],
                fee_rate: 3.0,
                rbf: true,
                allow_mixing: false,
                policy: Default::default(),
            })
            .unwrap();
        let tx = w
            .sign_draft(
                &d,
                &SoftwareSigner {
                    secrets: &w_secrets,
                },
            )
            .unwrap();
        c.broadcast(&tx, 0).expect("the new chain knows the coin");
        chain.borrow_mut().mine(1);
        w.apply(c.poll());
        assert_eq!(w.total_balance().confirmed, 700_000 - d.fee);
    }
}
