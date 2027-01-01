//! The block explorer: from a transaction of the wallet along the chain, one
//! transaction at a time.
//!
//! What the wallet has is shown from the wallet. Anything else is asked of
//! one server (`gallium_chain::explore`), and what spent an output only when
//! the user follows it. All that was loaded stays in [`Graph`], which knows
//! nothing of what is shown: [`Explorer::trail`] does.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Weak;
use std::str::FromStr;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use gallium_chain::explore::{self, Looked, Place};
use gallium_chain::net::Target;
use gallium_core::wallet::{Flow, FlowItem, Owner, Wallet};
use slint::{ComponentHandle, Model, ModelRc, SharedString};

use super::{App, field, flow_cards_of, paid_by_us, vm, wallet_of};
use crate::fmt::{self, Unit};
use crate::{ExplorerDialog, Field, FlowCard, models};

/// Longest wait for one lookup.
const LIMIT: Duration = Duration::from_secs(60);
/// The most inputs, and outputs, drawn.
const MAX_CARDS: usize = 100;

/// `FlowCard::step`.
const NO_STEP: i32 = 0;
const STEP: i32 = 1;
const LOOKING: i32 = 2;
const UNSPENT: i32 = 3;

/// The transactions loaded from a server, and which spent what.
#[derive(Default)]
struct Graph {
    nodes: HashMap<Txid, Looked>,
    /// What spent an output; None: nothing, when last asked.
    spent: HashMap<OutPoint, Option<Txid>>,
}

impl Graph {
    fn add(&mut self, l: Looked) -> Txid {
        let txid = l.tx.compute_txid();
        for i in &l.tx.input {
            self.spent.insert(i.previous_output, Some(txid));
        }
        self.nodes.insert(txid, l);
        txid
    }
}

/// A transaction shown, and the coins one came to it and went on by.
struct Stop {
    txid: Txid,
    came: Option<OutPoint>,
    left: Option<OutPoint>,
}

#[derive(Clone)]
enum Want {
    Tx(Txid),
    /// What spent the output, which pays the script.
    Spender(OutPoint, ScriptBuf),
}

type Answer = Result<Option<Looked>, String>;

/// A lookup on its way.
struct Search {
    want: Want,
    /// The coin it follows, if it is not a typed ID.
    via: Option<OutPoint>,
    /// The arrow pressed: of which input (true) or output.
    arrow: Option<(bool, i32)>,
    rx: Receiver<Answer>,
}

/// An open explorer window.
pub(super) struct Explorer {
    pub(super) dialog: ExplorerDialog,
    id: u64,
    /// Its wallet (`Session::key`).
    pub(super) wallet: u64,
    unit: Unit,
    /// The server asked, as `ChainSource::servers` names it: one that was
    /// asked about the first transaction already.
    server: String,
    graph: Graph,
    home: Txid,
    /// Never empty; `at` is the one shown.
    trail: Vec<Stop>,
    at: usize,
    search: Option<Search>,
    /// The wallet's version it shows.
    seen: u64,
}

/// A transaction, from the wallet or (`place`) from a server.
struct Shown<'a> {
    tx: &'a Transaction,
    prevouts: &'a [Option<TxOut>],
    place: Option<Place>,
}

fn find<'a>(w: &'a Wallet, g: &'a Graph, txid: &Txid) -> Option<Shown<'a>> {
    if let Some(t) = w.tx(txid) {
        return Some(Shown {
            tx: &t.tx,
            prevouts: &t.prevouts,
            place: None,
        });
    }
    g.nodes.get(txid).map(|l| Shown {
        tx: &l.tx,
        prevouts: &l.prevouts,
        place: Some(l.place),
    })
}

/// The fee, if every amount it spends is known.
fn fee(s: &Shown) -> Option<u64> {
    let mut paid = 0u64;
    for p in s.prevouts {
        paid = paid.checked_add(p.as_ref()?.value.to_sat())?;
    }
    let out = s.tx.output.iter();
    out.map(|o| o.value.to_sat())
        .try_fold(paid, |left, v| left.checked_sub(v))
}

/// Which of `n` inputs or outputs to draw: all, or the first ones, with
/// those in `keep` before any other.
fn drawn(n: usize, keep: &BTreeSet<usize>) -> Vec<usize> {
    if n <= MAX_CARDS {
        return (0..n).collect();
    }
    let others = (0..n).filter(|i| !keep.contains(i));
    let mut v: Vec<usize> = keep.iter().copied().chain(others).take(MAX_CARDS).collect();
    v.sort_unstable();
    v
}

/// The arrow of an output.
fn onward(w: &Wallet, g: &Graph, coin: &OutPoint, out: &TxOut) -> i32 {
    if out.script_pubkey.is_op_return() {
        NO_STEP
    } else if w.spender(coin).is_some() {
        STEP
    } else if w.utxo(coin).is_some() || g.spent.get(coin) == Some(&None) {
        UNSPENT
    } else {
        STEP
    }
}

/// The cards, and what was left out of them.
fn cards(
    w: &Wallet,
    g: &Graph,
    s: &Shown,
    stop: &Stop,
    unit: Unit,
) -> (Vec<FlowCard>, Vec<FlowCard>, String) {
    let whole = w.flow_of(s.tx, s.prevouts, fee(s));
    let marked = |coin: OutPoint| [stop.came, stop.left].contains(&Some(coin));
    let spends = |i: usize| s.tx.input[i].previous_output;
    let coin = |i: usize| OutPoint::new(stop.txid, i as u32);
    let pick = |items: &[FlowItem], coin: &dyn Fn(usize) -> OutPoint| {
        let is_marked: Vec<usize> = (0..items.len()).filter(|i| marked(coin(*i))).collect();
        let mine = (0..items.len()).filter(|i| matches!(items[*i].owner, Owner::Mine { .. }));
        let keep = is_marked.iter().copied().chain(mine).take(MAX_CARDS);
        drawn(items.len(), &keep.collect())
    };
    let paid = !s.tx.is_coinbase() && paid_by_us(&whole);
    let (ins, outs) = (pick(&whole.inputs, &spends), pick(&whole.outputs, &coin));
    let part = Flow {
        inputs: ins.iter().map(|i| whole.inputs[*i].clone()).collect(),
        outputs: outs.iter().map(|i| whole.outputs[*i].clone()).collect(),
        ..whole
    };
    let (mut a, mut b) = flow_cards_of(w, &part, paid, unit);
    for (c, i) in a.iter_mut().zip(&ins) {
        c.io = *i as i32;
        c.marked = marked(spends(*i));
        c.step = STEP;
        if spends(*i).is_null() {
            c.step = NO_STEP;
            c.tag = "Newly mined coins".into();
            c.amount = "".into();
        }
    }
    for (c, i) in b.iter_mut().zip(&outs) {
        c.io = *i as i32;
        c.marked = marked(coin(*i));
        c.step = onward(w, g, &coin(*i), &s.tx.output[*i]);
        if s.tx.output[*i].script_pubkey.is_op_return() {
            c.icon = "".into();
            c.tag = "Data, no payment (OP_RETURN)".into();
        }
    }
    // The fee's card stays last.
    if let Some(c) = b.last_mut() {
        c.io = -1;
        if s.tx.is_coinbase() {
            // It collects the fees of its block.
            c.amount = "".into();
            c.note = "none".into();
        }
    }
    let (n, m) = (s.tx.input.len(), s.tx.output.len());
    let part = |shown: usize, of: usize, what: &str| {
        (shown < of).then(|| format!("{shown} of {} {what}", fmt::count(of as u64)))
    };
    let left_out: Vec<String> = [part(ins.len(), n, "inputs"), part(outs.len(), m, "outputs")]
        .into_iter()
        .flatten()
        .collect();
    let left_out = if left_out.is_empty() {
        String::new()
    } else {
        format!("Drawn: {}.", left_out.join(" and "))
    };
    (a, b, left_out)
}

fn figures(s: &Shown, unit: Unit) -> Vec<Field> {
    let total = |v: Option<u64>, n: usize| match v {
        Some(v) => format!("{} · {}", fmt::count(n as u64), fmt::amount(v, unit)),
        None => fmt::count(n as u64),
    };
    let out =
        s.tx.output
            .iter()
            .fold(0u64, |a, o| a.saturating_add(o.value.to_sat()));
    let fee = fee(s);
    let vsize = s.tx.vsize();
    vec![
        field(
            "Inputs",
            total(fee.and_then(|f| f.checked_add(out)), s.tx.input.len()),
        ),
        field("Outputs", total(Some(out), s.tx.output.len())),
        field(
            "Network fee",
            match fee {
                Some(f) => format!(
                    "{} · {:.1} sat/vB",
                    fmt::sats(f),
                    f as f64 / vsize.max(1) as f64
                ),
                None if s.tx.is_coinbase() => "none".into(),
                None => "not known".into(),
            },
        ),
        field("Size", format!("{} vB", fmt::count(vsize as u64))),
    ]
}

/// What can change while it is shown.
fn fill_top(d: &ExplorerDialog, w: &Wallet, txid: &Txid, s: &Shown, unit: Unit) {
    let block = |h: u32| format!("Block {}", fmt::count(h as u64));
    let (heading, about, (status, state)) = match (s.place, w.summary(txid)) {
        (None, Some(sum)) => {
            let mut about = format!("{} UTC  ·  {}", fmt::date(sum.time), w.name);
            if let Some(h) = sum.height {
                about = format!("{}  ·  {about}", block(h));
            }
            (
                models::tell(w, sum, unit).happened,
                about,
                models::status(w, sum),
            )
        }
        (place, _) => {
            let heading = if s.tx.is_coinbase() {
                "Newly mined bitcoin"
            } else {
                "A transaction outside your wallet"
            };
            let (about, status) = match place.unwrap_or(Place::Unknown) {
                Place::Unknown => (
                    "The server does not say which block it is in".to_string(),
                    (String::new(), 0),
                ),
                Place::Mempool => ("Not in a block yet".to_string(), models::confirmed(0)),
                Place::Block { height, time } => (
                    if time == 0 {
                        block(height)
                    } else {
                        format!("{}  ·  {} UTC", block(height), fmt::date(time))
                    },
                    models::confirmed(w.confirmations(Some(height)).max(1)),
                ),
            };
            (heading.to_string(), about, status)
        }
    };
    d.set_heading(heading.into());
    d.set_about(about.into());
    let counted = s.place.is_some()
        || w.summary(txid)
            .is_some_and(|t| t.replaced_by.is_none() && !t.conflicted && t.height.is_some());
    let status = if counted && state != 0 {
        format!("{status} confirmations")
    } else {
        status
    };
    d.set_status(status.into());
    d.set_state(state);
}

/// An error in one line, whatever a server put into it.
fn tidy(e: &str) -> String {
    e.chars().filter(|c| !c.is_control()).take(200).collect()
}

impl Explorer {
    fn say(&self, text: impl Into<SharedString>, problem: bool) {
        self.dialog.set_message(text.into());
        self.dialog.set_problem(problem);
    }

    /// Draws the transaction the trail is at.
    fn show(&mut self, w: &Wallet) {
        self.search = None;
        let stop = &self.trail[self.at];
        let Some(s) = find(w, &self.graph, &stop.txid) else {
            // It was the wallet's, and the wallet dropped it since.
            self.say("The wallet no longer has this transaction.", true);
            return;
        };
        let d = &self.dialog;
        let id = stop.txid.to_string();
        d.set_window_title(format!("Explorer: {}", fmt::short(&id)).into());
        d.set_txid(id.into());
        fill_top(d, w, &stop.txid, &s, self.unit);
        d.set_sums(vm(figures(&s, self.unit)));
        let (ins, outs, left_out) = cards(w, &self.graph, &s, stop, self.unit);
        // The connection last used comes into view.
        let row = |cards: &[FlowCard], back: bool| {
            let coin = stop.left.or(stop.came)?;
            let at = |c: &FlowCard| {
                let i = usize::try_from(c.io).ok()?;
                Some(if back {
                    s.tx.input[i].previous_output
                } else {
                    OutPoint::new(stop.txid, i as u32)
                })
            };
            cards.iter().position(|c| at(c) == Some(coin))
        };
        let (from, to) = (row(&ins, true), row(&outs, false));
        d.set_inputs(vm(ins));
        d.set_outputs(vm(outs));
        d.set_left_out(left_out.into());
        d.set_can_back(self.at > 0);
        d.set_can_forward(self.at + 1 < self.trail.len());
        d.set_can_home(stop.txid != self.home);
        d.invoke_reveal(from.is_some(), from.or(to).map_or(-1, |i| i as i32));
        let about = if s.place.is_none() {
            "From your wallet.".to_string()
        } else {
            format!(
                "From {}, which sees what you look at here. What it says of blocks is not checked.",
                self.server
            )
        };
        self.say(about, false);
        self.seen = w.version();
    }

    /// On to `txid`, which is there to be shown.
    fn arrive(&mut self, w: &Wallet, txid: Txid, via: Option<OutPoint>) {
        let now = &mut self.trail[self.at];
        if now.txid != txid {
            now.left = via;
            self.trail.truncate(self.at + 1);
            self.trail.push(Stop {
                txid,
                came: via,
                left: None,
            });
            self.at += 1;
        }
        self.show(w);
    }

    /// The arrow pressed, of an input (`back`) or output.
    fn set_step(&self, (back, io): (bool, i32), step: i32) {
        let cards: ModelRc<FlowCard> = if back {
            self.dialog.get_inputs()
        } else {
            self.dialog.get_outputs()
        };
        if let Some(row) = cards.iter().position(|c| c.io == io)
            && let Some(mut c) = cards.row_data(row)
        {
            c.step = step;
            cards.set_row_data(row, c);
        }
    }

    /// Gives up the lookup on its way, if there is one.
    fn stop_search(&mut self) {
        if let Some(arrow) = self.search.take().and_then(|s| s.arrow) {
            self.set_step(arrow, STEP);
        }
    }
}

/// The lookup, on a thread of its own.
fn ask(target: Target, want: Want) -> Receiver<Answer> {
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("explore".into())
        .spawn(move || {
            let _ = tx.send(match want {
                Want::Tx(txid) => explore::transaction(&target, &txid, LIMIT).map(Some),
                Want::Spender(coin, spk) => explore::spender(&target, &coin, &spk, LIMIT),
            });
        })
        .expect("spawn lookup");
    rx
}

impl App {
    /// The explorer, from a transaction of the wallet in front on.
    pub(super) fn open_explorer(&mut self, txid: &str) {
        let (Ok(txid), Some(session)) = (Txid::from_str(txid), self.session()) else {
            return;
        };
        let (key, unit) = (session.key, self.unit.get());
        let w = session.wallet.borrow();
        let Some(t) = w.tx(&txid) else { return };
        let server = if w.demo {
            "the demo chain".to_string()
        } else {
            let names = session.client.servers(&t.tx);
            names.into_iter().next().unwrap_or_default()
        };
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = ExplorerDialog::new().expect("dialog");
        escape_hides!(d);
        d.window().set_size(slint::LogicalSize::new(1080.0, 700.0));
        d.on_back(with_app!(self.me, |a| a.explorer_move(id, -1)));
        d.on_forward(with_app!(self.me, |a| a.explorer_move(id, 1)));
        d.on_home(with_app!(self.me, |a| a.explorer_home(id)));
        d.on_search(with_app!(self.me, |a, text: SharedString| a
            .explorer_search(id, text.as_str())));
        d.on_step(with_app!(self.me, |a, back: bool, io: i32| a
            .explorer_step(id, back, io)));
        d.on_copy_txid(with_app!(self.me, |a| a.explorer_copy(id)));
        d.on_copy(with_app!(self.me, |a, text: SharedString| a.copy(text.as_str())));
        d.on_find_address(with_app!(self.me, |a, addr: i32| a.find_address(key, addr)));
        d.on_show_address(with_app!(self.me, |a, addr: i32| a.show_flow_address(key, addr)));
        let _ = d.show();
        let mut e = Explorer {
            dialog: d,
            id,
            wallet: key,
            unit,
            server,
            graph: Graph::default(),
            home: txid,
            trail: vec![Stop {
                txid,
                came: None,
                left: None,
            }],
            at: 0,
            search: None,
            seen: 0,
        };
        e.show(&w);
        drop(w);
        self.explorers.push(e);
    }

    /// Runs `f` with the explorer `id` and its wallet.
    fn explorer<T>(&mut self, id: u64, f: impl FnOnce(&mut Explorer, &Wallet) -> T) -> Option<T> {
        let e = self.explorers.iter_mut().find(|e| e.id == id)?;
        let s = wallet_of(&self.sessions, e.wallet)?;
        Some(f(e, &s.wallet.borrow()))
    }

    fn explorer_move(&mut self, id: u64, by: isize) {
        self.explorer(id, |e, w| {
            if let Some(at) = e.at.checked_add_signed(by).filter(|i| *i < e.trail.len()) {
                e.at = at;
                e.show(w);
            }
        });
    }

    fn explorer_home(&mut self, id: u64) {
        self.explorer(id, |e, w| e.arrive(w, e.home, None));
    }

    fn explorer_copy(&mut self, id: u64) {
        if let Some(txid) = self.explorer(id, |e, _| e.trail[e.at].txid) {
            self.copy(&txid.to_string());
        }
    }

    fn explorer_search(&mut self, id: u64, text: &str) {
        let Ok(txid) = Txid::from_str(text.trim()) else {
            self.explorer(id, |e, _| {
                e.say(
                    "That is not a transaction ID: it has 64 characters, 0 to 9 and a to f.",
                    true,
                );
            });
            return;
        };
        self.explorer_go(id, Want::Tx(txid), None, None);
    }

    /// An arrow: to the transaction an input's coin came from, or the one
    /// that spent an output.
    fn explorer_step(&mut self, id: u64, back: bool, io: i32) {
        let Ok(i) = usize::try_from(io) else { return };
        let next = self.explorer(id, |e, w| {
            let txid = e.trail[e.at].txid;
            let tx = find(w, &e.graph, &txid)?.tx;
            if back {
                let coin = tx.input.get(i)?.previous_output;
                return Some((Want::Tx(coin.txid), coin));
            }
            let coin = OutPoint::new(txid, u32::try_from(i).ok()?);
            let known = w
                .spender(&coin)
                .or_else(|| e.graph.spent.get(&coin).copied().flatten());
            if let Some(next) = known {
                return Some((Want::Tx(next), coin));
            }
            if w.utxo(&coin).is_some() {
                // A coin of the wallet, which would know.
                e.stop_search();
                e.say("This coin is in your wallet, not spent yet.", false);
                return None;
            }
            let spk = tx.output.get(i)?.script_pubkey.clone();
            Some((Want::Spender(coin, spk), coin))
        });
        if let Some((want, coin)) = next.flatten() {
            self.explorer_go(id, want, Some(coin), Some((back, io)));
        }
    }

    /// Shows what is wanted if it is there, or asks for it. `via`: the coin
    /// followed, `arrow`: of which input (true) or output.
    fn explorer_go(
        &mut self,
        id: u64,
        want: Want,
        via: Option<OutPoint>,
        arrow: Option<(bool, i32)>,
    ) {
        let there = self.explorer(id, |e, w| {
            e.stop_search();
            if let Want::Tx(t) = &want
                && find(w, &e.graph, t).is_some()
            {
                e.arrive(w, *t, via);
                return None;
            }
            Some((e.server.clone(), w.demo, w.chain))
        });
        let Some((server, demo, chain)) = there.flatten() else {
            return;
        };
        let rx = if demo {
            let c = self.chain.borrow();
            let (tx, rx) = channel();
            let _ = tx.send(match &want {
                Want::Tx(t) => c.transaction(t).map(Some),
                Want::Spender(coin, _) => c.spender(coin),
            });
            rx
        } else {
            // The servers in Settings may have changed since.
            let target = self.server_targets(chain).map(|mut t| {
                let named = |t: &Target| format!("{}:{}", t.host, t.port) == server;
                let i = t.iter().position(named).unwrap_or(0);
                t.swap_remove(i)
            });
            match target {
                Ok(t) => {
                    let name = format!("{}:{}", t.host, t.port);
                    self.explorer(id, |e, _| e.server = name);
                    ask(t, want.clone())
                }
                Err(why) => {
                    self.explorer(id, |e, _| e.say(format!("Cannot look it up: {why}."), true));
                    return;
                }
            }
        };
        self.explorer(id, |e, _| {
            if let Some(arrow) = arrow {
                e.set_step(arrow, LOOKING);
            }
            e.say(format!("Asking {}…", e.server), false);
            e.search = Some(Search {
                want,
                via,
                arrow,
                rx,
            });
        });
    }

    /// Takes the answers that came, and what the wallet learned.
    pub(super) fn tick_explorers(&mut self) {
        self.explorers.retain(|e| e.dialog.window().is_visible());
        for e in &mut self.explorers {
            let Some(s) = wallet_of(&self.sessions, e.wallet) else {
                continue;
            };
            let w = s.wallet.borrow();
            let answer = match e.search.as_ref().map(|s| s.rx.try_recv()) {
                Some(Ok(a)) => Some(a),
                Some(Err(TryRecvError::Disconnected)) => Some(Err("the lookup stopped".into())),
                Some(Err(TryRecvError::Empty)) | None => None,
            };
            if let Some(a) = answer {
                e.answered(&w, a);
            } else if e.seen != w.version() {
                e.seen = w.version();
                let txid = e.trail[e.at].txid;
                if let Some(s) = find(&w, &e.graph, &txid) {
                    fill_top(&e.dialog, &w, &txid, &s, e.unit);
                }
            }
        }
    }
}

impl Explorer {
    fn answered(&mut self, w: &Wallet, a: Answer) {
        let Some(Search {
            want, via, arrow, ..
        }) = self.search.take()
        else {
            return;
        };
        match a {
            Ok(Some(l)) => {
                let txid = self.graph.add(l);
                self.arrive(w, txid, via);
            }
            Ok(None) => {
                if let Want::Spender(coin, _) = want {
                    self.graph.spent.insert(coin, None);
                }
                if let Some(arrow) = arrow {
                    self.set_step(arrow, UNSPENT);
                }
                self.say(
                    format!("Not spent yet, as far as {} knows.", self.server),
                    false,
                );
            }
            Err(why) => {
                if let Some(arrow) = arrow {
                    self.set_step(arrow, STEP);
                }
                self.say(format!("Could not look it up: {}.", tidy(&why)), true);
            }
        }
    }
}

#[cfg(feature = "screenshot")]
impl App {
    /// The explorer, from a payment.
    pub fn shot_explorer(&mut self) {
        let txid = {
            let w = self.sessions[0].wallet.borrow();
            let mut h = w.history().iter().rev();
            h.find(|s| s.kind == gallium_core::wallet::TxKind::Outgoing)
                .map(|s| s.txid.to_string())
        };
        if let Some(t) = txid {
            self.open_explorer(&t);
        }
    }

    pub fn shot_explorer_step(&mut self, back: bool, io: i32) {
        if let Some(id) = self.explorers.last().map(|e| e.id) {
            self.explorer_step(id, back, io);
            self.tick_explorers();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A large transaction is drawn in part: what matters is in it.
    #[test]
    fn drawn_in_part() {
        let none = BTreeSet::new();
        assert_eq!(drawn(3, &none), [0, 1, 2]);
        assert_eq!(drawn(MAX_CARDS, &none).len(), MAX_CARDS);
        let v = drawn(5000, &BTreeSet::from([7, 4321]));
        assert_eq!(v.len(), MAX_CARDS);
        assert!(v.is_sorted());
        assert!(v.contains(&7) && v.contains(&4321) && v.contains(&0));
        let all: BTreeSet<usize> = (0..5000).collect();
        assert_eq!(drawn(5000, &all).len(), MAX_CARDS);
    }

    #[test]
    fn errors_in_one_line() {
        assert_eq!(tidy("no\n\u{1b}[31mway"), "no[31mway");
        assert_eq!(tidy(&"x".repeat(5000)).len(), 200);
    }
}
