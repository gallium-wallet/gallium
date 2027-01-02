//! The block explorer: from a transaction of the wallet along the chain, as a
//! tree that grows by every transaction gone to.
//!
//! What the wallet has is shown from the wallet. Anything else is asked of
//! one server (`gallium_chain::explore`), and what spent an output only when
//! the user follows it. All that was loaded stays in [`Graph`], which knows
//! nothing of what is drawn: that is [`Explorer::drawn`].

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::{Rc, Weak};
use std::str::FromStr;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use bitcoin::{Address, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use gallium_chain::explore::{self, Listed, Looked, Place, Reply};
use gallium_chain::net::Target;
use gallium_core::events::TxStatus;
use gallium_core::wallet::{Flow, FlowItem, Owner, Wallet, WalletTx};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use super::intel::Intel;
use super::{App, field, flow_cards_of, paid_by_us, vm, wallet_of};
use crate::fmt::{self, Unit};
use crate::{AddrTx, ExplorerDialog, Field, FlowCard, TxLink, TxNode, models};

/// Longest wait for one lookup. A server that reads a busy address's history
/// does not stop when nobody waits for it any more: asked again, it would
/// begin again.
const LIMIT: Duration = Duration::from_secs(600);
/// From when on it is said how long it has been.
const LONG: u64 = 5;
/// The most lookups on their way for one window.
const MAX_SEARCHES: usize = 4;
/// How many inputs, and outputs, are drawn at first, by how many more when
/// asked for, and the most.
const FIRST_CARDS: usize = 8;
const MORE_CARDS: usize = 20;
const MAX_CARDS: usize = 100;

// The tree's measures, unzoomed (px): a transaction's width and what is above
// its flow, and the gaps between transactions. Those of the flow are
// `FlowView`'s.
const WIDTH: f32 = 1008.0;
const HEAD: f32 = 52.0;
const COLUMN: f32 = WIDTH + 160.0;
const GAP: f32 = 40.0;
const CARD_GAP: f32 = 8.0;
/// The most transactions listed of an address.
const MAX_LISTED: usize = 500;

/// `FlowCard::step`.
const NO_STEP: i32 = 0;
const STEP: i32 = 1;
const LOOKING: i32 = 2;
const UNSPENT: i32 = 3;
const MORE: i32 = 4;
/// `FlowCard::io` of the card for those not drawn.
const REST: i32 = -2;

/// The transactions loaded from a server, and which spent what.
#[derive(Default)]
struct Graph {
    nodes: HashMap<Txid, Looked>,
    /// What spent an output; None: nothing, when last asked.
    spent: HashMap<OutPoint, Option<Txid>>,
}

impl Graph {
    /// What spent an output, as far as known here or to the wallet.
    fn spender(&self, w: &Wallet, coin: &OutPoint) -> Option<Txid> {
        w.spender(coin)
            .or_else(|| self.spent.get(coin).copied().flatten())
    }

    fn add(&mut self, l: Looked) -> Txid {
        let txid = l.tx.compute_txid();
        for i in &l.tx.input {
            self.spent.insert(i.previous_output, Some(txid));
        }
        self.nodes.insert(txid, l);
        txid
    }
}

/// A transaction of the tree: its place, and which of its inputs and outputs
/// are drawn (in order).
struct Drawn {
    txid: Txid,
    column: i32,
    y: f32,
    height: f32,
    card: f32,
    ins: Vec<usize>,
    outs: Vec<usize>,
    /// Whether a card for the others is below them.
    more: (bool, bool),
    /// Hidden along with this one, whose arrow was pressed (or itself).
    hidden: Option<usize>,
}

impl Drawn {
    fn visible(&self) -> bool {
        self.hidden.is_none()
    }

    fn x(&self) -> f32 {
        self.column as f32 * COLUMN
    }

    /// The middle of the card of an input (`back`) or output, if it is drawn.
    fn middle(&self, back: bool, io: usize) -> Option<f32> {
        let row = (if back { &self.ins } else { &self.outs })
            .iter()
            .position(|i| *i == io)?;
        // The fee is below the outputs.
        let ins = self.ins.len() + usize::from(self.more.0);
        let outs = self.outs.len() + usize::from(self.more.1) + 1;
        let n = if back { ins } else { outs };
        let top = (ins.max(outs) - n) as f32 / 2.0;
        Some(self.y + HEAD + (top + row as f32) * (self.card + CARD_GAP) + self.card / 2.0)
    }
}

/// The places (y, height) in a column.
fn taken(drawn: &[Drawn], column: i32) -> Vec<(f32, f32)> {
    let there = drawn.iter().filter(|d| d.visible() && d.column == column);
    there.map(|d| (d.y, d.height)).collect()
}

/// Where in its column a transaction fits closest to `want`, as nothing
/// drawn moves for it. `taken`: (y, height) of those there.
fn free_place(taken: &[(f32, f32)], want: f32, height: f32) -> f32 {
    let fits = |y: f32| {
        let apart = |(at, h): &(f32, f32)| y >= at + h + GAP - 0.5 || y + height + GAP - 0.5 <= *at;
        taken.iter().all(apart)
    };
    let beside = taken
        .iter()
        .flat_map(|(at, h)| [at + h + GAP, at - GAP - height]);
    [want]
        .into_iter()
        .chain(beside)
        .filter(|y| fits(*y))
        .min_by(|a, b| (a - want).abs().total_cmp(&(b - want).abs()))
        .unwrap_or(want)
}

/// The way one came to a transaction: from which one drawn, by its input
/// (`back`) or output `io`, and the coin.
#[derive(Clone, Copy)]
struct Via {
    from: usize,
    back: bool,
    io: usize,
    coin: OutPoint,
}

#[derive(Clone, PartialEq)]
enum Want {
    Tx(Txid),
    /// The transactions of an address.
    Address(Address),
    /// What spent the output, which pays the script.
    Spender(OutPoint, ScriptBuf),
}

/// What a lookup found.
pub(super) enum Found {
    Tx(Looked),
    /// The output is not spent.
    Unspent,
    /// Newest first.
    Address(Vec<Listed>),
    /// The server would read all the address ever did: the user is asked.
    Heavy,
}

pub(super) type Answer = Result<Found, String>;

/// A lookup on its way.
struct Search {
    want: Want,
    /// The server may read all an address ever did.
    leave: bool,
    /// The arrow it follows, if it is not a typed ID.
    via: Option<Via>,
    /// The view goes to what it finds: until the user goes elsewhere.
    follow: bool,
    /// The view was emptied since: what it finds is kept, not drawn.
    dropped: bool,
    since: Instant,
    /// The seconds last told.
    told: u64,
    rx: Receiver<Answer>,
}

/// What is said while a lookup is on its way.
fn waiting(want: &Want, leave: bool, server: &str, secs: u64) -> String {
    match want {
        _ if secs < LONG => format!("Asking {server}…"),
        Want::Spender(..) if leave => format!(
            "Waiting for {server} ({secs} s). To find what spent this coin it reads all that its \
             address ever did: minutes, for a busy one, and it may answer nothing else until then."
        ),
        Want::Address(_) if leave => format!(
            "Waiting for {server} ({secs} s). It reads all that the address ever did: minutes, for \
             a busy one, and it may answer nothing else until then."
        ),
        _ => format!("Waiting for {server} ({secs} s). It may be busy."),
    }
}

/// Asked before a server reads all an address ever did.
fn may_take_long(want: &Want, server: &str) -> String {
    let why = match want {
        Want::Spender(..) => "To find what spent this coin",
        _ => "To list what the address did",
    };
    format!(
        "{why}, {server} has to go through everything that address ever did. For a busy address \
         some servers need minutes, and answer nothing else meanwhile, your wallet included. Ask \
         it all the same?"
    )
}

/// An open explorer window.
pub(super) struct Explorer {
    pub(super) dialog: ExplorerDialog,
    id: u64,
    /// Its wallet (`Session::key`).
    pub(super) wallet: u64,
    unit: Unit,
    intel: Rc<Intel>,
    /// The server asked, as `ChainSource::servers` names it: one that was
    /// asked about the first transaction already.
    server: String,
    graph: Graph,
    /// The first is where it started. Same rows in `rows`.
    drawn: Vec<Drawn>,
    rows: Rc<VecModel<TxNode>>,
    /// Those picked, of `drawn`, empty only if that is; `at` is the one the
    /// top of the window is about.
    trail: Vec<usize>,
    at: usize,
    /// The transactions of the address looked up, as listed beside the tree.
    listed: Vec<Listed>,
    list: Rc<VecModel<AddrTx>>,
    searches: Vec<Search>,
    /// What the user is asked about (see [`may_take_long`]).
    question: Option<(Want, Option<Via>)>,
    /// The user said not to be asked again.
    leave: bool,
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

/// Which `most` of `n` inputs or outputs to draw: all, or the first ones, with
/// those in `keep` before any other.
fn part_of(n: usize, keep: &BTreeSet<usize>, most: usize) -> Vec<usize> {
    // A card for a single one left out would take its place.
    if n <= most + 1 {
        return (0..n).collect();
    }
    let others = (0..n).filter(|i| !keep.contains(i));
    let mut v: Vec<usize> = keep.iter().copied().chain(others).take(most).collect();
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

/// The wallet's own among them.
fn mine(items: &[FlowItem]) -> impl Iterator<Item = usize> {
    let is_mine = |i: &usize| matches!(items[*i].owner, Owner::Mine { .. });
    (0..items.len()).filter(is_mine)
}

/// The items drawn, and one for all others, if any.
fn with_rest(items: &[FlowItem], drawn: &[usize]) -> Vec<FlowItem> {
    let mut v: Vec<FlowItem> = drawn.iter().map(|i| items[*i].clone()).collect();
    if drawn.len() < items.len() {
        let shown: BTreeSet<usize> = drawn.iter().copied().collect();
        let others = (0..items.len()).filter(|i| !shown.contains(i));
        v.push(FlowItem {
            address: None,
            amount: others
                .map(|i| items[i].amount)
                .try_fold(0u64, |a, v| a.checked_add(v?)),
            owner: Owner::External,
            label: String::new(),
        });
    }
    v
}

/// The cards of a transaction of the tree; `linked`: whether a coin connects
/// it to another one.
fn cards(
    w: &Wallet,
    g: &Graph,
    s: &Shown,
    d: &Drawn,
    linked: &dyn Fn(&OutPoint) -> bool,
    unit: Unit,
    intel: &Intel,
) -> (Vec<FlowCard>, Vec<FlowCard>) {
    let whole = w.flow_of(s.tx, s.prevouts, fee(s));
    let paid = !s.tx.is_coinbase() && paid_by_us(&whole);
    let part = Flow {
        inputs: with_rest(&whole.inputs, &d.ins),
        outputs: with_rest(&whole.outputs, &d.outs),
        ..whole
    };
    let (mut a, mut b) = flow_cards_of(w, &part, paid, unit, intel);
    for (c, i) in a.iter_mut().zip(&d.ins) {
        let coin = s.tx.input[*i].previous_output;
        c.io = *i as i32;
        c.marked = linked(&coin);
        c.step = STEP;
        if coin.is_null() {
            c.step = NO_STEP;
            c.tag = "Newly mined coins".into();
            c.amount = "".into();
        }
    }
    for (c, i) in b.iter_mut().zip(&d.outs) {
        let coin = OutPoint::new(d.txid, *i as u32);
        c.io = *i as i32;
        c.marked = linked(&coin);
        c.step = onward(w, g, &coin, &s.tx.output[*i]);
        if s.tx.output[*i].script_pubkey.is_op_return() {
            c.icon = "".into();
            c.tag = "Data, no payment (OP_RETURN)".into();
        }
    }
    let rest = |cards: &mut [FlowCard], shown: usize, of: usize, what: &str| {
        if shown < of
            && let Some(c) = cards.get_mut(shown)
        {
            c.io = REST;
            c.icon = "".into();
            c.tag = format!("{} more {what}", fmt::count((of - shown) as u64)).into();
            c.step = if shown < MAX_CARDS { MORE } else { NO_STEP };
        }
    };
    rest(&mut a, d.ins.len(), s.tx.input.len(), "inputs");
    rest(&mut b, d.outs.len(), s.tx.output.len(), "outputs");
    // The fee's card stays last.
    if let Some(c) = b.last_mut() {
        c.io = -1;
        if s.tx.is_coinbase() {
            // It collects the fees of its block.
            c.amount = "".into();
            c.note = "none".into();
        }
    }
    (a, b)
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

/// A transaction's row in the tree, without its place and flow: heading,
/// block and date, and status, which can change while it is drawn.
fn about(w: &Wallet, txid: &Txid, s: &Shown, unit: Unit) -> TxNode {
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
    let counted = s.place.is_some()
        || w.summary(txid)
            .is_some_and(|t| t.replaced_by.is_none() && !t.conflicted && t.height.is_some());
    let status = if counted && state != 0 {
        format!("{status} confirmations")
    } else {
        status
    };
    TxNode {
        id: fmt::short(&txid.to_string()).into(),
        heading: heading.into(),
        about: about.into(),
        status: status.into(),
        state,
        ..Default::default()
    }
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

    fn current(&self) -> Option<usize> {
        self.trail.get(self.at).copied()
    }

    /// Nothing drawn, and nothing looked up to be drawn. What is loaded stays.
    fn reset(&mut self) {
        self.ask_user(None);
        self.forget_listed();
        self.drawn.clear();
        self.rows.set_vec(Vec::new());
        self.trail.clear();
        self.at = 0;
        for s in &mut self.searches {
            (s.via, s.follow, s.dropped) = (None, false, true);
        }
        let d = &self.dialog;
        d.set_links(ModelRc::default());
        for set in [
            ExplorerDialog::set_left,
            ExplorerDialog::set_right,
            ExplorerDialog::set_top,
            ExplorerDialog::set_bottom,
        ] {
            set(d, 0.0);
        }
        d.set_can_back(false);
        d.set_can_forward(false);
        d.set_can_home(false);
        d.set_txid("".into());
        d.set_window_title("Explorer".into());
        d.set_heading("Nothing here yet".into());
        d.set_about("Search for a transaction ID or an address.".into());
        d.set_status("".into());
        self.say("", false);
    }

    /// No address's transactions beside the tree.
    fn forget_listed(&mut self) {
        self.listed.clear();
        self.list.set_vec(Vec::new());
        self.dialog.set_found("".into());
    }

    /// Lists the transactions of an address beside the tree.
    fn list_address(&mut self, address: &Address, all: Vec<Listed>) {
        let address = address.to_string();
        let n = fmt::count(all.len() as u64);
        let d = &self.dialog;
        d.set_found_note(
            if all.len() > MAX_LISTED {
                format!("{n} transactions, the newest {MAX_LISTED} of them:")
            } else {
                format!("{n} transactions, newest first:")
            }
            .into(),
        );
        d.set_found_marks(vm(self.intel.marks(Some(&address))));
        d.set_found(fmt::shown(address).into());
        d.set_folded(false);
        self.listed = all;
        self.listed.truncate(MAX_LISTED);
        self.list.set_vec(Vec::new());
        self.tell_listed();
        self.say("Add the transactions you want to see.", false);
    }

    /// Which of those listed are drawn.
    fn tell_listed(&self) {
        let drawn: BTreeSet<Txid> = {
            let visible = self.drawn.iter().filter(|d| d.visible());
            visible.map(|d| d.txid).collect()
        };
        for (i, l) in self.listed.iter().enumerate() {
            let row = AddrTx {
                id: fmt::short(&l.txid.to_string()).into(),
                place: match l.height {
                    Some(h) => format!("Block {}", fmt::count(h as u64)),
                    None => "Not in a block yet".into(),
                }
                .into(),
                drawn: drawn.contains(&l.txid),
            };
            match self.list.row_data(i) {
                None => self.list.push(row),
                Some(old) if old != row => self.list.set_row_data(i, row),
                Some(_) => {}
            }
        }
    }

    /// Whether a coin is drawn on both its ends: where it came from, and
    /// where it went.
    fn links(&self, w: &Wallet) -> Vec<(OutPoint, TxLink)> {
        let visible = || self.drawn.iter().filter(|d| d.visible());
        let at: HashMap<Txid, &Drawn> = visible().map(|d| (d.txid, d)).collect();
        let mut v = Vec::new();
        for to in visible() {
            let Some(s) = find(w, &self.graph, &to.txid) else {
                continue;
            };
            for i in &to.ins {
                let coin = s.tx.input[*i].previous_output;
                let Some(from) = at.get(&coin.txid) else {
                    continue;
                };
                if let (Some(y0), Some(y1)) =
                    (from.middle(false, coin.vout as usize), to.middle(true, *i))
                {
                    let (x0, x1) = (from.x() + WIDTH, to.x());
                    v.push((coin, TxLink { x0, y0, x1, y1 }));
                }
            }
        }
        v
    }

    /// Draws the cards of `which`, and all connections.
    fn draw(&mut self, w: &Wallet, which: &BTreeSet<usize>) {
        // Their heights first, which depend on what is drawn of them.
        let links: BTreeSet<OutPoint> = self.links(w).into_iter().map(|(c, _)| c).collect();
        for i in which {
            let d = &self.drawn[*i];
            // One of the wallet's that it dropped since stays as it was.
            let Some(s) = find(w, &self.graph, &d.txid) else {
                continue;
            };
            let linked = |c: &OutPoint| links.contains(c);
            let (ins, outs) = cards(w, &self.graph, &s, d, &linked, self.unit, &self.intel);
            let row = TxNode {
                x: d.x(),
                y: d.y,
                w: WIDTH,
                h: d.height,
                hidden: !d.visible(),
                inputs: vm(ins),
                outputs: vm(outs),
                ..about(w, &d.txid, &s, self.unit)
            };
            if *i < self.rows.row_count() {
                self.rows.set_row_data(*i, row);
            } else {
                self.rows.push(row);
            }
        }
        let links = self.links(w).into_iter().map(|(_, l)| l).collect();
        self.dialog.set_links(vm::<TxLink>(links));
        let edge = |f: &dyn Fn(&Drawn) -> f32, pick: fn(f32, f32) -> f32| {
            let visible = self.drawn.iter().filter(|d| d.visible());
            visible.map(f).reduce(pick).unwrap_or(0.0)
        };
        self.dialog.set_left(edge(&|d| d.x(), f32::min));
        self.dialog.set_right(edge(&|d| d.x() + WIDTH, f32::max));
        self.dialog.set_top(edge(&|d| d.y, f32::min));
        self.dialog.set_bottom(edge(&|d| d.y + d.height, f32::max));
        for s in &self.searches {
            if let Some(via) = &s.via {
                self.set_step(via, LOOKING);
            }
        }
        self.tell_listed();
    }

    /// The wallet is about to lose some of its transactions: those drawn stay.
    fn keep(&mut self, w: &Wallet) {
        for d in &self.drawn {
            if let Some(t) = w.tx(&d.txid) {
                let place = match t.status {
                    TxStatus::Mempool => Place::Mempool,
                    TxStatus::Confirmed { height, time } => Place::Block { height, time },
                };
                self.graph.add(Looked {
                    tx: t.tx.clone(),
                    prevouts: t.prevouts.clone(),
                    place,
                });
            }
        }
    }

    /// Draws everything anew: whose the addresses are has changed.
    fn redraw(&mut self, w: &Wallet) {
        for i in 0..self.drawn.len() {
            if self.drawn[i].visible() {
                self.grow(w, i);
            }
        }
    }

    /// Sets the heights that go with what is drawn of `i`.
    fn measure(&mut self, w: &Wallet, i: usize) {
        let d = &self.drawn[i];
        let Some(s) = find(w, &self.graph, &d.txid) else {
            return;
        };
        let more = (
            d.ins.len() < s.tx.input.len(),
            d.outs.len() < s.tx.output.len(),
        );
        let (_, outs) = cards(w, &self.graph, &s, d, &|_| false, self.unit, &self.intel);
        // As FlowView has it.
        let lines = outs.last().map_or(1, |c| c.rows.max(1));
        let d = &mut self.drawn[i];
        d.card = 34.0 + lines as f32 * 19.0;
        d.more = more;
        let ins = d.ins.len() + usize::from(more.0);
        let outs = d.outs.len() + usize::from(more.1) + 1;
        d.height = HEAD + ins.max(outs) as f32 * (d.card + CARD_GAP);
    }

    /// Those connected to `i`, and itself.
    fn around(&self, w: &Wallet, i: usize) -> BTreeSet<usize> {
        let here = self.drawn[i].txid;
        let spends = |txid: &Txid, of: &Txid| {
            find(w, &self.graph, txid)
                .is_some_and(|s| s.tx.input.iter().any(|i| i.previous_output.txid == *of))
        };
        let near = |d: &Drawn| d.txid == here || spends(&d.txid, &here) || spends(&here, &d.txid);
        (0..self.drawn.len())
            .filter(|i| self.drawn[*i].visible() && near(&self.drawn[*i]))
            .collect()
    }

    /// More of `i` is drawn: what is below it in its column makes room.
    fn grow(&mut self, w: &Wallet, i: usize) {
        self.measure(w, i);
        let mut changed = self.around(w, i);
        let (column, mut y) = (self.drawn[i].column, self.drawn[i].y);
        let mut below: Vec<usize> = (0..self.drawn.len())
            .filter(|o| {
                let d = &self.drawn[*o];
                d.visible() && d.column == column && d.y >= y
            })
            .collect();
        below.sort_by(|a, b| self.drawn[*a].y.total_cmp(&self.drawn[*b].y));
        for o in below {
            let d = &mut self.drawn[o];
            if d.y < y {
                d.y = y;
                changed.insert(o);
            }
            y = d.y + d.height + GAP;
        }
        self.draw(w, &changed);
    }

    /// Draws an input or output of `i` that was left out.
    fn uncover(&mut self, w: &Wallet, i: usize, back: bool, io: usize) {
        let d = &mut self.drawn[i];
        let shown = if back { &mut d.ins } else { &mut d.outs };
        if let Err(at) = shown.binary_search(&io) {
            shown.insert(at, io);
            self.grow(w, i);
        }
    }

    /// Draws more of the inputs (`back`) or outputs of `i`.
    fn more(&mut self, w: &Wallet, i: usize, back: bool) {
        let d = &self.drawn[i];
        let Some(s) = find(w, &self.graph, &d.txid) else {
            return;
        };
        let (shown, n) = if back {
            (&d.ins, s.tx.input.len())
        } else {
            (&d.outs, s.tx.output.len())
        };
        let most = (shown.len() + MORE_CARDS).min(MAX_CARDS.max(shown.len()));
        let v = part_of(n, &shown.iter().copied().collect(), most);
        let d = &mut self.drawn[i];
        *(if back { &mut d.ins } else { &mut d.outs }) = v;
        self.grow(w, i);
    }

    /// Adds a transaction to the tree, beside the one it was followed from,
    /// or else one it is connected to, or else below all.
    fn add(&mut self, w: &Wallet, txid: Txid, via: Option<Via>) -> Option<usize> {
        let s = find(w, &self.graph, &txid)?;
        let flow = w.flow_of(s.tx, s.prevouts, None);
        // The ends of its coins at others drawn: (which, the other's input?,
        // the other's, its own).
        let mut ends: Vec<(usize, bool, usize, usize)> = Vec::new();
        for (o, d) in self.drawn.iter().enumerate().filter(|(_, d)| d.visible()) {
            for (i, input) in s.tx.input.iter().enumerate() {
                let coin = input.previous_output;
                if coin.txid == d.txid {
                    ends.push((o, false, coin.vout as usize, i));
                }
            }
            if let Some(other) = find(w, &self.graph, &d.txid) {
                for (i, input) in other.tx.input.iter().enumerate() {
                    let coin = input.previous_output;
                    if coin.txid == txid && (coin.vout as usize) < s.tx.output.len() {
                        ends.push((o, true, i, coin.vout as usize));
                    }
                }
            }
        }
        // The one followed first.
        let followed = |e: &(usize, bool, usize, usize)| {
            via.is_some_and(|v| (v.from, v.back, v.io) == (e.0, e.1, e.2))
        };
        ends.sort_by_key(|e| !followed(e));
        let pick = |items: &[FlowItem], back: bool| {
            let linked = ends.iter().filter(|e| e.1 != back).map(|e| e.3);
            let mut keep = BTreeSet::new();
            for i in linked.chain(mine(items)) {
                if keep.len() == FIRST_CARDS {
                    break;
                }
                keep.insert(i);
            }
            part_of(items.len(), &keep, FIRST_CARDS)
        };
        let mut new = Drawn {
            txid,
            column: 0,
            y: 0.0,
            height: 0.0,
            card: 0.0,
            ins: pick(&flow.inputs, true),
            outs: pick(&flow.outputs, false),
            more: (false, false),
            hidden: None,
        };
        // Beside the other one, its card level with the other's.
        let beside = ends.iter().find_map(|(o, back, theirs, own)| {
            let level = self.drawn[*o].middle(*back, *theirs)?;
            Some((*o, *back, level, *own))
        });
        if let Some((o, back, ..)) = beside {
            new.column = self.drawn[o].column + if back { -1 } else { 1 };
        }
        let i = self.drawn.len();
        self.drawn.push(new);
        self.measure(w, i);
        let (new, others) = self.drawn.split_last_mut()?;
        let want = match beside {
            Some((_, back, level, own)) => level - new.middle(!back, own).unwrap_or(0.0),
            None => {
                let ends = others
                    .iter()
                    .filter(|d| d.visible())
                    .map(|d| d.y + d.height + GAP);
                ends.reduce(f32::max).unwrap_or(0.0)
            }
        };
        new.y = free_place(&taken(others, new.column), want, new.height);
        self.draw(w, &self.around(w, i));
        Some(i)
    }

    /// Hides `i`, and what is connected to `from` only by way of it. It all
    /// stays loaded.
    fn hide(&mut self, w: &Wallet, i: usize, from: usize) {
        let links = self.links(w);
        let place = |txid: &Txid| self.drawn.iter().position(|d| d.txid == *txid);
        let ends: Vec<(usize, usize)> = links
            .iter()
            .filter_map(|(coin, _)| {
                let to = self.graph.spender(w, coin)?;
                Some((place(&coin.txid)?, place(&to)?))
            })
            .collect();
        // All one gets to from `at`, without going over `but`.
        let reach = |at: usize, but: Option<usize>| {
            let mut seen = BTreeSet::from([at]);
            let mut todo = vec![at];
            while let Some(at) = todo.pop() {
                for (a, b) in &ends {
                    for (here, there) in [(a, b), (b, a)] {
                        if *here == at && Some(*there) != but && seen.insert(*there) {
                            todo.push(*there);
                        }
                    }
                }
            }
            seen
        };
        let stays = reach(from, Some(i));
        let mut gone: BTreeSet<usize> = reach(i, None).difference(&stays).copied().collect();
        let mut changed = gone.clone();
        for g in &gone {
            changed.extend(self.around(w, *g));
        }
        for g in &gone {
            self.drawn[*g].hidden = Some(i);
        }
        self.draw(w, &changed);
        if self.current().is_some_and(|i| gone.contains(&i)) {
            self.pick(w, from, None);
        }
        gone.remove(&i);
        let what = match gone.len() {
            0 => "Hidden".to_string(),
            1 => "Hidden, with the one behind it".to_string(),
            n => format!("Hidden, with the {n} behind it"),
        };
        self.say(format!("{what}: the same arrow shows it again."), false);
    }

    /// Shows `i` again, and what was hidden along with it: where it was, if
    /// nothing else is there now.
    fn unhide(&mut self, w: &Wallet, i: usize) {
        let mut changed = BTreeSet::new();
        for o in 0..self.drawn.len() {
            let d = &self.drawn[o];
            if d.hidden.is_some() && (o == i || d.hidden == Some(i)) {
                let y = free_place(&taken(&self.drawn, d.column), d.y, d.height);
                let d = &mut self.drawn[o];
                (d.y, d.hidden) = (y, None);
                changed.insert(o);
            }
        }
        for o in changed.clone() {
            changed.extend(self.around(w, o));
        }
        self.draw(w, &changed);
    }

    /// Brings the top of the window to the transaction picked, and the view
    /// too if it is to be seen whole (`go`: by way of which of its cards).
    fn show(&mut self, w: &Wallet, go: Option<Option<(bool, usize)>>) {
        for s in &mut self.searches {
            s.follow = false;
        }
        let Some(i) = self.current() else { return };
        if !self.drawn[i].visible() {
            self.unhide(w, i);
        }
        let d = &self.dialog;
        d.set_current(i as i32);
        d.set_can_back(self.at > 0);
        d.set_can_forward(self.at + 1 < self.trail.len());
        d.set_can_home(i != 0);
        let here = &self.drawn[i];
        if let (Some(card), Some(row)) = (go, self.rows.row_data(i)) {
            let y = card.and_then(|(back, io)| here.middle(back, io));
            // Of one too tall to be seen whole, its beginning.
            let y = y.unwrap_or(here.y + (here.height / 2.0).min(300.0));
            d.invoke_reveal(row, y, self.drawn.len() > 1);
        }
        let id = here.txid.to_string();
        d.set_window_title(format!("Explorer: {}", fmt::short(&id)).into());
        d.set_txid(id.into());
        let Some(s) = find(w, &self.graph, &here.txid) else {
            // It was the wallet's, and the wallet dropped it since.
            self.say("The wallet no longer has this transaction.", true);
            return;
        };
        d.set_sums(vm(figures(&s, self.unit)));
        let from = if s.place.is_none() {
            "From your wallet.".to_string()
        } else {
            format!(
                "From {}, which sees what you look at here. What it says of blocks is not checked.",
                self.server
            )
        };
        self.say(from, false);
        self.refresh(w);
    }

    /// What can change while it is drawn.
    fn refresh(&mut self, w: &Wallet) {
        for (i, d) in self.drawn.iter().enumerate() {
            let (Some(s), Some(row)) = (find(w, &self.graph, &d.txid), self.rows.row_data(i))
            else {
                continue;
            };
            let now = about(w, &d.txid, &s, self.unit);
            if (&now.heading, &now.about, &now.status, now.state)
                != (&row.heading, &row.about, &row.status, row.state)
            {
                self.rows.set_row_data(
                    i,
                    TxNode {
                        heading: now.heading,
                        about: now.about,
                        status: now.status,
                        state: now.state,
                        ..row
                    },
                );
            }
        }
        if let Some(row) = self.current().and_then(|i| self.rows.row_data(i)) {
            self.dialog.set_heading(row.heading);
            self.dialog.set_about(row.about);
            self.dialog.set_status(row.status);
            self.dialog.set_state(row.state);
        }
        self.seen = w.version();
    }

    /// Picks `i`; `go`: see [`Self::show`].
    fn pick(&mut self, w: &Wallet, i: usize, go: Option<Option<(bool, usize)>>) {
        if self.current() != Some(i) {
            self.trail.truncate(self.at + 1);
            self.trail.push(i);
            self.at = self.trail.len() - 1;
        }
        self.show(w, go);
    }

    /// Draws `txid`, which is there to be drawn, and goes to it (`go`).
    fn arrive(&mut self, w: &Wallet, txid: Txid, via: Option<Via>, go: bool) {
        // Its own end of the coin followed.
        let own = via.and_then(|v| {
            if v.back {
                return Some((false, v.coin.vout as usize));
            }
            let s = find(w, &self.graph, &txid)?;
            let spends = |i: &bitcoin::TxIn| i.previous_output == v.coin;
            Some((true, s.tx.input.iter().position(spends)?))
        });
        let there = self.drawn.iter().position(|d| d.txid == txid);
        let i = match there {
            Some(i) => {
                if !self.drawn[i].visible() {
                    self.unhide(w, i);
                }
                if let Some((back, io)) = own {
                    self.uncover(w, i, back, io);
                }
                Some(i)
            }
            None => self.add(w, txid, via),
        };
        if let Some(i) = i.filter(|_| go) {
            self.pick(w, i, Some(own));
        }
    }

    /// The arrow followed.
    fn set_step(&self, via: &Via, step: i32) {
        let Some(row) = self.rows.row_data(via.from) else {
            return;
        };
        let cards = if via.back { row.inputs } else { row.outputs };
        if let Some(at) = cards.iter().position(|c| c.io == via.io as i32)
            && let Some(mut c) = cards.row_data(at)
        {
            c.step = step;
            cards.set_row_data(at, c);
        }
    }
}

fn spent(by: Option<Looked>) -> Found {
    by.map_or(Found::Unspent, Found::Tx)
}

fn found<T>(r: Reply<T>, as_found: impl FnOnce(T) -> Found) -> Found {
    match r {
        Reply::Found(t) => as_found(t),
        Reply::Heavy => Found::Heavy,
    }
}

/// The transactions of an address of the wallet, which knows them all.
fn own_history(w: &Wallet, a: &Address) -> Option<Vec<Listed>> {
    let spk = a.script_pubkey();
    w.addr_by_spk(&spk)?;
    let here = |o: &TxOut| o.script_pubkey == spk;
    let has = |t: &WalletTx| t.tx.output.iter().any(here) || t.prevouts.iter().flatten().any(here);
    let mut all: Vec<Listed> = w
        .history()
        .iter()
        .filter(|s| w.tx(&s.txid).is_some_and(has))
        .map(|s| Listed {
            txid: s.txid,
            height: s.height,
        })
        .collect();
    all.sort_by_key(|l| std::cmp::Reverse(l.height.unwrap_or(u32::MAX)));
    Some(all)
}

/// The lookup, on a thread of its own.
fn ask(target: Target, want: Want, leave: bool) -> Receiver<Answer> {
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("explore".into())
        .spawn(move || {
            let _ = tx.send(match want {
                Want::Tx(txid) => explore::transaction(&target, &txid, LIMIT).map(Found::Tx),
                Want::Spender(coin, spk) => {
                    explore::spender(&target, &coin, &spk, leave, LIMIT).map(|r| found(r, spent))
                }
                Want::Address(a) => explore::history(&target, &a.script_pubkey(), leave, LIMIT)
                    .map(|r| found(r, Found::Address)),
            });
        })
        .expect("spawn lookup");
    rx
}

impl App {
    /// The explorer for the wallet in front, with nothing in it yet.
    pub(super) fn open_empty_explorer(&mut self) {
        if let Some(key) = self.session().map(|s| s.key) {
            self.open_explorer(key, None);
        }
    }

    /// The explorer, from a transaction of the wallet `key` on, or (None)
    /// with nothing in it yet.
    pub(super) fn open_explorer(&mut self, key: u64, txid: Option<Txid>) {
        let Some(session) = wallet_of(&self.sessions, key) else {
            return;
        };
        let unit = self.unit.get();
        let w = session.wallet.borrow();
        let from = match txid {
            Some(t) => match w.tx(&t) {
                Some(t) => Some(t),
                None => return,
            },
            None => None,
        };
        let server = if w.demo {
            "the demo chain".to_string()
        } else {
            // None: the first in Settings, when something is asked.
            let names = from.map(|t| session.client.servers(&t.tx));
            names.into_iter().flatten().next().unwrap_or_default()
        };
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = ExplorerDialog::new().expect("dialog");
        escape_hides!(d);
        d.window().set_size(slint::LogicalSize::new(1280.0, 800.0));
        d.on_back(with_app!(self.me, |a| a.explorer_move(id, -1)));
        d.on_forward(with_app!(self.me, |a| a.explorer_move(id, 1)));
        d.on_home(with_app!(self.me, |a| a.explorer_home(id)));
        d.on_search(with_app!(self.me, |a, text: SharedString| a
            .explorer_search(id, text.as_str())));
        d.on_step(with_app!(self.me, |a, at: i32, back: bool, io: i32| a
            .explorer_step(id, at, back, io)));
        d.on_picked(with_app!(self.me, |a, at: i32| {
            a.explorer(id, |e, w| {
                if let Some(at) = usize::try_from(at).ok().filter(|i| *i < e.drawn.len()) {
                    e.pick(w, at, None);
                }
            });
        }));
        d.on_hit(with_app!(self.me, |a, x: f32, y: f32| {
            a.explorer(id, |e, w| {
                let in_it = |d: &Drawn| {
                    d.visible()
                        && (d.x()..d.x() + WIDTH).contains(&x)
                        && (d.y..d.y + d.height).contains(&y)
                };
                if let Some(i) = e.drawn.iter().position(in_it) {
                    e.pick(w, i, None);
                }
            });
        }));
        d.on_answer(with_app!(self.me, |a, yes: bool, always: bool| a
            .explorer_answer(id, yes, always)));
        d.on_reset(with_app!(self.me, |a| {
            a.explorer(id, |e, _| e.reset());
        }));
        d.on_found_add(with_app!(self.me, |a, i: i32| {
            let of = |e: &mut Explorer, _: &Wallet| e.listed.get(i as usize).map(|l| l.txid);
            if let Some(txid) = a.explorer(id, of).flatten() {
                a.explorer_go(id, Want::Tx(txid), None);
            }
        }));
        d.on_found_close(with_app!(self.me, |a| {
            a.explorer(id, |e, _| e.forget_listed());
        }));
        d.on_watch(with_app!(self.me, |a, text: SharedString| a
            .ask_to_watch(key, text.as_str())));
        d.on_copy_txid(with_app!(self.me, |a| a.explorer_copy(id)));
        d.on_copy(with_app!(self.me, |a, text: SharedString| a.copy(text.as_str())));
        d.on_find_address(with_app!(self.me, |a, addr: i32| a.find_address(key, addr)));
        d.on_show_address(with_app!(self.me, |a, addr: i32| a.show_flow_address(key, addr)));
        // Nothing moves by itself in a test or a picture.
        #[cfg(any(test, feature = "screenshot"))]
        d.set_glide_time(0);
        let rows = Rc::new(VecModel::default());
        d.set_nodes(rows.clone().into());
        let list = Rc::new(VecModel::default());
        d.set_found_txs(list.clone().into());
        let mut e = Explorer {
            dialog: d,
            id,
            wallet: key,
            unit,
            intel: self.intel.clone(),
            server,
            graph: Graph::default(),
            drawn: Vec::new(),
            rows,
            trail: Vec::new(),
            at: 0,
            listed: Vec::new(),
            list,
            searches: Vec::new(),
            question: None,
            leave: false,
            seen: 0,
        };
        match txid {
            Some(txid) => {
                e.add(&w, txid, None);
                e.trail.push(0);
                e.show(&w, Some(None));
            }
            None => {
                e.seen = w.version();
                e.reset();
            }
        }
        let _ = e.dialog.show();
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
                e.show(w, Some(None));
            }
        });
    }

    fn explorer_home(&mut self, id: u64) {
        self.explorer(id, |e, w| {
            if !e.drawn.is_empty() {
                e.pick(w, 0, Some(None));
            }
        });
    }

    fn explorer_copy(&mut self, id: u64) {
        let txid = self.explorer(id, |e, _| Some(e.drawn[e.current()?].txid));
        if let Some(txid) = txid.flatten() {
            self.copy(&txid.to_string());
        }
    }

    fn explorer_search(&mut self, id: u64, text: &str) {
        let text = text.trim();
        if let Ok(txid) = Txid::from_str(text) {
            return self.explorer_go(id, Want::Tx(txid), None);
        }
        let want = self.explorer(id, |e, w| {
            let address = Address::from_str(text).ok();
            let Some(a) = address.and_then(|a| a.require_network(w.network()).ok()) else {
                let what = format!(
                    "That is neither a transaction ID (64 characters, 0 to 9 and a to f) nor a {} address.",
                    w.chain.name()
                );
                e.say(what, true);
                return None;
            };
            Some(Want::Address(a))
        });
        if let Some(want) = want.flatten() {
            self.explorer_go(id, want, None);
        }
    }

    /// An arrow of the transaction `at`: to the one an input's coin came from,
    /// or the one that spent an output, or to more of them.
    fn explorer_step(&mut self, id: u64, at: i32, back: bool, io: i32) {
        let Ok(from) = usize::try_from(at) else {
            return;
        };
        let next = self.explorer(id, |e, w| {
            let txid = e.drawn.get(from)?.txid;
            if io == REST {
                e.more(w, from, back);
                return None;
            }
            let i = usize::try_from(io).ok()?;
            let via = |coin| Via {
                from,
                back,
                io: i,
                coin,
            };
            let tx = find(w, &e.graph, &txid)?.tx;
            let coin = if back {
                tx.input.get(i)?.previous_output
            } else {
                OutPoint::new(txid, u32::try_from(i).ok()?)
            };
            // Connected to one that is drawn: that is hidden.
            if e.links(w).iter().any(|(c, _)| *c == coin) {
                let other = if back {
                    coin.txid
                } else {
                    e.graph.spender(w, &coin)?
                };
                let other = e.drawn.iter().position(|d| d.txid == other)?;
                e.hide(w, other, from);
                return None;
            }
            if back {
                return Some((Want::Tx(coin.txid), via(coin)));
            }
            if let Some(next) = e.graph.spender(w, &coin) {
                return Some((Want::Tx(next), via(coin)));
            }
            if w.utxo(&coin).is_some() {
                // A coin of the wallet, which would know.
                e.say("This coin is in your wallet, not spent yet.", false);
                return None;
            }
            let spk = tx.output.get(i)?.script_pubkey.clone();
            Some((Want::Spender(coin, spk), via(coin)))
        });
        if let Some((want, via)) = next.flatten() {
            self.explorer_go(id, want, Some(via));
        }
    }

    /// Goes to what is wanted if it is there, or asks for it. `via`: the
    /// arrow followed.
    fn explorer_go(&mut self, id: u64, want: Want, via: Option<Via>) {
        let there = self.explorer(id, |e, w| {
            e.ask_user(None);
            if let Want::Tx(t) = &want
                && find(w, &e.graph, t).is_some()
            {
                e.arrive(w, *t, via, true);
                return None;
            }
            if let Want::Address(a) = &want
                && let Some(all) = own_history(w, a)
            {
                return Some(Err((a.clone(), all)));
            }
            let same = e.searches.iter().position(|s| s.want == want);
            if same.is_none() && e.searches.len() >= MAX_SEARCHES {
                e.say(
                    format!("{MAX_SEARCHES} lookups are on their way: wait for one of them."),
                    true,
                );
                return None;
            }
            for (i, s) in e.searches.iter_mut().enumerate() {
                s.follow = same == Some(i);
                s.dropped &= !s.follow;
            }
            if let Some(i) = same {
                // Asking again would only make a slow server slower.
                let secs = e.searches[i].since.elapsed().as_secs();
                e.say(waiting(&want, e.searches[i].leave, &e.server, secs), false);
                return None;
            }
            // The servers read all of the wallet's own addresses anyway.
            let leave = e.leave
                || match &want {
                    Want::Tx(_) => false,
                    Want::Spender(_, spk) => w.addr_by_spk(spk).is_some(),
                    Want::Address(a) => w.addr_by_spk(&a.script_pubkey()).is_some(),
                };
            Some(Ok((e.server.clone(), w.demo, w.chain, leave)))
        });
        let (server, demo, chain, leave) = match there.flatten() {
            Some(Ok(ask)) => ask,
            Some(Err((a, all))) => return self.explorer_listed(id, &a, all),
            None => return,
        };
        let rx = if demo {
            let c = self.chain.borrow();
            let (tx, rx) = channel();
            let _ = tx.send(match &want {
                Want::Tx(t) => c.transaction(t).map(Found::Tx),
                Want::Spender(coin, _) => c.spender(coin).map(spent),
                Want::Address(a) => c.history(&a.script_pubkey()).map(Found::Address),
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
                    ask(t, want.clone(), leave)
                }
                Err(why) => {
                    self.explorer(id, |e, _| e.say(format!("Cannot look it up: {why}."), true));
                    return;
                }
            }
        };
        self.explorer(id, |e, _| {
            if let Some(via) = &via {
                e.set_step(via, LOOKING);
            }
            e.say(waiting(&want, leave, &e.server, 0), false);
            e.searches.push(Search {
                want,
                leave,
                via,
                follow: true,
                dropped: false,
                since: Instant::now(),
                told: 0,
                rx,
            });
        });
    }

    /// The user's answer to [`may_take_long`].
    fn explorer_answer(&mut self, id: u64, yes: bool, always: bool) {
        let go = self.explorer(id, |e, _| {
            let (want, via) = e.question.clone()?;
            e.ask_user(None);
            if !yes {
                e.say("Not asked.", false);
                return None;
            }
            // For this question alone, unless it is for all.
            let before = e.leave;
            e.leave = true;
            Some((want, via, before || always))
        });
        if let Some((want, via, leave)) = go.flatten() {
            self.explorer_go(id, want, via);
            self.explorer(id, |e, _| e.leave = leave);
        }
    }

    /// An address's transactions: the only one is gone to, of several the
    /// user picks.
    fn explorer_listed(&mut self, id: u64, address: &Address, all: Vec<Listed>) {
        match all[..] {
            [] => {
                self.explorer(id, |e, _| {
                    e.say("There are no transactions with this address.", false)
                });
            }
            [one] => self.explorer_go(id, Want::Tx(one.txid), None),
            _ => {
                self.explorer(id, |e, _| e.list_address(address, all));
            }
        }
    }

    /// See [`Explorer::keep`].
    pub(super) fn explorers_keep(&mut self, key: u64) {
        for e in self.explorers.iter_mut().filter(|e| e.wallet == key) {
            if let Some(s) = wallet_of(&self.sessions, key) {
                e.keep(&s.wallet.borrow());
            }
        }
    }

    /// The wallet `key` has more addresses, or fewer.
    pub(super) fn redraw_explorers(&mut self, key: u64) {
        for e in self.explorers.iter_mut().filter(|e| e.wallet == key) {
            if let Some(s) = wallet_of(&self.sessions, key) {
                e.redraw(&s.wallet.borrow());
            }
        }
    }

    /// Takes the answers that came, and what the wallet learned.
    pub(super) fn tick_explorers(&mut self) {
        self.explorers.retain(|e| e.dialog.window().is_visible());
        let mut listed = Vec::new();
        for e in &mut self.explorers {
            let Some(s) = wallet_of(&self.sessions, e.wallet) else {
                continue;
            };
            let w = s.wallet.borrow();
            let mut i = 0;
            while let Some(s) = e.searches.get_mut(i) {
                let answer = match s.rx.try_recv() {
                    Ok(a) => a,
                    Err(TryRecvError::Disconnected) => Err("the lookup stopped".into()),
                    Err(TryRecvError::Empty) => {
                        let secs = s.since.elapsed().as_secs();
                        if s.follow && secs >= LONG && secs != s.told {
                            s.told = secs;
                            let text = waiting(&s.want, s.leave, &e.server, secs);
                            e.say(text, false);
                        }
                        i += 1;
                        continue;
                    }
                };
                let s = e.searches.remove(i);
                match (&s.want, answer) {
                    // Of one that was gone away from, nothing is shown.
                    (Want::Address(a), Ok(Found::Address(all))) => {
                        if s.follow {
                            listed.push((e.id, a.clone(), all));
                        }
                    }
                    (_, answer) => e.answered(&w, s, answer),
                }
            }
            if e.seen != w.version() {
                e.refresh(&w);
            }
        }
        for (id, address, all) in listed {
            self.explorer_listed(id, &address, all);
        }
    }
}

impl Explorer {
    /// Shows the question whether the server may take long for it, or takes
    /// it away.
    fn ask_user(&mut self, about: Option<(Want, Option<Via>)>) {
        let text = about.as_ref().map(|(w, _)| may_take_long(w, &self.server));
        self.dialog.set_question(text.unwrap_or_default().into());
        self.question = about;
    }

    fn answered(&mut self, w: &Wallet, s: Search, a: Answer) {
        let Search {
            want,
            via,
            follow,
            dropped,
            ..
        } = s;
        match a {
            Ok(Found::Tx(l)) => {
                let txid = self.graph.add(l);
                if let Some(via) = &via {
                    self.set_step(via, STEP);
                }
                // What it was to be connected to may be hidden by now.
                if !dropped && (follow || via.is_none_or(|v| self.drawn[v.from].visible())) {
                    self.arrive(w, txid, via, follow);
                }
            }
            Ok(Found::Heavy) => {
                if let Some(via) = &via {
                    self.set_step(via, STEP);
                }
                if follow && !dropped {
                    self.say("", false);
                    self.ask_user(Some((want, via)));
                }
            }
            Ok(Found::Unspent | Found::Address(_)) => {
                if let Want::Spender(coin, _) = want {
                    self.graph.spent.insert(coin, None);
                }
                if let Some(via) = &via {
                    self.set_step(via, UNSPENT);
                }
                if follow {
                    self.say(
                        format!("Not spent yet, as far as {} knows.", self.server),
                        false,
                    );
                }
            }
            Err(why) => {
                if let Some(via) = &via {
                    self.set_step(via, STEP);
                }
                if !dropped {
                    self.say(format!("Could not look it up: {}.", tidy(&why)), true);
                }
            }
        }
    }
}

#[cfg(test)]
impl App {
    /// The lookups the first explorer has on their way.
    pub(super) fn explorer_lookups(&self) -> usize {
        self.explorers[0].searches.len()
    }

    /// As if the first explorer waited for what spent an output of the one
    /// picked; the answer goes into what is returned.
    pub(super) fn explorer_waits(&mut self, io: usize) -> std::sync::mpsc::Sender<Answer> {
        let e = &mut self.explorers[0];
        let from = e.current().expect("one picked");
        let coin = OutPoint::new(e.drawn[from].txid, io as u32);
        let (tx, rx) = channel();
        let via = Via {
            from,
            back: false,
            io,
            coin,
        };
        e.set_step(&via, LOOKING);
        e.searches.push(Search {
            want: Want::Spender(
                coin,
                e.graph.nodes[&coin.txid].tx.output[io]
                    .script_pubkey
                    .clone(),
            ),
            leave: false,
            via: Some(via),
            follow: true,
            dropped: false,
            since: Instant::now(),
            told: 0,
            rx,
        });
        tx
    }

    /// As if a server had told the first explorer about it.
    pub(super) fn explorer_knows(&mut self, tx: Transaction) {
        let prevouts = vec![None; tx.input.len()];
        self.explorers[0].graph.add(Looked {
            tx,
            prevouts,
            place: Place::Mempool,
        });
    }
}

#[cfg(feature = "screenshot")]
impl App {
    /// The explorer, from a payment.
    pub fn shot_explorer(&mut self) {
        let txid = {
            let w = self.sessions[0].wallet.borrow();
            let sent = |s: &&gallium_core::wallet::TxSummary| {
                s.kind == gallium_core::wallet::TxKind::Outgoing
            };
            // One that has something to branch into.
            let branches = |s: &&gallium_core::wallet::TxSummary| {
                w.tx(&s.txid)
                    .is_some_and(|t| (2..=3).contains(&t.tx.input.len()))
            };
            let all = || w.history().iter().rev().filter(sent);
            all()
                .find(branches)
                .or_else(|| all().next())
                .map(|s| s.txid)
        };
        if txid.is_some() {
            self.open_explorer(self.sessions[0].key, txid);
        }
    }

    /// The whole tree, from where it started on in every direction.
    pub fn shot_explorer_all(&mut self) {
        let Some(id) = self.explorers.last().map(|e| e.id) else {
            return;
        };
        for (back, io) in [(true, 1), (true, 2), (false, 0), (false, 1), (false, 2)] {
            self.explorer_home(id);
            self.shot_explorer_step(back, io);
        }
        self.explorer_home(id);
        if let Some(e) = self.explorers.last() {
            e.dialog.invoke_fit();
        }
    }

    /// The address most of the wallet's payments are to, looked up.
    pub fn shot_explorer_address(&mut self) {
        let text = {
            let w = self.sessions[0].wallet.borrow();
            let most = w.addresses().iter().max_by_key(|a| a.tx_count);
            most.map(|a| a.address.to_string())
        };
        if let (Some(e), Some(text)) = (self.explorers.last(), text) {
            let id = e.id;
            self.explorer_search(id, &text);
            if let Some(e) = self.explorers.last() {
                e.dialog.set_txid("".into());
            }
        }
    }

    /// Another explorer, with made-up lists that know some of its addresses.
    pub fn shot_explorer_known(&mut self) {
        let others: Vec<String> = {
            let Some(e) = self.explorers.last() else {
                return;
            };
            let w = self.sessions[0].wallet.borrow();
            let drawn = e.drawn.iter().filter_map(|d| find(&w, &e.graph, &d.txid));
            drawn
                .flat_map(|s| s.tx.output.iter())
                .filter(|o| w.addr_by_spk(&o.script_pubkey).is_none())
                .filter_map(|o| Address::from_script(&o.script_pubkey, w.network()).ok())
                .map(|a| a.to_string())
                .collect()
        };
        let pick = |n: usize, name| {
            let some: BTreeSet<&str> = others.iter().take(n).map(String::as_str).collect();
            some.into_iter().map(|a| (a, name, "")).collect::<Vec<_>>()
        };
        let dir = std::env::temp_dir().join(format!("gallium-lists-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a folder");
        for (file, title, color, warn, rows) in [
            (
                "a.db",
                "Exchanges",
                "blue",
                "0",
                pick(usize::MAX, "Example Exchange"),
            ),
            ("b.db", "Scams", "red", "1", pick(1, "reported by users")),
        ] {
            let info = [("title", title), ("color", color), ("warn", warn)];
            gallium_intel::make(&dir.join(file), &info, &rows).expect("a list");
        }
        let before = self.intel.clone();
        self.use_lists(&dir, &[]);
        self.shot_explorer();
        self.shot_explorer_step(true, 0);
        if let Some(id) = self.explorers.last().map(|e| e.id) {
            self.explorer_home(id);
        }
        self.intel = before;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whether to empty it.
    pub fn shot_explorer_ask(&mut self) {
        if let Some(e) = self.explorers.last() {
            e.dialog.set_asking(true);
        }
    }

    /// An address of someone else, to be watched.
    pub fn shot_watch_address(&mut self) {
        let Some(e) = self.explorers.last() else {
            return;
        };
        let key = e.wallet;
        let nodes: Vec<TxNode> = e.rows.iter().collect();
        let mut cards = nodes
            .iter()
            .flat_map(|n| n.outputs.iter().collect::<Vec<_>>());
        if let Some(c) = cards.find(|c| c.addr < 0 && !c.qr_text.is_empty()) {
            self.ask_to_watch(key, c.qr_text.as_str());
        }
    }

    /// An arrow of the one picked.
    pub fn shot_explorer_step(&mut self, back: bool, io: i32) {
        if let Some((id, at)) = self
            .explorers
            .last()
            .and_then(|e| Some((e.id, e.current()?)))
        {
            self.explorer_step(id, at as i32, back, io);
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
        assert_eq!(part_of(3, &none, 8), [0, 1, 2]);
        assert_eq!(part_of(9, &none, 8).len(), 9, "no card for one more");
        assert_eq!(part_of(10, &none, 8).len(), 8);
        let v = part_of(5000, &BTreeSet::from([7, 4321]), 8);
        assert_eq!(v, [0, 1, 2, 3, 4, 5, 7, 4321]);
        let all: BTreeSet<usize> = (0..5000).collect();
        assert_eq!(part_of(5000, &all, MAX_CARDS).len(), MAX_CARDS);
    }

    /// A transaction takes the free place nearest to its connection, never
    /// over another.
    #[test]
    fn places_never_overlap() {
        assert_eq!(free_place(&[], 12.0, 100.0), 12.0);
        let mut taken: Vec<(f32, f32)> = Vec::new();
        for (i, want) in [0.0, 10.0, -10.0, 500.0, 90.0, 250.0, 0.0, 0.0]
            .into_iter()
            .enumerate()
        {
            let height = 100.0 + 70.0 * (i % 3) as f32;
            let y = free_place(&taken, want, height);
            for (at, h) in &taken {
                assert!(y >= at + h + GAP - 1.0 || y + height + GAP - 1.0 <= *at);
            }
            taken.push((y, height));
        }
        // Just beside it, on the nearer side.
        assert_eq!(free_place(&[(0.0, 100.0)], 90.0, 50.0), 140.0);
        assert_eq!(free_place(&[(0.0, 100.0)], -20.0, 50.0), -90.0);
    }

    #[test]
    fn errors_in_one_line() {
        assert_eq!(tidy("no\n\u{1b}[31mway"), "no[31mway");
        assert_eq!(tidy(&"x".repeat(5000)).len(), 200);
    }
}
