//! Lazy list models for the big tables. They keep only an index list and
//! build a row when Slint asks for it, so a 200k-transaction history costs
//! nothing until it is scrolled into view.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use bitcoin::OutPoint;
use gallium_core::builder::SendPolicy;
use gallium_core::types::CompartmentId;
use gallium_core::wallet::{AddrId, TxKind, TxSummary, Utxo, Wallet};
use slint::{Model, ModelNotify, ModelTracker, SharedString};

use crate::fmt::{self, Unit};
use crate::{AddrRow, CoinRow, HistoryRow};

pub type Shared<T> = Rc<RefCell<T>>;

fn comp_style(w: &Wallet, c: CompartmentId) -> (SharedString, slint::Color) {
    match w.compartment(c) {
        Some(c) => (c.name.as_str().into(), fmt::rgb(c.color)),
        None => ("?".into(), slint::Color::from_rgb_u8(128, 128, 128)),
    }
}

// ------------------------------------------------------------------ history

pub struct HistoryModel {
    wallet: Shared<Wallet>,
    unit: Rc<Cell<Unit>>,
    /// Indices into `wallet.history()`, newest first.
    rows: RefCell<Vec<usize>>,
    /// One compartment only: its change and balance, for every transaction
    /// of `wallet.history()`.
    shares: RefCell<Option<Vec<(i64, i64)>>>,
    show_balance: Cell<bool>,
    whole: Cell<bool>,
    watched: Cell<bool>,
    notify: ModelNotify,
}

impl HistoryModel {
    pub fn new(wallet: Shared<Wallet>, unit: Rc<Cell<Unit>>) -> Rc<Self> {
        Rc::new(HistoryModel {
            wallet,
            unit,
            rows: RefCell::default(),
            shares: RefCell::default(),
            show_balance: Cell::new(true),
            whole: Cell::new(true),
            watched: Cell::default(),
            notify: ModelNotify::default(),
        })
    }

    pub fn refresh(&self, filter: Option<CompartmentId>, kind: HistoryKind, search: &str) {
        let w = self.wallet.borrow();
        let q = search.trim().to_lowercase();
        let h = w.history();
        *self.rows.borrow_mut() = (0..h.len())
            .rev()
            .filter(|&i| {
                let s = &h[i];
                if !kind.has(s) || filter.is_some_and(|c| !s.compartments.contains(&c)) {
                    return false;
                }
                q.is_empty()
                    || s.label.to_lowercase().contains(&q)
                    || s.txid.to_string().contains(&q)
                    || s.counterparty
                        .as_deref()
                        .is_some_and(|c| c.to_lowercase().contains(&q))
            })
            .collect();
        // With rows left out by kind or search, the balances would jump.
        let all = kind == HistoryKind::All && q.is_empty();
        self.show_balance.set(all);
        self.whole.set(all && filter.is_none());
        let (shares, watched) = match filter {
            Some(c) => {
                let (rows, watched) = w.compartment_history(c);
                (Some(rows), watched)
            }
            None => (None, w.history_has_watched()),
        };
        *self.shares.borrow_mut() = shares;
        self.watched.set(watched);
        self.notify.reset();
    }

    pub fn len(&self) -> usize {
        self.rows.borrow().len()
    }

    /// Every transaction is listed.
    pub fn whole(&self) -> bool {
        self.whole.get()
    }

    /// The balance after each is shown: of the wallet, or the compartment.
    pub fn balances(&self) -> bool {
        self.show_balance.get()
    }

    /// The balances count watched coins.
    pub fn watched(&self) -> bool {
        self.watched.get()
    }
}

/// Which transactions History lists, as its buttons say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HistoryKind {
    #[default]
    All,
    Received,
    Sent,
    Transfers,
    Pending,
}

impl HistoryKind {
    pub const PENDING: i32 = 4;

    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Received,
            2 => Self::Sent,
            3 => Self::Transfers,
            Self::PENDING => Self::Pending,
            _ => Self::All,
        }
    }

    pub fn has(self, s: &TxSummary) -> bool {
        match self {
            Self::All => true,
            Self::Received => s.kind == TxKind::Incoming,
            Self::Sent => s.kind == TxKind::Outgoing,
            Self::Transfers => s.kind == TxKind::Internal,
            Self::Pending => pending(s),
        }
    }
}

/// Still to confirm. Replaced and conflicted ones never will.
pub fn pending(s: &TxSummary) -> bool {
    s.height.is_none() && s.replaced_by.is_none() && !s.conflicted
}

/// A replacement that pays only this wallet: a cancel.
pub fn replaced_by_cancel(w: &Wallet, s: &TxSummary) -> bool {
    s.replaced_by
        .and_then(|r| w.summary(&r))
        .is_some_and(|r| r.kind != TxKind::Outgoing)
}

/// What History says of a transaction.
#[derive(Debug, PartialEq, Eq)]
pub struct Told {
    /// The user's label, or what happened.
    pub title: String,
    /// What happened, whatever its label.
    pub happened: String,
    /// Below it: to or from whom, the amount of a transfer, its fee.
    pub detail: String,
    /// After it: the address, and what follows that.
    pub address: String,
    pub more: String,
    /// ↓ received, ↑ sent, ⇄ to oneself, ✕ cancelled (the coins came back),
    /// ↩ the cancel that brought them back.
    pub icon: &'static str,
}

/// The user's label; the old default "Cancelled" counts as none.
pub fn label(s: &TxSummary) -> &str {
    if s.label == "Cancelled" { "" } else { &s.label }
}

pub fn tell(w: &Wallet, s: &TxSummary, unit: Unit) -> Told {
    let parts = w.tx_parts(&s.txid).unwrap_or_default();
    let (mut happened, short, mut icon) = match s.kind {
        TxKind::Incoming => ("Received bitcoin".to_string(), "Received", "↓"),
        TxKind::Outgoing if parts.recipients > 1 => (
            format!("Payment to {} recipients", parts.recipients),
            "Sent",
            "↑",
        ),
        TxKind::Outgoing => ("Sent bitcoin".to_string(), "Sent", "↑"),
        TxKind::Internal => ("Transfer to yourself".to_string(), "To yourself", "⇄"),
    };
    let mut title = label(s).to_string();
    let mut detail = Vec::new();
    let (mut address, mut more) = (String::new(), String::new());

    let replaces = w
        .history()
        .iter()
        .find(|o| o.replaced_by == Some(s.txid) && o.txid != s.txid);
    if s.replaced_by.is_some() {
        if replaced_by_cancel(w, s) {
            icon = "✕";
            detail.push("Cancelled, the coins came back".to_string());
        } else {
            detail.push("Replaced by a higher fee".to_string());
        }
    } else if let Some(old) = replaces {
        if s.kind == TxKind::Outgoing {
            detail.push("Fee raised".to_string());
        } else {
            icon = "↩";
            detail.push("The coins came back".to_string());
            let old = label(old);
            happened = if old.is_empty() {
                "Cancel of a payment".to_string()
            } else {
                format!("Cancel of {old}")
            };
        }
    }
    if title.is_empty() {
        title = happened.clone();
    } else if icon != "↩" {
        detail.push(short.to_string());
    }

    if s.kind == TxKind::Internal {
        if icon != "↩" {
            if parts.inputs > 1 && parts.outputs == 1 {
                detail.push(format!("{} coins combined into one", parts.inputs));
            }
            if parts.to_self > 0 {
                detail.push(format!("{} moved", fmt::amount(parts.to_self, unit)));
            }
        }
        if let Some(fee) = s.fee {
            detail.push(format!("fee {}", fmt::sats(fee)));
        }
    } else if let Some(who) = &s.counterparty {
        address = who.clone();
        if parts.recipients > 1 {
            more = format!(" and {} more", parts.recipients - 1);
        }
    }
    Told {
        title,
        happened,
        detail: detail.join(" · "),
        address,
        more,
        icon,
    }
}

/// The compartment of a transaction, and its colour: of a transfer, from
/// where to where.
fn compartment(w: &Wallet, s: &TxSummary) -> (SharedString, slint::Color) {
    let parts = w.tx_parts(&s.txid).unwrap_or_default();
    let first = parts.from.first().or(s.compartments.first());
    let (name, color) = comp_style(w, first.copied().unwrap_or(0));
    let others: Vec<_> = parts
        .to
        .iter()
        .filter(|c| !parts.from.contains(c))
        .collect();
    let name = match (s.kind, others.as_slice()) {
        (TxKind::Internal, [to]) => format!("{name} → {}", comp_style(w, **to).0).into(),
        (TxKind::Internal, [_, _, ..]) => format!("{name} → {} compartments", others.len()).into(),
        _ => name,
    };
    (name, color)
}

/// A transaction's status text and state (0 unconfirmed, 1 confirming,
/// 2 final, 3 problem), as the lists show it.
pub fn status(w: &Wallet, s: &TxSummary) -> (String, i32) {
    let conf = w.confirmations(s.height);
    match conf {
        _ if s.replaced_by.is_some() => (
            if replaced_by_cancel(w, s) {
                "Cancelled"
            } else {
                "Replaced"
            }
            .to_string(),
            2,
        ),
        _ if s.conflicted => ("Conflicted".to_string(), 3),
        0 if s.server_dropped => ("Not seen".to_string(), 3),
        _ => confirmed(conf),
    }
}

/// The same of confirmations alone.
pub fn confirmed(conf: u32) -> (String, i32) {
    match conf {
        0 => ("Pending".to_string(), 0),
        1..=5 => (format!("{conf} of 6"), 1),
        _ => (format!("✓ {}", fmt::count(conf as u64)), 2),
    }
}

impl Model for HistoryModel {
    type Data = HistoryRow;

    fn row_count(&self) -> usize {
        self.rows.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<HistoryRow> {
        let w = self.wallet.try_borrow().ok()?;
        let at = *self.rows.borrow().get(row)?;
        let s = w.history().get(at)?;
        let (delta, balance) = match &*self.shares.borrow() {
            Some(shares) => *shares.get(at)?,
            None => (s.delta, s.balance_after),
        };
        let unit = self.unit.get();
        let (status, state) = status(&w, s);
        let (compartment, color) = compartment(&w, s);
        let told = tell(&w, s, unit);
        Some(HistoryRow {
            txid: s.txid.to_string().into(),
            date: fmt::date(s.time).into(),
            status: status.into(),
            state,
            confirmations: if s.replaced_by.is_some() || s.conflicted {
                SharedString::new()
            } else {
                fmt::count(w.confirmations(s.height) as u64).into()
            },
            compartment,
            color,
            mixed: s.mixed,
            description: told.title.into(),
            // The whole address: elided only in a narrow window.
            detail: told.detail.into(),
            address: fmt::shown(told.address).into(),
            more: told.more.into(),
            icon: told.icon.into(),
            // One that lost to another changed nothing.
            amount: if s.conflicted {
                "—".into()
            } else {
                fmt::plain_signed(delta, unit).into()
            },
            negative: !s.conflicted && delta < 0,
            balance: if self.show_balance.get() {
                fmt::plain(balance.max(0) as u64, unit).into()
            } else {
                SharedString::new()
            },
            bump: {
                let o = w.bump_options(&s.txid);
                o.replace as i32 + 2 * o.cpfp as i32
            },
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

// ------------------------------------------------------------------ selection

/// `picked` modifier bits from the UI (see `RowBase`).
pub const PICK_TOGGLE: i32 = 1;
pub const PICK_RANGE: i32 = 2;
pub const PICK_CONTEXT: i32 = 4;

/// List selection as in any desktop list: a click selects only that row;
/// Ctrl/⌘ toggles it; Shift selects the range from the last clicked row
/// (added to the selection with Ctrl/⌘ too); a right click on an
/// unselected row selects just it, on a selected one keeps the selection.
pub fn pick<K: Ord + Copy>(
    set: &mut BTreeSet<K>,
    anchor: &mut Option<K>,
    rows: &[K],
    index: usize,
    mods: i32,
) {
    let Some(&k) = rows.get(index) else { return };
    if mods & PICK_CONTEXT != 0 {
        if !set.contains(&k) {
            *set = BTreeSet::from([k]);
            *anchor = Some(k);
        }
        return;
    }
    if mods & PICK_RANGE != 0
        && let Some(a) = anchor.and_then(|a| rows.iter().position(|r| *r == a))
    {
        let (lo, hi) = (a.min(index), a.max(index));
        if mods & PICK_TOGGLE == 0 {
            set.clear();
        }
        set.extend(rows[lo..=hi].iter().copied());
        return;
    }
    if mods & PICK_TOGGLE != 0 {
        if !set.remove(&k) {
            set.insert(k);
        }
    } else {
        *set = BTreeSet::from([k]);
    }
    *anchor = Some(k);
}

/// Changes the selection in `set` as `change` does, and tells of the rows it
/// changed: the list stays, and with it a menu open on one of them.
fn reselect<K: Ord + Copy>(
    set: &RefCell<BTreeSet<K>>,
    rows: &RefCell<Vec<K>>,
    notify: &ModelNotify,
    change: impl FnOnce(&mut BTreeSet<K>, &[K]),
) {
    let before = set.borrow().clone();
    change(&mut set.borrow_mut(), &rows.borrow());
    let changed: Vec<usize> = {
        let (rows, now) = (rows.borrow(), set.borrow());
        let differs = |k: &K| before.contains(k) != now.contains(k);
        (0..rows.len()).filter(|&i| differs(&rows[i])).collect()
    };
    for i in changed {
        notify.row_changed(i);
    }
}

// ------------------------------------------------------------------ coins

/// Which coins Coins lists, as its list of states says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoinKind {
    #[default]
    All,
    Available,
    Frozen,
    Pending,
    Watched,
    Selected,
}

impl CoinKind {
    pub const SELECTED: i32 = 5;

    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Available,
            2 => Self::Frozen,
            3 => Self::Pending,
            4 => Self::Watched,
            Self::SELECTED => Self::Selected,
            _ => Self::All,
        }
    }
}

/// What a coin is known by: the label of the payment that made it, or of
/// its address, and for change that it is. Then the address's label, if
/// that is another.
pub fn coin_title(w: &Wallet, u: &Utxo) -> (String, String) {
    let a = w.addr(u.addr);
    let paid = w.summary(&u.outpoint.txid).map(label).unwrap_or_default();
    let kind = match (u.external, a.is_change()) {
        (true, _) => "",
        (_, true) => "Change",
        _ => "From yourself",
    };
    let title = match (kind, paid) {
        ("", "") => return (a.label.clone(), String::new()),
        ("", paid) => paid.to_string(),
        (kind, "") => kind.to_string(),
        (kind, paid) => format!("{kind} · {paid}"),
    };
    let also = if a.label == paid {
        String::new()
    } else {
        a.label.clone()
    };
    (title, also)
}

/// How it is frozen, watched only, newly mined, its address reused.
fn coin_notes(w: &Wallet, u: &Utxo) -> String {
    let a = w.addr(u.addr);
    let mut notes = Vec::new();
    match (w.coin_frozen(&u.outpoint), a.frozen) {
        (true, true) => notes.push("Coin and address frozen"),
        (true, _) => notes.push("Frozen"),
        (_, true) => notes.push("Address frozen"),
        _ => {}
    }
    if !w.can_spend(u.addr) {
        notes.push("watched only");
    }
    if !gallium_core::types::mature(u.coinbase, u.height, w.tip()) {
        notes.push("newly mined");
    }
    if a.tx_count > 1 {
        notes.push(if a.frozen { "reused" } else { "address reused" });
    }
    notes.join(", ")
}

pub struct CoinsModel {
    wallet: Shared<Wallet>,
    unit: Rc<Cell<Unit>>,
    rows: RefCell<Vec<OutPoint>>,
    pub selected: RefCell<BTreeSet<OutPoint>>,
    /// Column to sort by and whether upwards: label, address, compartment,
    /// amount, confirmations, type, notes.
    pub sort: Cell<(i32, bool)>,
    anchor: Cell<Option<OutPoint>>,
    notify: ModelNotify,
}

impl CoinsModel {
    pub fn new(wallet: Shared<Wallet>, unit: Rc<Cell<Unit>>) -> Rc<Self> {
        Rc::new(CoinsModel {
            wallet,
            unit,
            rows: RefCell::default(),
            selected: RefCell::default(),
            sort: Cell::new((3, false)),
            anchor: Cell::new(None),
            notify: ModelNotify::default(),
        })
    }

    /// A click on row `index` (see [`pick`]).
    pub fn pick(&self, index: usize, mods: i32) {
        let mut anchor = self.anchor.get();
        reselect(&self.selected, &self.rows, &self.notify, |set, rows| {
            pick(set, &mut anchor, rows, index, mods)
        });
        self.anchor.set(anchor);
    }

    pub fn refresh(
        &self,
        filter: Option<CompartmentId>,
        kind: CoinKind,
        search: &str,
        policy: &SendPolicy,
    ) {
        let w = self.wallet.borrow();
        self.selected.borrow_mut().retain(|op| w.utxo(op).is_some());
        let selected = self.selected.borrow();
        let q = search.trim().to_lowercase();
        let found = |u: &Utxo| {
            let (title, also) = coin_title(&w, u);
            [
                title,
                also,
                w.addr(u.addr).address.to_string(),
                u.outpoint.to_string(),
            ]
            .iter()
            .any(|t| t.to_lowercase().contains(&q))
        };
        let mut coins: Vec<_> = w
            .utxos()
            .filter(|u| filter.is_none_or(|c| u.compartment == c))
            .filter(|u| match kind {
                CoinKind::All => true,
                CoinKind::Available => w.unavailable(u, policy).is_none(),
                CoinKind::Frozen => u.frozen,
                CoinKind::Pending => u.height.is_none(),
                CoinKind::Watched => !w.can_build(u.addr),
                CoinKind::Selected => selected.contains(&u.outpoint),
            })
            .filter(|u| q.is_empty() || found(u))
            .collect();
        // Equal ones: the largest first.
        coins.sort_by_key(|u| (std::cmp::Reverse(u.txout.value), u.outpoint));
        let (col, asc) = self.sort.get();
        let text = |t: String| (t.is_empty(), t.to_lowercase(), 0);
        let number = |n: u64| (false, String::new(), n);
        // Without a label or notes: after those with.
        let key = |u: &&Utxo| match col {
            0 => text(coin_title(&w, u).0),
            1 => (false, w.addr(u.addr).address.to_string(), 0),
            2 => text(comp_style(&w, u.compartment).0.into()),
            3 => number(u.txout.value.to_sat()),
            4 => number(w.confirmations(u.height).into()),
            5 => number(w.addr(u.addr).script_type as u64),
            _ => text(coin_notes(&w, u)),
        };
        if asc {
            coins.sort_by_cached_key(key);
        } else {
            coins.sort_by_cached_key(|u| std::cmp::Reverse(key(u)));
        }
        *self.rows.borrow_mut() = coins.iter().map(|u| u.outpoint).collect();
        self.notify.reset();
    }

    pub fn shown(&self) -> Vec<OutPoint> {
        self.rows.borrow().clone()
    }

    pub fn set_selection(&self, ops: impl IntoIterator<Item = OutPoint>) {
        *self.selected.borrow_mut() = ops.into_iter().collect();
        self.notify.reset();
    }
}

impl Model for CoinsModel {
    type Data = CoinRow;

    fn row_count(&self) -> usize {
        self.rows.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<CoinRow> {
        let w = self.wallet.try_borrow().ok()?;
        let op = *self.rows.borrow().get(row)?;
        let u = w.utxo(&op)?;
        let a = w.addr(u.addr);
        let (compartment, color) = comp_style(&w, u.compartment);
        let (status, state) = confirmed(w.confirmations(u.height));
        let (title, also) = coin_title(&w, u);
        Some(CoinRow {
            key: op.to_string().into(),
            selected: self.selected.borrow().contains(&op),
            compartment,
            color,
            amount: fmt::plain(u.txout.value.to_sat(), self.unit.get()).into(),
            address: fmt::shown(a.address.to_string()).into(),
            title: fmt::shown(title).into(),
            also: also.into(),
            status: status.into(),
            state,
            notes: coin_notes(&w, u).into(),
            kind: a.script_type.short().into(),
            frozen: u.frozen,
            reused: a.tx_count > 1,
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

// ------------------------------------------------------------------ addresses

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AddrKind {
    Receiving,
    Change,
}

/// Which addresses Addresses lists, as its list of states says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AddrStatus {
    #[default]
    All,
    WithBalance,
    Used,
    NeverUsed,
    Frozen,
    Watched,
}

impl AddrStatus {
    pub const FROZEN: i32 = 4;

    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::WithBalance,
            2 => Self::Used,
            3 => Self::NeverUsed,
            Self::FROZEN => Self::Frozen,
            5 => Self::Watched,
            _ => Self::All,
        }
    }
}

pub struct AddrModel {
    wallet: Shared<Wallet>,
    unit: Rc<Cell<Unit>>,
    /// Column to sort by (-1: wallet order) and direction.
    pub sort: Cell<(i32, bool)>,
    rows: RefCell<Vec<AddrId>>,
    balances: RefCell<HashMap<AddrId, u64>>,
    /// Addresses with a coin that a payment may use now.
    with_coins: RefCell<BTreeSet<AddrId>>,
    pub selected: RefCell<BTreeSet<AddrId>>,
    anchor: Cell<Option<AddrId>>,
    notify: ModelNotify,
}

impl AddrModel {
    pub fn new(wallet: Shared<Wallet>, unit: Rc<Cell<Unit>>) -> Rc<Self> {
        Rc::new(AddrModel {
            wallet,
            unit,
            sort: Cell::new((-1, true)),
            rows: RefCell::default(),
            balances: RefCell::default(),
            with_coins: RefCell::default(),
            selected: RefCell::default(),
            anchor: Cell::new(None),
            notify: ModelNotify::default(),
        })
    }

    /// A click on row `index` (see [`pick`]); returns the clicked address.
    pub fn pick(&self, index: usize, mods: i32) -> Option<AddrId> {
        let mut anchor = self.anchor.get();
        reselect(&self.selected, &self.rows, &self.notify, |set, rows| {
            pick(set, &mut anchor, rows, index, mods)
        });
        self.anchor.set(anchor);
        self.rows.borrow().get(index).copied()
    }

    pub fn refresh(
        &self,
        kind: AddrKind,
        filter: Option<CompartmentId>,
        status: AddrStatus,
        show_unused: bool,
        search: &str,
        policy: &SendPolicy,
    ) {
        let w = self.wallet.borrow();
        *self.with_coins.borrow_mut() = w
            .utxos()
            .filter(|u| w.unavailable(u, policy).is_none())
            .map(|u| u.addr)
            .collect();
        let mut balances = HashMap::new();
        for u in w.utxos() {
            *balances.entry(u.addr).or_insert(0) += u.txout.value.to_sat();
        }
        let q = search.trim().to_lowercase();
        let mut rows: Vec<AddrId> = w
            .addresses()
            .iter()
            .filter(|a| show_unused || a.revealed || a.tx_count > 0)
            .filter(|a| match kind {
                AddrKind::Receiving => !a.is_change(),
                AddrKind::Change => a.is_change(),
            })
            .filter(|a| filter.is_none_or(|c| a.compartment == c))
            .filter(|a| match status {
                AddrStatus::All => true,
                AddrStatus::WithBalance => balances.contains_key(&a.id),
                AddrStatus::Used => a.tx_count > 0,
                AddrStatus::NeverUsed => a.tx_count == 0,
                AddrStatus::Frozen => a.frozen,
                AddrStatus::Watched => !w.can_build(a.id),
            })
            .filter(|a| {
                q.is_empty()
                    || a.address.to_string().to_lowercase().contains(&q)
                    || a.label.to_lowercase().contains(&q)
            })
            .map(|a| a.id)
            .collect();
        let (col, asc) = self.sort.get();
        if col >= 0 {
            let comp_name = |c| {
                w.compartment(c)
                    .map(|c| c.name.to_lowercase())
                    .unwrap_or_default()
            };
            let bal = |id: &AddrId| balances.get(id).copied().unwrap_or(0);
            rows.sort_by(|x, y| {
                let (a, b) = (w.addr(*x), w.addr(*y));
                let o = match col {
                    0 => w.keychains()[a.keychain as usize]
                        .name
                        .cmp(&w.keychains()[b.keychain as usize].name),
                    1 => (a.keychain, a.path_key()).cmp(&(b.keychain, b.path_key())),
                    2 => a.script_type.cmp(&b.script_type),
                    3 => a.address.to_string().cmp(&b.address.to_string()),
                    4 => comp_name(a.compartment).cmp(&comp_name(b.compartment)),
                    5 => a.tx_count.cmp(&b.tx_count),
                    6 => bal(x).cmp(&bal(y)),
                    _ => a.label.to_lowercase().cmp(&b.label.to_lowercase()),
                };
                // Stable tie-break: wallet order.
                let o = o.then(x.cmp(y));
                if asc { o } else { o.reverse() }
            });
        }
        *self.rows.borrow_mut() = rows;
        *self.balances.borrow_mut() = balances;
        self.notify.reset();
    }

    pub fn len(&self) -> usize {
        self.rows.borrow().len()
    }
}

impl AddrModel {
    /// The addresses listed, in the list's order.
    #[cfg(feature = "screenshot")]
    pub fn shown(&self) -> Vec<AddrId> {
        self.rows.borrow().clone()
    }

    pub fn has_coins(&self, id: AddrId) -> bool {
        self.with_coins.borrow().contains(&id)
    }

    pub fn set_selection(&self, ids: impl IntoIterator<Item = AddrId>) {
        *self.selected.borrow_mut() = ids.into_iter().collect();
        self.notify.reset();
    }

    /// How many selected ones are not in the list now.
    pub fn hidden(&self) -> usize {
        let rows: BTreeSet<AddrId> = self.rows.borrow().iter().copied().collect();
        self.selected.borrow().difference(&rows).count()
    }
}

impl Model for AddrModel {
    type Data = AddrRow;

    fn row_count(&self) -> usize {
        self.rows.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<AddrRow> {
        let w = self.wallet.try_borrow().ok()?;
        let id = *self.rows.borrow().get(row)?;
        let a = w.addr(id);
        let (compartment, color) = comp_style(&w, a.compartment);
        Some(AddrRow {
            id: id as i32,
            keychain: w.keychains()[a.keychain as usize].name.as_str().into(),
            path: a.path_string().into(),
            kind: a.script_type.short().into(),
            address: fmt::shown(a.address.to_string()).into(),
            compartment,
            color,
            txs: a.tx_count as i32,
            balance: self
                .balances
                .borrow()
                .get(&id)
                .map(|b| fmt::plain(*b, self.unit.get()))
                .unwrap_or_default()
                .into(),
            label: a.label.as_str().into(),
            fresh: !a.revealed && a.tx_count == 0,
            frozen: a.frozen,
            watched: !w.can_spend(id),
            spendable: w.can_build(id),
            has_coins: self.has_coins(id),
            exportable: w.can_export_key(id),
            removable: a.path == gallium_core::keys::AddrPath::Watched,
            selected: self.selected.borrow().contains(&id),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use bitcoin::Transaction;

    use super::*;
    use gallium_core::events::{ChainEvent, TxStatus};
    use gallium_core::types::{Chain, ScriptType};

    /// A wallet that got 100 000 sat, moved 30 000 to its "Savings" and
    /// paid two others 30 000, all unconfirmed; and those transactions.
    pub(crate) fn sample() -> (Wallet, [Transaction; 3]) {
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};
        let seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let (mut w, _) =
            Wallet::from_mnemonic("t", Chain::Mainnet, seed, "", &[ScriptType::P2wpkh]).unwrap();
        let savings = w.add_compartment("Savings");
        let kc = w.keychains()[0].id;
        let mut ours = |change, c| {
            let id = w.reveal(kc, change, c).unwrap();
            w.addr(id).spk.clone()
        };
        let (here, there, back) = (ours(false, 0), ours(false, savings), ours(true, 0));
        let other = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let tx = |from: OutPoint, outs: &[(&ScriptBuf, u64)]| Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: from,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outs
                .iter()
                .map(|(spk, v)| TxOut {
                    value: Amount::from_sat(*v),
                    script_pubkey: (*spk).clone(),
                })
                .collect(),
        };
        let foreign = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let got = tx(foreign, &[(&here, 100_000)]);
        w.apply(vec![ChainEvent::Tx {
            tx: got.clone(),
            parents: vec![],
            status: TxStatus::Mempool,
            seen: 1,
        }]);
        let moved = tx(
            OutPoint::new(got.compute_txid(), 0),
            &[(&there, 30_000), (&back, 69_500)],
        );
        w.record_own(&moved, &[got.output[0].clone()], 2);
        let paid = tx(
            OutPoint::new(moved.compute_txid(), 1),
            &[(&other, 20_000), (&other, 10_000), (&back, 39_000)],
        );
        w.record_own(&paid, &[moved.output[1].clone()], 3);
        (w, [got, moved, paid])
    }

    /// Each kind of transaction as a row: what happened without a label, and
    /// beside one; a transfer's amount; the buttons above the list.
    #[test]
    fn history_rows_say_what_happened() {
        let (mut w, [got, moved, paid]) = sample();
        let told =
            |w: &Wallet, t: &Transaction| tell(w, w.summary(&t.compute_txid()).unwrap(), Unit::Sat);
        let t = told(&w, &got);
        assert_eq!((t.title.as_str(), t.icon), ("Received bitcoin", "↓"));
        assert!(t.detail.is_empty() && t.address.starts_with("bc1q"));
        let t = told(&w, &moved);
        assert_eq!((t.title.as_str(), t.icon), ("Transfer to yourself", "⇄"));
        assert_eq!(t.detail, "30 000 sat moved · fee 500 sat");
        let (name, _) = compartment(&w, w.summary(&moved.compute_txid()).unwrap());
        assert!(name.ends_with(" → Savings"), "{name}");
        let t = told(&w, &paid);
        assert_eq!((t.title.as_str(), t.icon), ("Payment to 2 recipients", "↑"));
        assert_eq!(t.more, " and 1 more");
        // A label takes the title; what happened stays, arrow included.
        w.set_tx_label(got.compute_txid(), "Salary");
        let t = told(&w, &got);
        assert_eq!((t.title.as_str(), t.icon), ("Salary", "↓"));
        assert_eq!(t.detail, "Received");
        assert!(t.address.starts_with("bc1q"));

        let w = Rc::new(RefCell::new(w));
        let m = HistoryModel::new(w, Rc::new(Cell::new(Unit::Sat)));
        for (kind, n) in [(0, 3), (1, 1), (2, 1), (3, 1), (HistoryKind::PENDING, 3)] {
            m.refresh(None, HistoryKind::from_index(kind), "");
            assert_eq!(m.len(), n, "{kind}");
            assert_eq!(m.whole(), kind == 0);
        }
        // The last one's balance: what is left.
        m.refresh(None, HistoryKind::All, "");
        assert_eq!(m.row_data(0).unwrap().balance, "69 000");

        // One compartment: its own changes and balances, which add up to
        // the wallet's.
        let rows = |c| -> Vec<(String, String)> {
            m.refresh(Some(c), HistoryKind::All, "");
            assert!(m.balances() && !m.whole());
            let all = (0..m.len()).map(|i| m.row_data(i).unwrap());
            all.map(|r| (r.amount.into(), r.balance.into())).collect()
        };
        let text = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        };
        assert_eq!(rows(1), text(&[("+30 000", "30 000")]));
        assert_eq!(
            rows(0),
            text(&[
                ("−30 500", "39 000"),
                ("−30 500", "69 500"),
                ("+100 000", "100 000")
            ])
        );
        m.refresh(Some(1), HistoryKind::Transfers, "");
        assert!(!m.balances());
        assert_eq!(m.row_data(0).unwrap().amount, "+30 000");
    }

    #[test]
    fn list_selection() {
        let rows = [10, 11, 12, 13, 14];
        let (mut set, mut anchor) = (BTreeSet::new(), None);
        let mut click = |i, m| {
            pick(&mut set, &mut anchor, &rows, i, m);
            set.iter().copied().collect::<Vec<_>>()
        };
        // Plain click: only that row.
        assert_eq!(click(1, 0), [11]);
        assert_eq!(click(3, 0), [13]);
        // Ctrl/Cmd: toggle.
        assert_eq!(click(0, PICK_TOGGLE), [10, 13]);
        assert_eq!(click(3, PICK_TOGGLE), [10]);
        // Shift: range from the last clicked row (row 3, toggled off).
        assert_eq!(click(1, PICK_RANGE), [11, 12, 13]);
        // Shift+Ctrl: add a range.
        assert_eq!(click(4, 0), [14]);
        assert_eq!(click(4, PICK_TOGGLE | PICK_RANGE), [14]);
        assert_eq!(click(0, PICK_TOGGLE), [10, 14]);
        assert_eq!(click(1, PICK_TOGGLE | PICK_RANGE), [10, 11, 14]);
        // Right click: inside the selection keeps it, outside replaces it.
        assert_eq!(click(10 - 10, PICK_CONTEXT), [10, 11, 14]);
        assert_eq!(click(2, PICK_CONTEXT), [12]);
        // Out of range: nothing changes.
        assert_eq!(click(9, 0), [12]);
    }
}
