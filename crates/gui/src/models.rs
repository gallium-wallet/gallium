//! Lazy list models for the big tables. They keep only an index list and
//! build a row when Slint asks for it, so a 200k-transaction history costs
//! nothing until it is scrolled into view.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use bitcoin::OutPoint;
use gallium_core::types::CompartmentId;
use gallium_core::wallet::{AddrId, TxKind, TxSummary, Wallet};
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
    show_balance: Cell<bool>,
    notify: ModelNotify,
}

impl HistoryModel {
    pub fn new(wallet: Shared<Wallet>, unit: Rc<Cell<Unit>>) -> Rc<Self> {
        Rc::new(HistoryModel {
            wallet,
            unit,
            rows: RefCell::default(),
            show_balance: Cell::new(true),
            notify: ModelNotify::default(),
        })
    }

    pub fn refresh(&self, filter: Option<CompartmentId>, search: &str) {
        let w = self.wallet.borrow();
        let q = search.trim().to_lowercase();
        let h = w.history();
        *self.rows.borrow_mut() = (0..h.len())
            .rev()
            .filter(|&i| {
                let s = &h[i];
                if filter.is_some_and(|c| !s.compartments.contains(&c)) {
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
        self.show_balance.set(filter.is_none() && q.is_empty());
        self.notify.reset();
    }

    pub fn len(&self) -> usize {
        self.rows.borrow().len()
    }
}

/// What a transaction did, as History says it, with the user's label first
/// (the old default "Cancelled" label counts as none).
fn plain(s: &TxSummary) -> String {
    let who = s.counterparty.as_deref().unwrap_or_default();
    match s.kind {
        TxKind::Incoming => format!("↓ {who}"),
        TxKind::Outgoing => format!("↑ {who}"),
        TxKind::Internal => "Internal transfer".into(),
    }
}

/// A replacement that pays only this wallet: a cancel.
fn replaced_by_cancel(w: &Wallet, s: &TxSummary) -> bool {
    s.replaced_by
        .and_then(|r| w.summary(&r))
        .is_some_and(|r| r.kind != TxKind::Outgoing)
}

/// The symbol before a description: ✕ cancelled (the coins came back),
/// ↩ the cancel that brought them back. Drawn in the bundled font (the
/// system font lacks both).
fn tx_icon(w: &Wallet, s: &TxSummary) -> &'static str {
    if s.replaced_by.is_some() {
        return if replaced_by_cancel(w, s) { "✕" } else { "" };
    }
    let replaced_something = w
        .history()
        .iter()
        .any(|o| o.replaced_by == Some(s.txid) && o.txid != s.txid);
    if replaced_something && s.kind != TxKind::Outgoing {
        "↩"
    } else {
        ""
    }
}

pub fn describe(w: &Wallet, s: &TxSummary) -> String {
    let label = if s.label == "Cancelled" {
        ""
    } else {
        s.label.as_str()
    };
    let what = if label.is_empty() {
        plain(s)
    } else {
        label.to_string()
    };
    // Replaced by one of ours: what happened instead.
    if s.replaced_by.is_some() {
        return if replaced_by_cancel(w, s) {
            format!("{what} · cancelled, the coins came back")
        } else {
            format!("{what} · replaced by a higher fee")
        };
    }
    // The one that replaced others: what it replaced.
    let old = w
        .history()
        .iter()
        .find(|o| o.replaced_by == Some(s.txid) && o.txid != s.txid);
    match old {
        Some(o) if s.kind != TxKind::Outgoing => {
            let theirs = if o.label.is_empty() || o.label == "Cancelled" {
                plain(o)
            } else {
                o.label.clone()
            };
            if label.is_empty() {
                format!("Cancel of {theirs} · coins back to you")
            } else {
                label.to_string()
            }
        }
        Some(_) => format!("{what} · fee raised"),
        None => what,
    }
}

/// A transaction's status text and state (0 unconfirmed, 1 confirming,
/// 2 final, 3 problem), as History shows it.
pub fn status(w: &Wallet, s: &TxSummary) -> (String, i32) {
    let conf = w.confirmations(s.height);
    match conf {
        _ if s.replaced_by.is_some() => (
            if replaced_by_cancel(w, s) {
                "cancelled"
            } else {
                "replaced"
            }
            .to_string(),
            2,
        ),
        _ if s.conflicted => ("conflicted".to_string(), 3),
        0 if s.server_dropped => ("not seen".to_string(), 3),
        0 => ("unconfirmed".to_string(), 0),
        1..=5 => (format!("{conf}/6"), 1),
        _ => ("✓".to_string(), 2),
    }
}

impl Model for HistoryModel {
    type Data = HistoryRow;

    fn row_count(&self) -> usize {
        self.rows.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<HistoryRow> {
        let w = self.wallet.try_borrow().ok()?;
        let s = w.history().get(*self.rows.borrow().get(row)?)?;
        let unit = self.unit.get();
        let (status, state) = status(&w, s);
        let first = s.compartments.first().copied().unwrap_or(0);
        let (compartment, color) = comp_style(&w, first);
        // The whole address: the cell elides it only in a narrow window.
        let description = fmt::shown(describe(&w, s));
        Some(HistoryRow {
            txid: s.txid.to_string().into(),
            date: fmt::date(s.time).into(),
            status: status.into(),
            state,
            confirmations: if s.replaced_by.is_some() || s.conflicted {
                SharedString::new()
            } else {
                w.confirmations(s.height).to_string().into()
            },
            compartment,
            color,
            mixed: s.mixed,
            description: description.into(),
            icon: tx_icon(&w, s).into(),
            amount: fmt::plain_signed(s.delta, unit).into(),
            negative: s.delta < 0,
            balance: if self.show_balance.get() {
                fmt::plain(s.balance_after.max(0) as u64, unit).into()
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

// ------------------------------------------------------------------ coins

pub struct CoinsModel {
    wallet: Shared<Wallet>,
    unit: Rc<Cell<Unit>>,
    rows: RefCell<Vec<OutPoint>>,
    pub selected: RefCell<BTreeSet<OutPoint>>,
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
            anchor: Cell::new(None),
            notify: ModelNotify::default(),
        })
    }

    /// A click on row `index` (see [`pick`]).
    pub fn pick(&self, index: usize, mods: i32) {
        let mut anchor = self.anchor.get();
        pick(
            &mut self.selected.borrow_mut(),
            &mut anchor,
            &self.rows.borrow(),
            index,
            mods,
        );
        self.anchor.set(anchor);
        self.notify.reset();
    }

    pub fn refresh(&self, filter: Option<CompartmentId>, hide_frozen: bool) {
        let w = self.wallet.borrow();
        let mut coins: Vec<_> = w
            .utxos()
            .filter(|u| filter.is_none_or(|c| u.compartment == c))
            .filter(|u| !(hide_frozen && u.frozen))
            .collect();
        coins.sort_by_key(|u| std::cmp::Reverse(u.txout.value));
        *self.rows.borrow_mut() = coins.iter().map(|u| u.outpoint).collect();
        self.selected.borrow_mut().retain(|op| w.utxo(op).is_some());
        self.notify.reset();
    }

    pub fn shown(&self) -> Vec<OutPoint> {
        self.rows.borrow().clone()
    }

    pub fn set_selection(&self, ops: impl IntoIterator<Item = OutPoint>) {
        *self.selected.borrow_mut() = ops.into_iter().collect();
        self.notify.reset();
    }

    pub fn len(&self) -> usize {
        self.rows.borrow().len()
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
        let conf = w.confirmations(u.height);
        Some(CoinRow {
            key: op.to_string().into(),
            selected: self.selected.borrow().contains(&op),
            compartment,
            color,
            amount: fmt::plain(u.txout.value.to_sat(), self.unit.get()).into(),
            address: fmt::shown(a.address.to_string()).into(),
            conf: if conf == 0 {
                "pending".into()
            } else {
                conf.to_string().into()
            },
            kind: a.script_type.short().into(),
            frozen: u.frozen,
            reused: a.tx_count > 1,
            label: a.label.as_str().into(),
            watched: !w.can_spend(u.addr),
            spendable: w.can_build(u.addr),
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

pub struct AddrModel {
    wallet: Shared<Wallet>,
    unit: Rc<Cell<Unit>>,
    /// Column to sort by (-1: wallet order) and direction.
    pub sort: Cell<(i32, bool)>,
    rows: RefCell<Vec<AddrId>>,
    balances: RefCell<HashMap<AddrId, u64>>,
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
            selected: RefCell::default(),
            anchor: Cell::new(None),
            notify: ModelNotify::default(),
        })
    }

    /// A click on row `index` (see [`pick`]); returns the clicked address.
    pub fn pick(&self, index: usize, mods: i32) -> Option<AddrId> {
        let mut anchor = self.anchor.get();
        pick(
            &mut self.selected.borrow_mut(),
            &mut anchor,
            &self.rows.borrow(),
            index,
            mods,
        );
        self.anchor.set(anchor);
        self.notify.reset();
        self.rows.borrow().get(index).copied()
    }

    pub fn refresh(
        &self,
        kind: AddrKind,
        filter: Option<CompartmentId>,
        show_unused: bool,
        search: &str,
    ) {
        let w = self.wallet.borrow();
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
            exportable: w.can_export_key(id),
            selected: self.selected.borrow().contains(&id),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
