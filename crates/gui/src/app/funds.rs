//! Addresses, Coins and Compartments: what is selected there and what can
//! be done with it, and the ways from one to another.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::{Rc, Weak};
use std::str::FromStr;

use bitcoin::OutPoint;
use gallium_core::builder::SendPolicy;
use gallium_core::types::CompartmentId;
use gallium_core::wallet::{AddrId, Utxo, Wallet};
use slint::{ComponentHandle, ModelRc, SharedString};

use super::{
    App, TAB_ADDRESSES, TAB_COINS, TAB_HISTORY, TAB_RECEIVE, addr_lines, field, place_of, vm,
};
use crate::fmt::{self, Unit};
use crate::models::{AddrStatus, CoinKind};
use crate::{AssignDialog, CompRow, CompShare, CompartmentDialog, WalletUi};

/// What a compartment is chosen for.
enum Assigned {
    Coins(Vec<OutPoint>),
    Addresses(Vec<AddrId>),
}

/// "1 coin", "3 coins".
fn many(n: usize, one: &str, more: &str) -> String {
    format!(
        "{} {}",
        fmt::count(n as u64),
        if n == 1 { one } else { more }
    )
}

fn value<'a>(coins: impl IntoIterator<Item = &'a Utxo>) -> u64 {
    coins
        .into_iter()
        .fold(0, |a, u| a.saturating_add(u.txout.value.to_sat()))
}

/// How coins are spread over the compartments, in the wallet's order.
fn shares(w: &Wallet, coins: &[&Utxo], unit: Unit) -> Vec<CompShare> {
    let mut by: BTreeMap<CompartmentId, Vec<&Utxo>> = BTreeMap::new();
    for u in coins {
        by.entry(u.compartment).or_default().push(u);
    }
    w.compartments()
        .iter()
        .filter_map(|c| {
            let here = by.get(&c.id)?;
            Some(CompShare {
                name: c.name.as_str().into(),
                color: fmt::rgb(c.color),
                text: format!(
                    "{}  ·  {}",
                    many(here.len(), "coin", "coins"),
                    fmt::amount(value(here.iter().copied()), unit)
                )
                .into(),
            })
        })
        .collect()
}

/// "#4ca3dd", with or without the "#".
fn hex_color(text: &str) -> Option<[u8; 3]> {
    let h = text.trim().trim_start_matches('#');
    let digits = h.len() == 6 && h.bytes().all(|b| b.is_ascii_hexdigit());
    let v = digits.then(|| u32::from_str_radix(h, 16).ok()).flatten()?;
    Some([(v >> 16) as u8, (v >> 8) as u8, v as u8])
}

impl App {
    // ------------------------------------------------------ compartments

    pub(super) fn comp_rows(&self, w: &Wallet) -> Vec<CompRow> {
        let unit = self.unit.get();
        let policy = self.policy();
        let amt = |v: u64| -> SharedString {
            if v == 0 {
                "".into()
            } else {
                fmt::plain(v, unit).into()
            }
        };
        let mut available: BTreeMap<CompartmentId, u64> = BTreeMap::new();
        for u in w.utxos().filter(|u| w.unavailable(u, &policy).is_none()) {
            let v = available.entry(u.compartment).or_default();
            *v = v.saturating_add(u.txout.value.to_sat());
        }
        w.compartments()
            .iter()
            .map(|c| {
                let b = w.balance(c.id);
                let mut sums = vec![
                    field(
                        "Available to spend",
                        fmt::amount(available.get(&c.id).copied().unwrap_or(0), unit),
                    ),
                    field("Frozen", fmt::amount(b.frozen, unit)),
                    field("Total", fmt::amount(b.total(), unit)),
                ];
                if b.watched > 0 {
                    sums.push(field(
                        "Watched, not in the total",
                        fmt::amount(b.watched, unit),
                    ));
                }
                CompRow {
                    id: c.id as i32,
                    name: c.name.as_str().into(),
                    color: fmt::rgb(c.color),
                    confirmed: amt(b.confirmed),
                    unconfirmed: amt(b.unconfirmed),
                    frozen: amt(b.frozen),
                    total: fmt::plain(b.total(), unit).into(),
                    coins: b.coins as i32,
                    sums: vm(sums),
                }
            })
            .collect()
    }

    pub(super) fn comp_action(&mut self, id: CompartmentId, action: &str) {
        let g = self.ui.global::<WalletUi>();
        let idx = self.comp_index(id);
        match action {
            "receive" => {
                g.set_recv_comp(idx);
                if let Some(s) = self.sessions.get_mut(self.active) {
                    s.recv_current = None;
                }
                g.set_tab(TAB_RECEIVE);
                self.refresh_receive();
            }
            "send" => self.send_from(id),
            "coins" => {
                self.coins_unfilter();
                g.set_coins_filter(idx + 1);
                g.set_tab(TAB_COINS);
                self.refresh_coins();
            }
            "addresses" => {
                self.addr_unfilter();
                g.set_addr_filter(idx + 1);
                g.set_tab(TAB_ADDRESSES);
                self.refresh_addresses();
            }
            "history" => {
                self.history_show(0);
                g.set_history_filter(idx + 1);
                g.set_tab(TAB_HISTORY);
                self.refresh_history();
            }
            "edit" => self.open_compartment(Some(id)),
            _ => {}
        }
    }

    /// Asks for a compartment's name and colour: a new one's, or `edit`'s.
    pub(super) fn open_compartment(&mut self, edit: Option<CompartmentId>) {
        if let Some(d) = self.comp_dialog.take() {
            let _ = d.hide();
        }
        let Some(s) = self.session() else { return };
        let wallet = Rc::downgrade(&s.wallet);
        let d = CompartmentDialog::new().expect("dialog");
        escape_hides!(d);
        {
            let w = s.wallet.borrow();
            let color = match edit.and_then(|c| w.compartment(c)) {
                Some(c) => {
                    d.set_editing(true);
                    d.set_name(c.name.as_str().into());
                    c.color
                }
                None => w.next_compartment_color(),
            };
            d.set_shade(fmt::rgb(color));
        }
        let weak_d = d.as_weak();
        d.on_hex_edited(move |text| {
            if let (Some(d), Some(rgb)) = (weak_d.upgrade(), hex_color(&text)) {
                d.set_shade(fmt::rgb(rgb));
            }
        });
        let weak_d = d.as_weak();
        d.on_save(with_app!(self.me, |a| {
            let Some(d) = weak_d.upgrade() else { return };
            let name = d.get_name().trim().to_string();
            if name.is_empty() {
                return;
            }
            let hex = d.get_hex();
            if !hex.trim().is_empty() && hex_color(&hex).is_none() {
                d.set_error("A colour is six hex digits, e.g. #4ca3dd.".into());
                return;
            }
            let _ = d.hide();
            let Some(wallet) = wallet.upgrade() else {
                return;
            };
            let id = {
                let mut w = wallet.borrow_mut();
                let id = match edit {
                    Some(id) => {
                        w.rename_compartment(id, &name);
                        id
                    }
                    None => w.add_compartment(&name),
                };
                let c = d.get_shade();
                w.set_compartment_color(id, [c.red(), c.green(), c.blue()]);
                id
            };
            // Only if that wallet is still the one shown.
            if a.session().is_some_and(|s| Rc::ptr_eq(&s.wallet, &wallet)) {
                a.ui.global::<WalletUi>()
                    .set_comp_selected(a.comp_index(id));
                a.refresh();
            }
        }));
        let _ = d.show();
        d.invoke_start();
        self.comp_dialog = Some(d);
    }

    /// Asks for the compartment of coins or addresses. Nothing is sent.
    fn open_assign(&mut self, what: Assigned) {
        if let Some(d) = self.assign_dialog.take() {
            let _ = d.hide();
        }
        let Some(s) = self.session() else { return };
        let wallet = Rc::downgrade(&s.wallet);
        let d = AssignDialog::new().expect("dialog");
        escape_hides!(d);
        let ids: Vec<CompartmentId> = {
            let w = s.wallet.borrow();
            let (now, what): (BTreeSet<_>, _) = match &what {
                Assigned::Coins(ops) => {
                    d.set_note("No bitcoin is sent and no fee is paid: this only changes which coins Gallium may spend together from now on. What the blockchain already shows does not change.".into());
                    (
                        ops.iter()
                            .filter_map(|op| w.utxo(op))
                            .map(|u| u.compartment)
                            .collect(),
                        many(ops.len(), "coin", "coins"),
                    )
                }
                Assigned::Addresses(ids) => {
                    d.set_note("No bitcoin is sent and no fee is paid. The coins received there follow, now and later, except coins that were assigned to a compartment one by one.".into());
                    (
                        ids.iter().map(|&a| w.addr(a).compartment).collect(),
                        many(ids.len(), "address", "addresses"),
                    )
                }
            };
            d.set_heading(format!("Assign {what} to a compartment").into());
            let names: Vec<&str> = w
                .compartments()
                .iter()
                .filter(|c| now.contains(&c.id))
                .map(|c| c.name.as_str())
                .collect();
            d.set_current(names.join(", ").into());
            d.set_names(vm(w
                .compartments()
                .iter()
                .map(|c| SharedString::from(c.name.as_str()))
                .collect()));
            // The first one it is not in already.
            let other = w.compartments().iter().position(|c| !now.contains(&c.id));
            d.set_chosen(other.unwrap_or(0) as i32);
            w.compartments().iter().map(|c| c.id).collect()
        };
        let weak_d = d.as_weak();
        d.on_assign(with_app!(self.me, |a| {
            let Some(d) = weak_d.upgrade() else { return };
            let _ = d.hide();
            let to = ids.get(d.get_chosen().max(0) as usize);
            if let (Some(w), Some(&to)) = (wallet.upgrade(), to) {
                match &what {
                    Assigned::Coins(ops) => w.borrow_mut().set_utxos_compartment(ops, to),
                    Assigned::Addresses(ids) => w.borrow_mut().set_addresses_compartment(ids, to),
                }
            }
            a.refresh();
        }));
        let _ = d.show();
        self.assign_dialog = Some(d);
    }

    // ------------------------------------------------------------- coins

    pub(super) fn refresh_coins(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let kind = CoinKind::from_index(g.get_coins_kind());
        let filter = self.filter(g.get_coins_filter());
        let search = g.get_coins_search();
        s.coins
            .sort
            .set((g.get_coins_sort_col(), g.get_coins_sort_asc()));
        s.coins.refresh(filter, kind, &search, &self.policy());
        g.set_coins(ModelRc::from(
            s.coins.clone() as Rc<dyn slint::Model<Data = _>>
        ));
        let w = s.wallet.borrow();
        let shown = s.coins.shown();
        let all = w.utxos().count();
        let filtered = filter.is_some() || kind != CoinKind::All || !search.trim().is_empty();
        g.set_coins_filtered(filtered);
        g.set_coins_count(
            format!(
                "{}{}  ·  {}",
                if filtered {
                    format!("{} of ", fmt::count(shown.len() as u64))
                } else {
                    String::new()
                },
                many(all, "coin", "coins"),
                fmt::amount(
                    value(shown.iter().filter_map(|op| w.utxo(op))),
                    self.unit.get()
                )
            )
            .into(),
        );
        drop(w);
        self.refresh_coin_selection();
    }

    /// Same column: the other way; a new one: numbers start largest first.
    pub(super) fn coins_sort(&self, col: i32) {
        let g = self.ui.global::<WalletUi>();
        let asc = if g.get_coins_sort_col() == col {
            !g.get_coins_sort_asc()
        } else {
            !matches!(col, 3 | 4)
        };
        g.set_coins_sort_col(col);
        g.set_coins_sort_asc(asc);
        self.refresh_coins();
    }

    pub(super) fn refresh_coin_selection(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let w = s.wallet.borrow();
        let sel = s.coins.selected.borrow();
        let coins: Vec<&Utxo> = sel.iter().filter_map(|op| w.utxo(op)).collect();
        let shown: BTreeSet<OutPoint> = s.coins.shown().into_iter().collect();
        let total = value(coins.iter().copied());
        let policy = self.policy();
        let free: Vec<&Utxo> = coins
            .iter()
            .copied()
            .filter(|u| w.unavailable(u, &policy).is_none())
            .collect();
        let now = value(free.iter().copied());
        g.set_coins_selected(coins.len() as i32);
        g.set_coins_selected_title(
            format!("{} selected", many(coins.len(), "coin", "coins")).into(),
        );
        g.set_coins_selected_amount(fmt::amount(total, unit).into());
        g.set_coins_selected_note(
            if free.len() == coins.len() {
                String::new()
            } else if free.is_empty() {
                "None of it can be spent now.".to_string()
            } else {
                format!("{} of it can be spent now.", fmt::amount(now, unit))
            }
            .into(),
        );
        g.set_coins_hidden(sel.iter().filter(|op| !shown.contains(op)).count() as i32);
        g.set_coins_shares(vm(shares(&w, &coins, unit)));
        g.set_coins_can_spend(!free.is_empty());
        let (freezable, frozen) = (self.to_freeze(true), self.to_freeze(false));
        g.set_coins_freezable(freezable.len() as i32);
        g.set_coins_unfreezable(frozen.len() as i32);
        g.set_coins_by_address(coins.iter().filter(|u| w.addr(u.addr).frozen).count() as i32);
    }

    /// The selected coins that Freeze (or Unfreeze) changes: not those
    /// frozen with their address.
    fn to_freeze(&self, freeze: bool) -> Vec<OutPoint> {
        let Some(s) = self.session() else {
            return Vec::new();
        };
        let w = s.wallet.borrow();
        s.coins
            .selected
            .borrow()
            .iter()
            .filter_map(|op| w.utxo(op))
            .filter(|u| {
                if freeze {
                    !u.frozen && w.can_build(u.addr)
                } else {
                    w.coin_frozen(&u.outpoint)
                }
            })
            .map(|u| u.outpoint)
            .collect()
    }

    pub(super) fn coins_freeze(&mut self, frozen: bool) {
        let coins = self.to_freeze(frozen);
        let Some(s) = self.session() else { return };
        let mut w = s.wallet.borrow_mut();
        for op in coins {
            w.set_frozen(op, frozen);
        }
    }

    pub(super) fn coins_assign(&mut self) {
        let Some(s) = self.session() else { return };
        let sel: Vec<_> = s.coins.selected.borrow().iter().copied().collect();
        if !sel.is_empty() {
            self.open_assign(Assigned::Coins(sel));
        }
    }

    pub(super) fn coins_spend(&mut self) {
        let Some(s) = self.session() else { return };
        let sel: Vec<_> = s.coins.selected.borrow().iter().copied().collect();
        let first = sel
            .first()
            .and_then(|op| s.wallet.borrow().utxo(op).map(|u| u.compartment));
        self.go_send(first, sel);
    }

    /// No filter and no search. The list is not refreshed.
    fn coins_unfilter(&self) {
        let g = self.ui.global::<WalletUi>();
        g.set_coins_filter(0);
        g.set_coins_kind(0);
        g.set_coins_search("".into());
    }

    pub(super) fn coins_clear_filters(&self) {
        self.coins_unfilter();
        self.refresh_coins();
    }

    /// Every selected coin and no other, wherever it is.
    pub(super) fn coins_show_selected(&self) {
        self.coins_unfilter();
        self.ui
            .global::<WalletUi>()
            .set_coins_kind(CoinKind::SELECTED);
        self.refresh_coins();
    }

    pub(super) fn coins_clear(&self) {
        let Some(s) = self.session() else { return };
        s.coins.set_selection([]);
        let g = self.ui.global::<WalletUi>();
        if g.get_coins_kind() == CoinKind::SELECTED {
            g.set_coins_kind(0);
        }
        self.refresh_coins();
    }

    /// From a coin to the transaction that made it, or its address.
    pub(super) fn coin_action(&mut self, key: &str, action: &str) {
        let Ok(op) = OutPoint::from_str(key) else {
            return;
        };
        let Some(s) = self.session() else { return };
        let addr = s.wallet.borrow().utxo(&op).map(|u| u.addr);
        match action {
            "tx" => {
                let key = s.key;
                self.open_tx_of(key, &op.txid.to_string(), Some(op.vout));
            }
            "address" => self.show_addresses(addr.into_iter().collect()),
            _ => {}
        }
    }

    /// The addresses whose freeze holds selected coins.
    pub(super) fn coins_frozen_addresses(&mut self) {
        let Some(s) = self.session() else { return };
        let ids: BTreeSet<AddrId> = {
            let w = s.wallet.borrow();
            let sel = s.coins.selected.borrow();
            sel.iter()
                .filter_map(|op| w.utxo(op))
                .map(|u| u.addr)
                .filter(|&a| w.addr(a).frozen)
                .collect()
        };
        self.show_addresses(ids);
    }

    // --------------------------------------------------------- addresses

    /// Ten more addresses of the kind listed, for every account; nothing
    /// that would hide them stays set.
    pub(super) fn more_addresses(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let Some(s) = self.session() else { return };
        let change = g.get_addr_kind() == 1;
        if !s.wallet.borrow_mut().derive_more(change, 10) {
            return;
        }
        let filtered = g.get_addr_filtered();
        self.addr_unfilter();
        g.set_addr_show_unused(true);
        self.refresh_addresses();
        self.set_note(if filtered {
            "More addresses added. The search and filters were cleared to show them."
        } else {
            "More addresses added."
        });
    }

    fn addr_unfilter(&self) {
        let g = self.ui.global::<WalletUi>();
        g.set_addr_filter(0);
        g.set_addr_status(0);
        g.set_addr_search("".into());
    }

    pub(super) fn addr_clear_filters(&self) {
        self.addr_unfilter();
        self.refresh_addresses();
    }

    pub(super) fn addr_clear(&self) {
        let Some(s) = self.session() else { return };
        s.addrs.set_selection([]);
        self.refresh_addr_selection(true);
    }

    /// To the Addresses page, with these selected and in view.
    fn show_addresses(&mut self, ids: BTreeSet<AddrId>) {
        let (Some(s), Some(&first)) = (self.session(), ids.first()) else {
            return;
        };
        let g = self.ui.global::<WalletUi>();
        self.addr_unfilter();
        {
            let w = s.wallet.borrow();
            let a = w.addr(first);
            g.set_addr_kind(a.is_change() as i32);
            if ids.len() == 1 {
                // Alone in the list, wherever it would be in it.
                g.set_addr_search(a.address.to_string().into());
            } else {
                g.set_addr_status(AddrStatus::FROZEN);
            }
            if !a.revealed && a.tx_count == 0 {
                g.set_addr_show_unused(true);
            }
        }
        s.addrs.set_selection(ids);
        g.set_tab(TAB_ADDRESSES);
        self.refresh_addresses();
        self.refresh_addr_selection(true);
    }

    /// From the transaction window of the wallet `key` to its address `id`.
    pub(super) fn find_address(&mut self, key: u64, id: i32) {
        let Some(at) = place_of(&self.sessions, key) else {
            return;
        };
        let n = self.sessions[at].wallet.borrow().addresses().len();
        if id < 0 || id as usize >= n {
            return;
        }
        self.switch_to(at);
        self.ui.set_start_active(false);
        self.show_addresses(BTreeSet::from([id as usize]));
    }

    /// The coins of one address, whatever compartment each is in.
    pub(super) fn show_coins_of(&mut self, id: AddrId) {
        let Some(s) = self.session() else { return };
        let address = s.wallet.borrow().addr(id).address.to_string();
        self.coins_unfilter();
        let g = self.ui.global::<WalletUi>();
        g.set_coins_search(address.into());
        g.set_tab(TAB_COINS);
        self.refresh_coins();
    }

    /// The addresses selected, those out of view too.
    fn chosen(&self) -> Vec<AddrId> {
        self.session()
            .map(|s| s.addrs.selected.borrow().iter().copied().collect())
            .unwrap_or_default()
    }

    pub(super) fn addrs_assign(&mut self) {
        let ids = self.chosen();
        if !ids.is_empty() {
            self.open_assign(Assigned::Addresses(ids));
        }
    }

    /// Asks whether to stop watching the one address selected.
    pub(super) fn addr_unwatch(&mut self) {
        let Some(s) = self.session() else { return };
        let [id] = self.chosen()[..] else { return };
        let key = s.key;
        let address = s.wallet.borrow().addr(id).address.to_string();
        self.ask_to_watch(key, &address);
    }

    pub(super) fn addrs_freeze(&mut self, freeze: bool) {
        let ids = self.chosen();
        let Some(s) = self.session() else { return };
        let mut w = s.wallet.borrow_mut();
        for id in ids {
            if w.can_build(id) && w.addr(id).frozen != freeze {
                w.set_address_frozen(id, freeze);
            }
        }
    }

    /// The panel below the list: one address, or what several add up to.
    /// With `load_label` the label being edited is dropped, as it is when
    /// the panel turns to another address.
    pub(super) fn refresh_addr_selection(&self, load_label: bool) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let w = s.wallet.borrow();
        let n = w.addresses().len();
        s.addrs.selected.borrow_mut().retain(|&a| a < n);
        let sel = s.addrs.selected.borrow();
        let was = g.get_addr_selected_id();
        let id = match (sel.len(), sel.first()) {
            (0, _) | (_, None) => -1,
            (1, Some(&a)) => a as i32,
            (_, Some(&a)) if was < 0 || !sel.contains(&(was as usize)) => a as i32,
            _ => was,
        };
        g.set_addr_selected_id(id);
        g.set_addr_selected_count(sel.len() as i32);
        g.set_addr_selected_title(
            format!("{} selected", many(sel.len(), "address", "addresses")).into(),
        );
        g.set_addr_selected_hidden(s.addrs.hidden() as i32);
        g.set_addr_selected_spendable(
            sel.iter().all(|&a| w.can_build(a)) && sel.iter().any(|&a| s.addrs.has_coins(a)),
        );
        g.set_addr_selected_exportable(sel.iter().any(|&a| w.can_export_key(a)));
        let frozen = |f: bool| {
            sel.iter()
                .filter(|&&a| w.can_build(a) && w.addr(a).frozen == f)
                .count() as i32
        };
        g.set_addr_freezable(frozen(false));
        g.set_addr_unfreezable(frozen(true));
        let coins: Vec<&Utxo> = w.utxos().filter(|u| sel.contains(&u.addr)).collect();
        g.set_addr_selected_coins(coins.len() as i32);
        g.set_addr_shares(vm(shares(&w, &coins, unit)));
        let balance = fmt::amount(value(coins.iter().copied()), unit);
        g.set_addr_selected_balance(balance.as_str().into());
        if id < 0 {
            return;
        }
        let a = w.addr(id as usize);
        let kc = &w.keychains()[a.keychain as usize];
        let address = fmt::shown(a.address.to_string());
        g.set_addr_selected_lines(vm(addr_lines(&address, 16)));
        g.set_addr_selected_address(address.into());
        g.set_addr_selected_change(a.is_change());
        g.set_addr_selected_frozen(a.frozen);
        let comp = w.compartment(a.compartment);
        g.set_addr_selected_comp(comp.map(|c| c.name.as_str()).unwrap_or("?").into());
        g.set_addr_selected_color(comp.map(|c| fmt::rgb(c.color)).unwrap_or_default());
        g.set_addr_selected_facts(vm(vec![
            field("Balance", balance),
            field("Transactions", fmt::count(a.tx_count as u64)),
            field("Type", a.script_type.label()),
            field("Account", kc.origin()),
            field("Path", a.path_string()),
        ]));
        let elsewhere: Vec<&Utxo> = coins
            .iter()
            .copied()
            .filter(|u| u.compartment != a.compartment)
            .collect();
        g.set_addr_elsewhere(
            if sel.len() != 1 || elsewhere.is_empty() {
                String::new()
            } else {
                let to: Vec<String> = shares(&w, &elsewhere, unit)
                    .iter()
                    .map(|c| c.name.to_string())
                    .collect();
                format!(
                    "{} received here {} assigned to {}.",
                    many(elsewhere.len(), "coin", "coins"),
                    if elsewhere.len() == 1 { "is" } else { "are" },
                    to.join(", ")
                )
            }
            .into(),
        );
        if load_label || id != was {
            g.set_addr_label(a.label.as_str().into());
        }
    }
}

/// The compartment to pay from with `coins`: `comp` if any is in it.
pub(super) fn paying(w: &Wallet, coins: &[OutPoint], comp: CompartmentId) -> CompartmentId {
    let of: Vec<_> = coins
        .iter()
        .filter_map(|op| w.utxo(op))
        .map(|u| u.compartment)
        .collect();
    if of.contains(&comp) {
        comp
    } else {
        of.first().copied().unwrap_or(comp)
    }
}

/// The coins of `from` that a payment may use now.
pub(super) fn spendable_on(
    w: &Wallet,
    from: &BTreeSet<AddrId>,
    policy: &SendPolicy,
) -> Vec<OutPoint> {
    w.utxos()
        .filter(|u| from.contains(&u.addr))
        .filter(|u| w.unavailable(u, policy).is_none())
        .map(|u| u.outpoint)
        .collect()
}
