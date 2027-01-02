//! The transaction window: what was received, paid or moved, what became of
//! it, the flow, and the technical details folded below.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Weak;
use std::str::FromStr;

use bitcoin::Txid;
use gallium_core::builder::{SendPolicy, Unavailable};
use gallium_core::types::CompartmentId;
use gallium_core::wallet::{Flow, FlowItem, Owner, TxSummary, Wallet};
use slint::{ComponentHandle, SharedString};

use super::{App, field, flow_cards, vm, wallet_of};
use crate::fmt::{self, Unit};
use crate::models::{self, HistoryKind};
use crate::{Field, TxDialog};

/// An open transaction window.
pub(super) struct TxWindow {
    pub(super) dialog: TxDialog,
    /// Its wallet (`Session::key`).
    pub(super) wallet: u64,
    txid: Txid,
    /// The flow was drawn in it.
    unit: Unit,
    /// The wallet's version it shows.
    seen: u64,
}

/// What became of a transaction that is not simply confirmed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Outcome {
    text: String,
    /// The one that took its place.
    other: Option<Txid>,
}

fn outcome(w: &Wallet, s: &TxSummary, policy: &SendPolicy) -> Outcome {
    let other = w.spent_instead(&s.txid);
    let uncounted = "It does not count in your balance.";
    if let Some(by) = s.replaced_by {
        let what = if other.is_none() {
            "It was built on a transaction that was replaced."
        } else if models::replaced_by_cancel(w, s) {
            "Cancelled: a transaction that pays the coins back to you took its place."
        } else {
            "Replaced by one with a higher fee."
        };
        // Until then a miner can still take either.
        let open = w.summary(&by).is_some_and(|r| r.height.is_none());
        let open = if open {
            " The replacement is not confirmed yet: until it is, this one could still go through."
        } else {
            ""
        };
        return Outcome {
            text: format!("{what} {uncounted}{open}"),
            other: Some(by),
        };
    }
    if s.conflicted {
        let what = if other.is_some() {
            "Another transaction spent the same coins."
        } else {
            "It was built on a transaction whose coins another one spent."
        };
        return Outcome {
            text: format!("{what} {uncounted}"),
            other,
        };
    }
    if s.height.is_some() {
        return Outcome::default();
    }
    let text = if s.server_dropped {
        let cancel = if w.bump_options(&s.txid).replace {
            " To use them for something else, cancel it."
        } else {
            ""
        };
        format!(
            "No server has this transaction now. It may still go through, so its coins are kept for it, and paying again could pay twice.{cancel}"
        )
    } else {
        let mut coins = w.utxos().filter(|u| u.outpoint.txid == s.txid).peekable();
        let received = HistoryKind::Received.has(s) && coins.peek().is_some();
        let why: Vec<_> = coins.map(|u| w.unavailable(u, policy)).collect();
        let spend = if !received {
            ""
        } else if why.iter().all(|y| y.is_none()) {
            " You can spend it already."
        } else if why.contains(&Some(Unavailable::Unconfirmed)) {
            " You can spend it once it is confirmed."
        } else if why.iter().all(|y| *y == Some(Unavailable::Frozen)) {
            " Its coins are frozen."
        } else {
            ""
        };
        format!("Waiting to be confirmed in a block.{spend}")
    };
    Outcome { text, other: None }
}

fn names(w: &Wallet, comps: &[CompartmentId]) -> String {
    let names: Vec<_> = comps
        .iter()
        .filter_map(|c| w.compartment(*c).map(|c| c.name.as_str()))
        .collect();
    names.join(", ")
}

fn fee_text(s: &TxSummary) -> String {
    match s.fee {
        Some(f) => format!(
            "{} · {:.1} sat/vB",
            fmt::sats(f),
            f as f64 / s.vsize.max(1) as f64
        ),
        None => "not known".into(),
    }
}

/// The figures on top, by what the transaction did, and a word on them.
/// For a payment all from this wallet they add up: to others, and the fee,
/// are what left it.
fn sums(w: &Wallet, s: &TxSummary, flow: &Flow, unit: Unit) -> (Vec<Field>, &'static str) {
    let mine = |i: &&FlowItem| matches!(i.owner, Owner::Mine { .. });
    let total = |items: Vec<&FlowItem>| {
        items
            .iter()
            .filter_map(|i| i.amount)
            .fold(0u64, |a, v| a.saturating_add(v))
    };
    let spent = total(flow.inputs.iter().filter(mine).collect());
    let back = total(flow.outputs.iter().filter(mine).collect());
    let others = total(flow.outputs.iter().filter(|i| !mine(i)).collect());
    let ours = flow.inputs.iter().filter(mine).count();
    let parts = w.tx_parts(&s.txid).unwrap_or_default();
    let change = back.saturating_sub(parts.to_self);
    let amount = |k: &str, v: u64| field(k, fmt::amount(v, unit));

    if ours == 0 {
        let key = match (s.conflicted, s.height) {
            (true, _) => "Amount",
            (_, None) => "Amount coming in",
            _ => "Amount received",
        };
        let to = if parts.to.is_empty() {
            &s.compartments
        } else {
            &parts.to
        };
        let note = if s.conflicted {
            ""
        } else {
            "The whole amount is yours: the network fee is not taken from it."
        };
        return (vec![amount(key, back), field("To", names(w, to))], note);
    }
    let mut v = Vec::new();
    if ours < flow.inputs.len() {
        // Others paid in too: who paid whom, and the fee, cannot be told.
        v.push(amount("Your coins spent", spent));
        v.push(amount("Back to your wallet", back));
        if !s.conflicted {
            v.push(if back >= spent {
                amount("Wallet balance increased by", back - spent)
            } else {
                amount("Wallet balance decreased by", spent - back)
            });
        }
        return (
            v,
            "Others paid into this transaction too, so who paid whom cannot be told.",
        );
    }
    if others > 0 {
        let key = match parts.recipients {
            0 => "To others".to_string(),
            1 => "To the recipient".to_string(),
            n => format!("To {n} recipients"),
        };
        v.push(amount(&key, others));
        if parts.to_self > 0 {
            v.push(amount("To yourself", parts.to_self));
        }
        if change > 0 {
            v.push(amount("Change returned", change));
        }
        v.push(field("Network fee", fee_text(s)));
        if !s.conflicted {
            v.push(amount("Left the wallet", spent.saturating_sub(back)));
        }
        return (v, "");
    }
    if parts.to_self > 0 {
        v.push(amount("Moved", parts.to_self));
    } else {
        v.push(amount("Back to your wallet", back));
    }
    if parts.to.is_empty() || parts.to == parts.from {
        v.push(field("Compartment", names(w, &parts.from)));
    } else {
        v.push(field("From", names(w, &parts.from)));
        v.push(field("To", names(w, &parts.to)));
    }
    v.push(field("Network fee", fee_text(s)));
    (v, "")
}

fn details(w: &Wallet, s: &TxSummary) -> Option<Vec<Field>> {
    let t = w.tx(&s.txid)?;
    Some(vec![
        field(
            "Block",
            match s.height {
                Some(h) => fmt::count(h as u64),
                None => "none".into(),
            },
        ),
        field("Size", format!("{} vB", fmt::count(s.vsize as u64))),
        field("Network fee", fee_text(s)),
        // What the transaction says of itself, not what can be done now.
        field(
            "Signals RBF",
            if t.tx.is_explicitly_rbf() {
                "yes"
            } else {
                "no"
            },
        ),
        field("Compartments", names(w, &s.compartments)),
        field(
            "Known from",
            if t.ours {
                "sent from this wallet"
            } else {
                "the server"
            },
        ),
    ])
}

/// Everything that can change while the window is open; not the label, which
/// may be being typed.
fn fill(d: &TxDialog, w: &Wallet, txid: &Txid, flow: &Flow, unit: Unit, policy: &SendPolicy) {
    let Some(s) = w.summary(txid) else { return };
    let told = models::tell(w, s, unit);
    d.set_heading(told.happened.into());
    d.set_arrow(told.icon.into());
    d.set_about(format!("{} UTC  ·  {}", fmt::date(s.time), w.name).into());
    let (status, state) = models::status(w, s);
    let counted = s.replaced_by.is_none() && !s.conflicted && s.height.is_some();
    d.set_status(
        if counted {
            let one = w.confirmations(s.height) == 1 && state == 2;
            format!("{status} confirmation{}", if one { "" } else { "s" })
        } else {
            status
        }
        .into(),
    );
    d.set_state(state);
    let o = outcome(w, s, policy);
    d.set_outcome(o.text.into());
    d.set_other(o.other.map(|t| t.to_string()).unwrap_or_default().into());
    d.set_other_text(
        if s.replaced_by.is_some() {
            "Show the replacement"
        } else {
            "Show the other transaction"
        }
        .into(),
    );
    let (figures, note) = sums(w, s, flow, unit);
    d.set_sums(vm(figures));
    d.set_sums_note(note.into());
    d.set_fields(vm(details(w, s).unwrap_or_default()));
    d.set_mixed(s.mixed);
    let b = w.bump_options(txid);
    d.set_bump(b.replace as i32 + 2 * b.cpfp as i32);
}

impl App {
    pub(super) fn open_tx(&mut self, txid: &str) {
        if let Some(key) = self.session().map(|s| s.key) {
            self.open_tx_of(key, txid, None);
        }
    }

    /// The window of a transaction of the wallet `key`, its output `mark`
    /// marked.
    pub(super) fn open_tx_of(&mut self, key: u64, txid: &str, mark: Option<u32>) {
        let Ok(txid) = Txid::from_str(txid) else {
            return;
        };
        self.tx_windows.retain(|t| t.dialog.window().is_visible());
        let Some(s) = wallet_of(&self.sessions, key) else {
            return;
        };
        let unit = self.unit.get();
        let w = s.wallet.borrow();
        let (Some(wtx), Some(sum), Some(mut flow)) = (w.tx(&txid), w.summary(&txid), w.flow(&txid))
        else {
            return;
        };
        let d = TxDialog::new().expect("dialog");
        escape_hides!(d);
        d.window().set_size(slint::LogicalSize::new(980.0, 700.0));
        d.set_window_title(format!("Transaction {}", fmt::short(&txid.to_string())).into());
        d.set_txid(txid.to_string().into());
        d.set_raw(bitcoin::consensus::encode::serialize_hex(&wtx.tx).into());
        d.set_label(models::label(sum).into());
        fill(&d, &w, &txid, &flow, unit, &self.policy());
        d.set_warnings(vm(self
            .intel
            .warnings(&flow)
            .into_iter()
            .map(SharedString::from)
            .collect()));
        // Back to an address it spent from is change, as `Wallet::tx_parts`
        // has it.
        let from: BTreeSet<_> = flow
            .inputs
            .iter()
            .filter_map(|i| match i.owner {
                Owner::Mine { addr, .. } => Some(addr),
                Owner::External => None,
            })
            .collect();
        for o in &mut flow.outputs {
            if let Owner::Mine { addr, change, .. } = &mut o.owner {
                *change |= from.contains(addr);
            }
        }
        let (ins, mut outs) = flow_cards(&w, &flow, unit, &self.intel);
        if let Some(card) = mark.and_then(|i| outs.get_mut(i as usize)) {
            card.marked = true;
        }
        d.set_inputs(vm(ins));
        d.set_outputs(vm(outs));
        d.on_copy(with_app!(self.me, |a, text: SharedString| a.copy(text.as_str())));
        d.on_watch(with_app!(self.me, |a, text: SharedString| a
            .ask_to_watch(key, text.as_str())));
        d.on_find_address(with_app!(self.me, |a, id: i32| a.find_address(key, id)));
        d.on_show_address(with_app!(self.me, |a, id: i32| a.show_flow_address(key, id)));
        d.on_show_tx(with_app!(self.me, |a, other: SharedString| a.open_tx_of(
            key,
            other.as_str(),
            None
        )));
        d.on_explore(with_app!(self.me, |a| a.open_explorer(key, Some(txid))));
        let weak_d = d.as_weak();
        d.on_save_label(with_app!(self.me, |a| {
            if let (Some(s), Some(d)) = (wallet_of(&a.sessions, key), weak_d.upgrade()) {
                s.wallet
                    .borrow_mut()
                    .set_tx_label(txid, d.get_label().trim());
            }
        }));
        let weak_d = d.as_weak();
        d.on_bump_fee(with_app!(self.me, |a, mode: SharedString| {
            if let Some(d) = weak_d.upgrade() {
                let _ = d.hide();
            }
            a.open_bump(key, &txid.to_string(), mode.as_str());
        }));
        let seen = w.version();
        drop(w);
        let _ = d.show();
        self.tx_windows.push(TxWindow {
            dialog: d,
            wallet: key,
            txid,
            unit,
            seen,
        });
    }

    /// The open transaction windows say what is so now.
    /// Closes those of transactions their wallet does not have any more.
    pub(super) fn close_lost_tx_windows(&mut self) {
        self.tx_windows.retain(|t| {
            let stays = wallet_of(&self.sessions, t.wallet)
                .is_some_and(|s| s.wallet.borrow().tx(&t.txid).is_some());
            if !stays {
                let _ = t.dialog.hide();
            }
            stays
        });
    }

    pub(super) fn refresh_tx_windows(&mut self) {
        let policy = self.policy();
        for t in &mut self.tx_windows {
            let Some(s) = wallet_of(&self.sessions, t.wallet) else {
                continue;
            };
            let w = s.wallet.borrow();
            if w.version() == t.seen || !t.dialog.window().is_visible() {
                continue;
            }
            t.seen = w.version();
            if let Some(flow) = w.flow(&t.txid) {
                fill(&t.dialog, &w, &t.txid, &flow, t.unit, &policy);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{Amount, Transaction};

    use super::*;

    fn figures(w: &Wallet, t: &Transaction) -> Vec<(String, String)> {
        let id = t.compute_txid();
        let flow = w.flow(&id).unwrap();
        let (v, _) = sums(w, w.summary(&id).unwrap(), &flow, Unit::Sat);
        v.into_iter()
            .map(|f| (f.key.into(), f.value.into()))
            .collect()
    }

    fn is(got: Vec<(String, String)>, want: &[(&str, &str)]) {
        let got: Vec<_> = got.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        assert_eq!(got, want);
    }

    /// The figures on top, by what the transaction did: those of a payment
    /// add up to what left the wallet.
    #[test]
    fn figures_by_direction() {
        let (w, [got, moved, paid]) = crate::models::tests::sample();
        is(
            figures(&w, &got),
            &[("Amount coming in", "100 000 sat"), ("To", "Default")],
        );
        let rate = |t: &Transaction, fee: u64| {
            let rate = fee as f64 / t.vsize() as f64;
            format!("{fee} sat · {rate:.1} sat/vB")
        };
        is(
            figures(&w, &moved),
            &[
                ("Moved", "30 000 sat"),
                ("From", "Default"),
                ("To", "Savings"),
                ("Network fee", &rate(&moved, 500)),
            ],
        );
        is(
            figures(&w, &paid),
            &[
                ("To 2 recipients", "30 000 sat"),
                ("Change returned", "39 000 sat"),
                ("Network fee", &rate(&paid, 500)),
                ("Left the wallet", "30 500 sat"),
            ],
        );
    }

    /// A payment taken back: it says so, leads to what replaced it, and no
    /// longer says that anything left the wallet.
    #[test]
    fn what_became_of_it() {
        let (mut w, [got, moved, paid]) = crate::models::tests::sample();
        let of = |w: &Wallet, t: &Transaction| {
            let s = w.summary(&t.compute_txid()).unwrap();
            outcome(w, s, &SendPolicy::default())
        };
        let waits = of(&w, &paid);
        assert_eq!(waits.text, "Waiting to be confirmed in a block.");
        assert_eq!(waits.other, None);

        let mut back = paid.clone();
        back.output = vec![paid.output[2].clone()];
        back.output[0].value = Amount::from_sat(68_000);
        w.record_own(&back, &[moved.output[1].clone()], 4);
        let o = of(&w, &paid);
        assert!(o.text.starts_with("Cancelled: "), "{}", o.text);
        assert!(o.text.contains("could still go through"), "{}", o.text);
        assert_eq!(o.other, Some(back.compute_txid()));
        assert!(
            figures(&w, &paid)
                .iter()
                .all(|(k, _)| k != "Left the wallet")
        );
        assert_eq!(of(&w, &back).other, None);
        assert_eq!(of(&w, &got).other, None);
    }
}
