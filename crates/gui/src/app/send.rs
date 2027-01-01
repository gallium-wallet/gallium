//! The Send page: its form, the live preview beside it and the coin picker,
//! which Review opens too. Preview, picker and Review all get their figures
//! from the builder's own plan (`Wallet::estimate`).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::{Rc, Weak};
use std::str::FromStr;

use bitcoin::{Address, Amount, OutPoint};
use gallium_core::builder::{
    BuildError, CoinChoice, Draft, Estimate, Recipient, SendPolicy, SendRequest, Unavailable,
};
use gallium_core::types::{CompartmentId, MAX_FEE_RATE};
use gallium_core::wallet::{AddrId, Owner, Utxo, Wallet};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use super::{App, TAB_SEND, fee_of, field, place_of, vm};
use crate::fmt::{self, Unit};
use crate::{CoinPickerDialog, Field, PickRow, PreviewCoin, WalletUi};

/// `WalletUi.send-fee-kind`: the rate typed by the user.
const CUSTOM: i32 = 3;
/// Coins shown in the preview before "Show all".
const FEW: usize = 3;

/// The coin picker: a selection of its own until it is used.
pub(super) struct Picker {
    pub(super) dialog: CoinPickerDialog,
    /// The wallet tab (`Session::key`) it chooses for.
    session: u64,
    /// Opened from Review: the payment reviewed. From Send: the form's.
    request: Option<SendRequest>,
    selected: RefCell<BTreeSet<OutPoint>>,
    /// What each row stands for: a coin, or the shown ones of an address.
    rows: RefCell<Vec<Vec<OutPoint>>>,
    model: Rc<VecModel<PickRow>>,
    /// Selected coins that are gone from the wallet since.
    gone: Cell<usize>,
}

fn n_coins(n: usize) -> String {
    format!("{n} coin{}", if n == 1 { "" } else { "s" })
}

/// The builder's own order: confirmed first, then largest.
fn in_order(w: &Wallet, coins: impl IntoIterator<Item = OutPoint>) -> Vec<OutPoint> {
    let mut v: Vec<&Utxo> = coins.into_iter().filter_map(|op| w.utxo(&op)).collect();
    v.sort_by_key(|u| {
        let value = std::cmp::Reverse(u.txout.value);
        (u.height.is_none(), value, u.outpoint)
    });
    v.into_iter().map(|u| u.outpoint).collect()
}

fn why_not(u: Unavailable) -> String {
    match u {
        Unavailable::Frozen => "frozen".into(),
        Unavailable::Watched => "watched only, no key here".into(),
        Unavailable::Immature(from) => format!("newly mined, from block {from} on"),
        Unavailable::Unconfirmed => "waiting for a confirmation".into(),
    }
}

/// What the wallet has less of after `d` (more, if negative); `None` when
/// it spends nothing of ours, or an amount is not known.
pub(super) fn balance_change(d: &Draft) -> Option<i64> {
    let mine = |items: &[gallium_core::wallet::FlowItem]| -> Option<i64> {
        items
            .iter()
            .filter(|i| matches!(i.owner, Owner::Mine { .. }))
            .map(|i| i.amount.and_then(|a| i64::try_from(a).ok()))
            .sum()
    };
    d.flow
        .inputs
        .iter()
        .any(|i| matches!(i.owner, Owner::Mine { .. }))
        .then(|| Some(mine(&d.flow.inputs)? - mine(&d.flow.outputs)?))
        .flatten()
}

/// The title of a review and its figures, side by side.
pub(super) fn review_sums(d: &Draft, unit: Unit) -> (&'static str, Vec<Field>) {
    let Some(less) = balance_change(d) else {
        return (
            "Review transaction",
            vec![field("Sending out", fmt::amount(d.external_amount, unit))],
        );
    };
    let to_self: u64 = d
        .flow
        .outputs
        .iter()
        .filter(|o| matches!(o.owner, Owner::Mine { change: false, .. }))
        .filter_map(|o| o.amount)
        .sum();
    let mut sums = Vec::new();
    if d.external_amount > 0 {
        sums.push(field("To others", fmt::amount(d.external_amount, unit)));
    }
    if to_self > 0 {
        sums.push(field("To yourself", fmt::amount(to_self, unit)));
    }
    let replaceable = if d.psbt.unsigned_tx.is_explicitly_rbf() {
        "replaceable"
    } else {
        "not replaceable"
    };
    sums.push(field(
        &format!("Fee · {:.0} vB · {replaceable}", d.vsize),
        format!("{} · {:.1} sat/vB", fmt::sats(d.fee), d.fee_rate),
    ));
    sums.push(field(
        if less < 0 {
            "Wallet balance increases by"
        } else {
            "Wallet balance decreases by"
        },
        fmt::amount(less.unsigned_abs(), unit),
    ));
    let title = if d.external_amount > 0 {
        "Review payment"
    } else {
        "Review transfer to yourself"
    };
    (title, sums)
}

/// Pasted lines, which a one-line field joins with spaces, as lines again:
/// each address or link starts one.
fn payment_lines(text: &str) -> String {
    let starts = |word: &str| {
        let word = word.split(',').next().unwrap_or_default();
        gallium_core::uri::is_uri(word)
            || Address::<bitcoin::address::NetworkUnchecked>::from_str(word).is_ok()
    };
    let mut out = String::new();
    for line in text.lines() {
        for (i, word) in line.split_whitespace().enumerate() {
            if !out.is_empty() {
                out.push(if i == 0 || starts(word) { '\n' } else { ' ' });
            }
            out.push_str(word);
        }
    }
    out
}

/// Several payments, by the text alone (a link with parameters is one,
/// commas and all).
fn is_many(text: &str) -> bool {
    let text = text.trim();
    let link = gallium_core::uri::is_uri(text) && text.contains('?');
    text.lines().filter(|l| !l.trim().is_empty()).count() > 1 || (text.contains(',') && !link)
}

/// A typed rate: 0 when it is none.
fn typed_rate(s: &str) -> f32 {
    s.trim()
        .replace(',', ".")
        .parse::<f32>()
        .ok()
        .filter(|r| (1.0..=MAX_FEE_RATE as f32).contains(r))
        .unwrap_or(0.0)
}

pub(super) fn rate_text(r: f64) -> String {
    let s = format!("{r:.1}");
    s.strip_suffix(".0").unwrap_or(&s).to_string()
}

fn available_text(
    w: &Wallet,
    comp: CompartmentId,
    name: &str,
    policy: &SendPolicy,
    unit: Unit,
) -> String {
    let (mut ok, mut frozen, mut waiting) = (0u64, 0u64, 0u64);
    for u in w.utxos().filter(|u| u.compartment == comp) {
        let v = u.txout.value.to_sat();
        match w.unavailable(u, policy) {
            None => ok += v,
            Some(Unavailable::Frozen) => frozen += v,
            Some(Unavailable::Unconfirmed | Unavailable::Immature(_)) => waiting += v,
            Some(Unavailable::Watched) => {}
        }
    }
    let mut text = format!("{} available in {name}", fmt::amount(ok, unit));
    let mut extra = Vec::new();
    if waiting > 0 {
        extra.push(format!("{} waiting", fmt::amount(waiting, unit)));
    }
    if frozen > 0 {
        extra.push(format!("{} frozen", fmt::amount(frozen, unit)));
    }
    if !extra.is_empty() {
        text += &format!(" (+{})", extra.join(", "));
    }
    text
}

impl App {
    /// Why a payment cannot be built, in the user's unit and with what can
    /// be done about it.
    fn build_problem(&self, e: &BuildError, w: &Wallet, coins: &CoinChoice) -> String {
        let unit = self.unit.get();
        match (e, coins) {
            (BuildError::Insufficient { needed, available }, CoinChoice::Manual(v)) => format!(
                "The chosen coins are not enough ({}): {} needed with the fee, {} chosen. Choose more coins, pay less, or use automatic selection.",
                n_coins(v.len()),
                fmt::amount(*needed, unit),
                fmt::amount(*available, unit)
            ),
            (BuildError::Insufficient { needed, available }, CoinChoice::Auto) => format!(
                "Not enough: {} needed with the fee, {} available in this compartment.",
                fmt::amount(*needed, unit),
                fmt::amount(*available, unit)
            ),
            (BuildError::NoCoins, CoinChoice::Auto) => {
                "This compartment has no coins to spend now.".into()
            }
            (BuildError::UnknownCoin(_), _) => {
                "A chosen coin is no longer in the wallet: it was spent. Edit the coins.".into()
            }
            (
                BuildError::Frozen(op)
                | BuildError::Watched(op)
                | BuildError::Immature(op, _)
                | BuildError::Unconfirmed(op),
                _,
            ) => match w.utxo(op) {
                Some(u) => format!(
                    "A chosen coin of {} cannot be spent now ({}). Edit the coins.",
                    fmt::amount(u.txout.value.to_sat(), unit),
                    w.unavailable(u, &self.policy())
                        .map(why_not)
                        .unwrap_or_default()
                ),
                None => e.to_string(),
            },
            _ => {
                let e = e.to_string();
                let mut c = e.chars();
                c.next()
                    .map(|f| f.to_uppercase().chain(c).collect::<String>() + ".")
                    .unwrap_or_default()
            }
        }
    }

    fn mixing_confirmed(&self) -> bool {
        let g = self.ui.global::<WalletUi>();
        g.get_send_allow_mixing() && g.get_send_mix_confirm().trim() == "MIX"
    }

    /// The payment the form asks for.
    fn send_request(&self, w: &Wallet, chosen: &[OutPoint]) -> Result<SendRequest, String> {
        let g = self.ui.global::<WalletUi>();
        Ok(SendRequest {
            compartment: self.comp_at(g.get_send_comp()),
            coins: if chosen.is_empty() {
                CoinChoice::Auto
            } else {
                CoinChoice::Manual(chosen.to_vec())
            },
            recipients: self.send_recipients(w, true)?,
            fee_rate: g.get_send_fee_rate() as f64,
            rbf: g.get_send_rbf(),
            allow_mixing: self.mixing_confirmed(),
            policy: SendPolicy {
                change_outputs: g.get_send_change_outputs().clamp(1, 8) as u32,
                ..self.policy()
            },
        })
    }

    /// Parses the Send form. With `require_amount` false (live checking), a
    /// single recipient without an amount is accepted.
    fn send_recipients(&self, w: &Wallet, require_amount: bool) -> Result<Vec<Recipient>, String> {
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let to = g.get_send_to();
        let lines: Vec<&str> = to
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let payee = |s: &str| gallium_core::uri::payee(s, w.network());
        // A link's own amount is the one to pay, or none is paid.
        let agrees = |asked: Option<Amount>, amount: Option<Amount>| match asked {
            Some(a) if amount != Some(a) => Err(format!(
                "the link asks for {}, not this amount",
                fmt::amount(a.to_sat(), unit)
            )),
            _ => Ok(()),
        };
        match lines.as_slice() {
            [] => Err(String::new()),
            [one] if !g.get_send_many() && !is_many(one) => {
                let (address, asked) = payee(one)?;
                let amount = if g.get_send_max() {
                    None
                } else {
                    let a = g.get_send_amount();
                    if a.trim().is_empty() {
                        if require_amount {
                            return Err("Enter an amount, or tick Max.".into());
                        }
                        return Ok(vec![Recipient {
                            address,
                            amount: None,
                        }]);
                    }
                    Some(Amount::from_sat(
                        fmt::parse_amount(&a, unit)
                            .ok_or_else(|| format!("invalid amount \"{a}\""))?,
                    ))
                };
                agrees(asked, amount)?;
                Ok(vec![Recipient { address, amount }])
            }
            many => many
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    let (a, v) = gallium_core::uri::payment_line(l)
                        .ok_or(format!("line {}: expected \"address, amount\"", i + 1))?;
                    let at = |e| format!("line {}: {e}", i + 1);
                    let (address, asked) = payee(a).map_err(at)?;
                    let v = v.trim();
                    let amount = if v == "!" {
                        None
                    } else {
                        Some(Amount::from_sat(
                            fmt::parse_amount(v, unit)
                                .ok_or(format!("line {}: invalid amount \"{v}\"", i + 1))?,
                        ))
                    };
                    agrees(asked, amount).map_err(at)?;
                    Ok(Recipient { address, amount })
                })
                .collect(),
        }
    }

    pub(super) fn refresh_send(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        // The demo chain's timer runs while the picture is taken.
        #[cfg(feature = "screenshot")]
        if self.pictured.get() {
            return;
        }
        if !g.get_send_many() && is_many(&g.get_send_to()) {
            g.set_send_to(payment_lines(&g.get_send_to()).into());
            g.set_send_many(true);
        }
        self.apply_payment_link();
        self.refresh_fees();
        {
            let w = s.wallet.borrow();
            self.refresh_spend_from(&w, &s.send_coins);
            self.refresh_check(&w);
            self.refresh_preview(&w, &s.send_coins);
        }
        self.refresh_picker();
    }

    /// The rates offered, and the one in use.
    fn refresh_fees(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let est = s.client.fee_estimates();
        let kind = g.get_send_fee_kind();
        if kind == CUSTOM {
            g.set_send_fee_rate(typed_rate(&g.get_send_fee_custom()));
        } else {
            g.set_send_fee_rate(fee_of(&est, kind) as f32);
        }
        let mut rates: Vec<SharedString> = (0..CUSTOM)
            .map(|i| format!("{} sat/vB", rate_text(fee_of(&est, i))).into())
            .collect();
        rates.push(match typed_rate(&g.get_send_fee_custom()) {
            r if r > 0.0 => format!("{} sat/vB", rate_text(r as f64)).into(),
            _ => "your own rate".into(),
        });
        g.set_fee_rates(vm(rates));
        // The server is asked for 24, 6 and 2 blocks (`update_fees`).
        g.set_fee_waits(vm(["~4 h", "~1 h", "~20 min", ""]
            .map(SharedString::from)
            .to_vec()));
        g.set_fee_note(if kind == CUSTOM && g.get_send_fee_rate() < 1.0 {
            format!("Enter a rate between 1 and {MAX_FEE_RATE} sat/vB.").into()
        } else if !s.client.fees_known() {
            "The server has given no estimates: these rates are Gallium's own defaults.".into()
        } else if !s.client.connected() {
            "Not connected: these rates may be out of date.".into()
        } else {
            SharedString::new()
        });
        let n = g.get_send_change_outputs();
        g.set_send_advanced_text(
            format!(
                "{} · {n} change output{}",
                if g.get_send_rbf() {
                    "Replaceable"
                } else {
                    "Not replaceable"
                },
                if n == 1 { "" } else { "s" }
            )
            .into(),
        );
    }

    fn refresh_spend_from(&self, w: &Wallet, chosen: &[OutPoint]) {
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let comp = self.comp_at(g.get_send_comp());
        let name = w
            .compartment(comp)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        g.set_send_comp_name(name.as_str().into());
        if g.get_send_switch_to().is_empty() {
            g.set_send_comp_shown(g.get_send_comp());
        }
        g.set_send_spendable(available_text(w, comp, &name, &self.policy(), unit).into());
        let manual = !chosen.is_empty();
        g.set_send_manual(manual);
        let coins: Vec<_> = chosen.iter().filter_map(|op| w.utxo(op)).collect();
        if manual {
            let sum: u64 = coins.iter().map(|u| u.txout.value.to_sat()).sum();
            g.set_send_coins_title(format!("{} chosen", n_coins(chosen.len())).into());
            g.set_send_coins_text(
                format!("{} · All of them will be spent.", fmt::amount(sum, unit)).into(),
            );
        } else {
            g.set_send_coins_title("Automatic".into());
            g.set_send_coins_text(format!("Gallium chooses coins from {name} only.").into());
        }
        let mixing = coins.iter().any(|u| u.compartment != comp);
        g.set_send_mixing_needed(mixing);
        g.set_send_mixing_open(mixing && !self.mixing_confirmed());
    }

    /// The line under "Pay to".
    fn refresh_check(&self, w: &Wallet) {
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        match self.send_recipients(w, false) {
            Ok(r) => {
                let total: u64 = r.iter().filter_map(|r| r.amount).map(|a| a.to_sat()).sum();
                let max = r.iter().any(|r| r.amount.is_none());
                let text = if r.len() == 1 {
                    let a = &r[0].address;
                    let kind = match a.address_type() {
                        Some(bitcoin::AddressType::P2pkh) => "legacy",
                        Some(bitcoin::AddressType::P2sh) => "script hash",
                        Some(bitcoin::AddressType::P2wpkh) => "native segwit",
                        Some(bitcoin::AddressType::P2wsh) => "segwit script",
                        Some(bitcoin::AddressType::P2tr) => "taproot",
                        _ => "address",
                    };
                    let own = w
                        .addr_by_spk(&a.script_pubkey())
                        .map(|o| {
                            format!(
                                " · your own address ({})",
                                w.compartment(o.compartment)
                                    .map(|c| c.name.as_str())
                                    .unwrap_or("?")
                            )
                        })
                        .unwrap_or_default();
                    format!("✔ {kind} address{own}")
                } else {
                    format!(
                        "✔ {} recipients · {}{}",
                        r.len(),
                        fmt::amount(total, unit),
                        if max { " + everything else" } else { "" }
                    )
                };
                let note = self
                    .uri_note
                    .borrow()
                    .as_ref()
                    .filter(|(a, _)| g.get_send_to().trim() == a)
                    .map(|(_, n)| format!("  ·  {n}"))
                    .unwrap_or_default();
                g.set_send_check(format!("{text}{note}").into());
                g.set_send_check_ok(true);
            }
            Err(e) => {
                g.set_send_check(if e.is_empty() {
                    "".into()
                } else {
                    format!("✘ {e}").into()
                });
                g.set_send_check_ok(false);
            }
        }
    }

    /// What Review would show for the form as it is.
    fn refresh_preview(&self, w: &Wallet, chosen: &[OutPoint]) {
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let comp = g.get_send_comp_name();
        let scope = if chosen.is_empty() {
            format!("All available coins in {comp}, less the fee")
        } else if chosen.len() == 1 {
            "The chosen coin, less the fee".into()
        } else {
            format!("All {} chosen coins, less the fee", chosen.len())
        };
        g.set_send_max_text(scope.as_str().into());
        g.set_send_ready(false);
        g.set_send_preview_problem(false);
        g.set_fee_costs(vm(vec![SharedString::new(); 4]));
        let req = match self.send_request(w, chosen) {
            // Shown before it is confirmed; Review asks first.
            Ok(r) => SendRequest {
                allow_mixing: true,
                ..r
            },
            Err(_) if g.get_send_to().trim().is_empty() => {
                g.set_send_preview_note(
                    "Enter who to pay and how much: what it costs, and the coins it spends, show here before anything is made."
                        .into(),
                );
                return;
            }
            Err(e) => {
                g.set_send_preview_problem(g.get_send_check_ok() && !e.starts_with("Enter"));
                g.set_send_preview_note(if g.get_send_check_ok() {
                    e.into()
                } else {
                    "Check who to pay.".into()
                });
                return;
            }
        };
        let kind = g.get_send_fee_kind();
        let est = self.session().map(|s| s.client.fee_estimates());
        let mut costs: Vec<SharedString> = (0..CUSTOM)
            .map(|i| {
                est.and_then(|e| {
                    let r = SendRequest {
                        fee_rate: fee_of(&e, i) as f32 as f64,
                        ..req.clone()
                    };
                    w.estimate(&r).ok()
                })
                .map(|e| fmt::sats(e.fee).into())
                .unwrap_or_default()
            })
            .collect();
        let e = match w.estimate(&req) {
            Ok(e) => e,
            Err(e) => {
                costs.push(SharedString::new());
                g.set_fee_costs(vm(costs));
                g.set_send_preview_problem(true);
                g.set_send_preview_note(self.build_problem(&e, w, &req.coins).into());
                return;
            }
        };
        costs.push(if kind == CUSTOM {
            fmt::sats(e.fee).into()
        } else {
            SharedString::new()
        });
        g.set_fee_costs(vm(costs));
        g.set_send_max_text(
            format!("{scope}: {}", fmt::amount(e.to_others + e.to_self, unit)).into(),
        );
        g.set_send_preview(vm(self.estimate_fields(&e, &comp)));
        g.set_send_decrease(fmt::amount(e.to_others + e.fee, unit).into());
        g.set_send_size(
            format!(
                "{:.0} vB · {}",
                e.vsize,
                match e.change_outputs {
                    0 => "no change".into(),
                    1 => "1 change output".into(),
                    n => format!("{n} change outputs"),
                }
            )
            .into(),
        );
        g.set_send_inputs_count(e.inputs.len() as i32);
        let show = if g.get_send_inputs_all() {
            e.inputs.len()
        } else {
            FEW
        };
        g.set_send_inputs(vm(e
            .inputs
            .iter()
            .take(show)
            .filter_map(|op| w.utxo(op))
            .map(|u| {
                let a = w.addr(u.addr);
                let c = w.compartment(u.compartment);
                PreviewCoin {
                    title: if a.label.is_empty() {
                        c.map(|c| c.name.as_str()).unwrap_or("?").into()
                    } else {
                        a.label.as_str().into()
                    },
                    address: fmt::shown(a.address.to_string()).into(),
                    amount: fmt::plain(u.txout.value.to_sat(), unit).into(),
                    color: c.map(|c| fmt::rgb(c.color)).unwrap_or_default(),
                }
            })
            .collect()));
        g.set_send_ready(true);
    }

    fn estimate_fields(&self, e: &Estimate, comp: &str) -> Vec<Field> {
        let unit = self.unit.get();
        let mut f = Vec::new();
        if e.to_others > 0 {
            f.push(field("To others", fmt::amount(e.to_others, unit)));
        }
        if e.to_self > 0 {
            f.push(field("To yourself", fmt::amount(e.to_self, unit)));
        }
        f.push(field("Network fee", fmt::sats(e.fee)));
        f.push(field(
            &format!("Change to {comp}"),
            fmt::amount(e.change, unit),
        ));
        f
    }

    /// A pasted `bitcoin:` link (BIP21) fills address, amount and label.
    fn apply_payment_link(&self) {
        let g = self.ui.global::<WalletUi>();
        let text = g.get_send_to();
        let line = text.trim();
        if !gallium_core::uri::is_uri(line) || line.contains('\n') || g.get_send_many() {
            return;
        }
        match gallium_core::uri::parse(line) {
            Ok(u) => {
                let addr = u.address.assume_checked_ref().to_string();
                let mut note = vec!["bitcoin: link".to_string()];
                if let Some(a) = u.amount {
                    g.set_send_amount(self.typed_amount(a.to_sat()).into());
                    g.set_send_max(false);
                    note.push(format!(
                        "amount {}",
                        fmt::amount(a.to_sat(), self.unit.get())
                    ));
                }
                let desc = u.label.clone().or(u.message.clone());
                if let Some(d) = desc
                    && g.get_send_desc().trim().is_empty()
                {
                    note.push(format!("\"{d}\""));
                    g.set_send_desc(d.into());
                }
                g.set_send_to(addr.as_str().into());
                *self.uri_note.borrow_mut() = Some((addr, note.join(", ")));
            }
            Err(e) => {
                g.set_send_error(format!("Payment link: {e}").into());
            }
        }
    }

    /// An amount as one would type it.
    fn typed_amount(&self, sats: u64) -> String {
        match self.unit.get() {
            Unit::Btc => {
                let s = format!("{:.8}", Amount::from_sat(sats).to_btc());
                s.trim_end_matches('0').trim_end_matches('.').to_string()
            }
            Unit::Sat => sats.to_string(),
        }
    }

    /// One recipient or a list. The list is kept while one is paid, and what
    /// is typed for the one goes back into its first line.
    pub(super) fn send_toggle_many(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let to = g.get_send_to().trim().to_string();
        if g.get_send_many() {
            g.set_send_batch(to.as_str().into());
            let first = to.lines().next().unwrap_or_default();
            let (a, v) = gallium_core::uri::payment_line(first).unwrap_or((first, ""));
            let v = v.trim();
            g.set_send_to(a.trim().into());
            g.set_send_max(v == "!");
            g.set_send_amount(if v == "!" { "".into() } else { v.into() });
            g.set_send_many(false);
        } else {
            let amount = g.get_send_amount();
            let amount = if g.get_send_max() {
                "!"
            } else {
                // Thousands are typed with spaces, never commas, in a list.
                amount.trim()
            };
            let one = if to.is_empty() {
                String::new()
            } else {
                format!("{to}, {amount}")
            };
            let rest: Vec<String> = g
                .get_send_batch()
                .lines()
                .skip(1)
                .map(String::from)
                .collect();
            let lines: Vec<String> = std::iter::once(one)
                .chain(rest)
                .filter(|l| !l.is_empty())
                .collect();
            g.set_send_to(lines.join("\n").into());
            g.set_send_max(false);
            g.set_send_many(true);
        }
        self.refresh_send();
    }

    pub(super) fn send_fee_pick(&mut self, kind: i32) {
        let g = self.ui.global::<WalletUi>();
        if kind == CUSTOM && g.get_send_fee_custom().trim().is_empty() {
            // From the rate in use, to change it.
            g.set_send_fee_custom(rate_text(g.get_send_fee_rate() as f64).into());
        }
        g.set_send_fee_kind(kind);
        self.refresh_send();
    }

    /// Chooses the coins of the next payment (none: automatic). Another
    /// choice needs a new consent to mix.
    pub(super) fn set_send_coins(&mut self, coins: Vec<OutPoint>) {
        let Some(s) = self.sessions.get_mut(self.active) else {
            return;
        };
        let coins = in_order(&s.wallet.borrow(), coins);
        if s.send_coins != coins {
            s.send_coins = coins;
            self.forget_mixing();
        }
        self.ui.global::<WalletUi>().set_send_switch_to("".into());
    }

    fn forget_mixing(&self) {
        let g = self.ui.global::<WalletUi>();
        g.set_send_allow_mixing(false);
        g.set_send_mix_confirm("".into());
    }

    /// Another compartment picked in the list: chosen coins are given up for
    /// it only if the user says so.
    pub(super) fn send_comp_picked(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let to = g.get_send_comp_shown();
        let manual = self.session().is_some_and(|s| !s.send_coins.is_empty());
        if to == g.get_send_comp() || !manual {
            g.set_send_switch_to("".into());
            g.set_send_comp(to);
        } else {
            let name = self
                .session()
                .and_then(|s| {
                    let w = s.wallet.borrow();
                    w.compartment(self.comp_at(to)).map(|c| c.name.clone())
                })
                .unwrap_or_else(|| "?".into());
            g.set_send_switch_to(name.into());
        }
        self.refresh_send();
    }

    pub(super) fn send_switch(&mut self, yes: bool) {
        let ui = self.ui.clone_strong();
        let g = ui.global::<WalletUi>();
        if yes {
            g.set_send_comp(g.get_send_comp_shown());
            self.set_send_coins(Vec::new());
        }
        g.set_send_switch_to("".into());
        self.refresh_send();
    }

    /// To the Send page, paying from `comp` with `coins`.
    pub(super) fn go_send(&mut self, comp: Option<CompartmentId>, coins: Vec<OutPoint>) {
        self.close_picker();
        let ui = self.ui.clone_strong();
        let g = ui.global::<WalletUi>();
        if let Some(c) = comp {
            let i = self.comp_index(c);
            if i != g.get_send_comp() {
                self.forget_mixing();
            }
            g.set_send_comp(i);
        }
        self.set_send_coins(coins);
        g.set_tab(TAB_SEND);
        self.refresh_send();
    }

    /// To the Send page, paying from `comp`: as if picked in its list.
    pub(super) fn send_from(&mut self, comp: CompartmentId) {
        self.close_picker();
        let g = self.ui.global::<WalletUi>();
        g.set_send_comp_shown(self.comp_index(comp));
        g.set_tab(TAB_SEND);
        self.send_comp_picked();
    }

    pub(super) fn send_clear(&mut self) {
        self.close_picker();
        let ui = self.ui.clone_strong();
        let g = ui.global::<WalletUi>();
        *self.uri_note.borrow_mut() = None;
        g.set_send_rbf(self.settings.rbf);
        g.set_send_change_outputs(self.settings.change_outputs as i32);
        g.set_send_fee_kind(self.settings.fee_preset as i32);
        g.set_send_fee_custom("".into());
        g.set_send_to("".into());
        g.set_send_batch("".into());
        g.set_send_many(false);
        g.set_send_desc("".into());
        g.set_send_amount("".into());
        g.set_send_max(false);
        g.set_send_inputs_all(false);
        g.set_send_error("".into());
        self.set_send_coins(Vec::new());
        self.forget_mixing();
        self.refresh_send();
    }

    pub(super) fn send_pay(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let Some(s) = self.session() else { return };
        let result = {
            let w = s.wallet.borrow();
            self.send_request(&w, &s.send_coins).and_then(|req| {
                w.build(&req).map(|d| (d, req.clone())).map_err(|e| match e {
                    BuildError::OtherCompartment(_) => "Chosen coins come from other compartments: confirm mixing (type MIX) or use automatic selection.".into(),
                    e => self.build_problem(&e, &w, &req.coins),
                })
            })
        };
        match result {
            Ok((draft, req)) => {
                g.set_send_error("".into());
                self.open_review(draft, g.get_send_desc().to_string(), Some(req));
            }
            Err(e) if e.is_empty() => g.set_send_error("Enter a recipient.".into()),
            Err(e) => g.set_send_error(e.into()),
        }
    }

    // ------------------------------------------------------------ coin picker

    pub(super) fn close_picker(&mut self) {
        if let Some(p) = self.picker.take() {
            let _ = p.dialog.hide();
        }
    }

    /// Opened from Send, with the coins chosen or proposed ticked.
    pub(super) fn picker_from_send(&mut self) {
        let coins = self.session().map(|s| {
            let w = s.wallet.borrow();
            if !s.send_coins.is_empty() {
                return s.send_coins.clone();
            }
            self.send_request(&w, &[])
                .ok()
                .and_then(|r| w.estimate(&r).ok())
                .map(|e| e.inputs)
                .unwrap_or_default()
        });
        if let Some(coins) = coins {
            self.open_picker(None, coins);
        }
    }

    /// Opened from Review, with the reviewed transaction's coins ticked.
    pub(super) fn picker_from_review(&mut self) {
        if !self.review_editable() {
            return;
        }
        let Some(r) = &self.review else { return };
        let (Some(req), session) = (r.request.clone(), r.session) else {
            return;
        };
        let coins = r
            .draft
            .psbt
            .unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect();
        let Some(at) = place_of(&self.sessions, session) else {
            return;
        };
        self.switch_to(at);
        self.open_picker(Some(req), coins);
    }

    /// The transaction in review can still get other coins: it came from the
    /// Send page, nothing is signed and nobody is signing it.
    fn review_editable(&self) -> bool {
        self.review.as_ref().is_some_and(|r| {
            r.request.is_some()
                && r.signed.is_none()
                && !r.dialog.get_busy()
                && r.psbt.inputs.iter().all(|i| {
                    i.partial_sigs.is_empty()
                        && i.tap_key_sig.is_none()
                        && i.final_script_sig.is_none()
                        && i.final_script_witness.is_none()
                })
        })
    }

    fn open_picker(&mut self, request: Option<SendRequest>, coins: Vec<OutPoint>) {
        self.close_picker();
        let Some(s) = self.session() else { return };
        let comp = match &request {
            Some(r) => r.compartment,
            None => self.comp_at(self.ui.global::<WalletUi>().get_send_comp()),
        };
        let d = CoinPickerDialog::new().expect("dialog");
        {
            let w = s.wallet.borrow();
            d.set_compartment(
                w.compartment(comp)
                    .map(|c| c.name.as_str())
                    .unwrap_or("?")
                    .into(),
            );
            // Those chosen are seen.
            d.set_others(
                coins
                    .iter()
                    .any(|op| w.utxo(op).is_some_and(|u| u.compartment != comp)),
            );
            // Already confirmed for these very coins.
            let confirmed = match &request {
                Some(r) => r.allow_mixing,
                None => self.mixing_confirmed(),
            };
            if confirmed && d.get_others() {
                d.set_allow_mixing(true);
                d.set_mix_confirm("MIX".into());
            }
        }
        let model = Rc::new(VecModel::default());
        d.set_rows(ModelRc::from(model.clone()));
        d.on_view_changed(with_app!(self.me, |a| a.refresh_picker()));
        d.on_toggle(with_app!(self.me, |a, i: i32| a.picker_toggle(i)));
        d.on_select_visible(with_app!(self.me, |a| a.picker_select_visible()));
        d.on_clear(with_app!(self.me, |a| a.picker_change(|_, sel| sel.clear())));
        d.on_show_hidden(with_app!(self.me, |a| {
            if let Some(p) = &a.picker {
                p.dialog.set_search("".into());
                p.dialog.set_others(true);
            }
            a.refresh_picker();
        }));
        d.on_use(with_app!(self.me, |a| a.picker_use(false)));
        d.on_use_automatic(with_app!(self.me, |a| a.picker_use(true)));
        d.on_cancel(with_app!(self.me, |a| a.close_picker()));
        self.picker = Some(Picker {
            dialog: d,
            session: s.key,
            request,
            selected: RefCell::new(coins.into_iter().collect()),
            rows: RefCell::default(),
            model,
            gone: Cell::new(0),
        });
        self.refresh_picker();
        if let Some(p) = &self.picker {
            let _ = p.dialog.show();
        }
    }

    /// Changes the picker's selection; another selection needs a new consent.
    fn picker_change(&self, f: impl FnOnce(&Picker, &mut BTreeSet<OutPoint>)) {
        let Some(p) = &self.picker else { return };
        let before = p.selected.borrow().clone();
        f(p, &mut p.selected.borrow_mut());
        if *p.selected.borrow() != before {
            p.gone.set(0);
            p.dialog.set_allow_mixing(false);
            p.dialog.set_mix_confirm("".into());
        }
        self.refresh_picker();
    }

    /// Row `i`: a coin on or off; an address's shown coins all on, or all
    /// off when they were on.
    fn picker_toggle(&self, i: i32) {
        let Some(s) = self.session() else { return };
        let policy = self.policy();
        self.picker_change(|p, sel| {
            let w = s.wallet.borrow();
            let rows = p.rows.borrow();
            let Some(coins) = usize::try_from(i).ok().and_then(|i| rows.get(i)) else {
                return;
            };
            let can = |op: &&OutPoint| {
                w.utxo(op)
                    .is_some_and(|u| w.unavailable(u, &policy).is_none())
            };
            if coins.iter().filter(can).all(|op| sel.contains(op)) {
                // Off, those that cannot be spent any more too.
                for op in coins {
                    sel.remove(op);
                }
            } else {
                sel.extend(coins.iter().filter(can));
            }
        });
    }

    fn picker_select_visible(&self) {
        let Some(s) = self.session() else { return };
        let policy = self.policy();
        self.picker_change(|p, sel| {
            let w = s.wallet.borrow();
            sel.extend(p.rows.borrow().iter().flatten().filter(|op| {
                w.utxo(op)
                    .is_some_and(|u| w.unavailable(u, &policy).is_none())
            }));
        });
    }

    /// The payment the picker chooses for, spending its selection; `Err`
    /// before the form is filled in.
    fn picker_request(&self, p: &Picker, w: &Wallet) -> Result<SendRequest, String> {
        let coins = in_order(w, p.selected.borrow().iter().copied());
        let mut req = match &p.request {
            Some(r) => r.clone(),
            None => self.send_request(w, &[])?,
        };
        req.coins = CoinChoice::Manual(coins);
        req.allow_mixing = true;
        Ok(req)
    }

    pub(super) fn refresh_picker(&self) {
        let (Some(p), Some(s)) = (&self.picker, self.session()) else {
            return;
        };
        if p.session != s.key {
            return;
        }
        let d = &p.dialog;
        let unit = self.unit.get();
        let policy = self.policy();
        let w = s.wallet.borrow();
        let comp = match &p.request {
            Some(r) => r.compartment,
            None => self.comp_at(self.ui.global::<WalletUi>().get_send_comp()),
        };
        d.set_unit(fmt::unit_name(unit).into());
        d.set_compartment(
            w.compartment(comp)
                .map(|c| c.name.as_str())
                .unwrap_or("?")
                .into(),
        );
        {
            let mut sel = p.selected.borrow_mut();
            let before = sel.len();
            sel.retain(|op| w.utxo(op).is_some());
            p.gone.set(p.gone.get() + before - sel.len());
        }
        let sel = p.selected.borrow();

        // What is shown.
        let q = d.get_search().trim().to_lowercase();
        let others = d.get_others();
        let hide = d.get_hide_unavailable();
        let found = |u: &Utxo| {
            let a = w.addr(u.addr);
            let v = u.txout.value.to_sat();
            q.is_empty()
                || a.label.to_lowercase().contains(&q)
                || a.address.to_string().to_lowercase().contains(&q)
                || u.outpoint.to_string().contains(&q)
                || format!("{:.8}", u.txout.value.to_btc()).contains(&q)
                || v.to_string().contains(&q)
                || fmt::plain(v, unit).contains(&q)
        };
        let shown = |u: &Utxo| {
            // A selected coin that cannot be spent any more is not hidden:
            // it is to be taken out.
            (others || u.compartment == comp)
                && (!hide || sel.contains(&u.outpoint) || w.unavailable(u, &policy).is_none())
                && found(u)
        };
        let ascending = d.get_ascending();
        let by_value = |a: &(u64, OutPoint), b: &(u64, OutPoint)| {
            let o = a.0.cmp(&b.0);
            (if ascending { o } else { o.reverse() }).then(a.1.cmp(&b.1))
        };
        let mut coins: Vec<&Utxo> = w.utxos().filter(|u| shown(u)).collect();
        coins.sort_by(|a, b| {
            by_value(
                &(a.txout.value.to_sat(), a.outpoint),
                &(b.txout.value.to_sat(), b.outpoint),
            )
        });
        let coin_row = |u: &Utxo, child: bool| {
            let a = w.addr(u.addr);
            let c = w.compartment(u.compartment);
            let conf = w.confirmations(u.height);
            let selected = sel.contains(&u.outpoint);
            let reason = w.unavailable(u, &policy);
            let id = u.outpoint.txid.to_string();
            PickRow {
                group: false,
                child,
                state: if selected { 2 } else { 0 },
                enabled: reason.is_none() || selected,
                title: a.label.as_str().into(),
                reason: reason.map(why_not).unwrap_or_default().into(),
                note: format!("{}:{}", fmt::short(&id), u.outpoint.vout).into(),
                address: if child {
                    "".into()
                } else {
                    fmt::shown(a.address.to_string()).into()
                },
                compartment: c.map(|c| c.name.as_str()).unwrap_or("?").into(),
                color: c.map(|c| fmt::rgb(c.color)).unwrap_or_default(),
                conf: if conf == 0 {
                    "pending".into()
                } else {
                    conf.to_string().into()
                },
                amount: fmt::plain(u.txout.value.to_sat(), unit).into(),
            }
        };
        let mut rows: Vec<PickRow> = Vec::new();
        let mut stands: Vec<Vec<OutPoint>> = Vec::new();
        if d.get_grouped() {
            let mut groups: BTreeMap<AddrId, Vec<&Utxo>> = BTreeMap::new();
            for u in coins {
                groups.entry(u.addr).or_default().push(u);
            }
            let sum = |v: &[&Utxo]| -> u64 { v.iter().map(|u| u.txout.value.to_sat()).sum() };
            let mut groups: Vec<_> = groups.into_iter().collect();
            groups.sort_by(|a, b| {
                by_value(&(sum(&a.1), a.1[0].outpoint), &(sum(&b.1), b.1[0].outpoint))
            });
            let mut can: BTreeMap<AddrId, usize> = BTreeMap::new();
            for u in w.utxos().filter(|u| w.unavailable(u, &policy).is_none()) {
                *can.entry(u.addr).or_default() += 1;
            }
            for (addr, coins) in groups {
                let usable = coins
                    .iter()
                    .filter(|u| w.unavailable(u, &policy).is_none())
                    .count();
                let ticked = coins.iter().filter(|u| sel.contains(&u.outpoint)).count();
                let all = can.get(&addr).copied().unwrap_or(0);
                rows.push(PickRow {
                    group: true,
                    state: if ticked == 0 {
                        0
                    } else if ticked < usable {
                        1
                    } else {
                        2
                    },
                    enabled: usable > 0 || ticked > 0,
                    note: if usable < all {
                        format!("{usable} of its {all} available coins shown")
                    } else {
                        format!("{} available", n_coins(usable))
                    }
                    .into(),
                    address: fmt::shown(w.addr(addr).address.to_string()).into(),
                    amount: fmt::plain(sum(&coins), unit).into(),
                    ..Default::default()
                });
                stands.push(coins.iter().map(|u| u.outpoint).collect());
                for u in coins {
                    rows.push(coin_row(u, true));
                    stands.push(vec![u.outpoint]);
                }
            }
        } else {
            for u in coins {
                rows.push(coin_row(u, false));
                stands.push(vec![u.outpoint]);
            }
        }
        let visible: BTreeSet<OutPoint> = stands.iter().flatten().copied().collect();
        // Only what changed: the list stays where it was scrolled to.
        if p.model.row_count() == rows.len() {
            for (i, r) in rows.into_iter().enumerate() {
                if p.model.row_data(i).as_ref() != Some(&r) {
                    p.model.set_row_data(i, r);
                }
            }
        } else {
            p.model.set_vec(rows);
        }
        *p.rows.borrow_mut() = stands;

        // The selection, seen or not.
        let picked: Vec<&Utxo> = sel.iter().filter_map(|op| w.utxo(op)).collect();
        let n = picked.len();
        d.set_count(n as i32);
        let hidden = sel.iter().filter(|op| !visible.contains(op)).count();
        d.set_hidden(if hidden == 0 {
            "".into()
        } else {
            format!("{hidden} selected not shown: show").into()
        });
        let more = visible
            .iter()
            .filter_map(|op| w.utxo(op))
            .filter(|u| w.unavailable(u, &policy).is_none())
            .count();
        d.set_select_text(format!("Select {more} shown").into());
        let total: u64 = picked.iter().map(|u| u.txout.value.to_sat()).sum();
        let mut from: BTreeMap<CompartmentId, u64> = BTreeMap::new();
        for u in &picked {
            *from.entry(u.compartment).or_default() += u.txout.value.to_sat();
        }
        // Coins of one compartment only, but not the change's: linked too.
        if from.keys().any(|c| *c != comp) {
            from.entry(comp).or_default();
        }
        d.set_mixed(vm(from
            .iter()
            .map(|(c, v)| {
                field(
                    w.compartment(*c).map(|c| c.name.as_str()).unwrap_or("?"),
                    if *v == 0 {
                        "gets the change".into()
                    } else {
                        fmt::amount(*v, unit)
                    },
                )
            })
            .collect()));

        let mut sums = vec![field(
            &format!("{} selected", n_coins(n)),
            fmt::amount(total, unit),
        )];
        let mut problem = String::new();
        let mut payment = String::new();
        let mut can_use = n > 0;
        let unspendable = picked
            .iter()
            .filter(|u| w.unavailable(u, &policy).is_some())
            .count();
        let (mut fee, mut change) = ("—".to_string(), "—".to_string());
        if unspendable > 0 {
            can_use = false;
            problem = format!(
                "{} cannot be spent now: untick {}.",
                n_coins(unspendable),
                if unspendable == 1 { "it" } else { "them" }
            );
        } else if n == 0 {
            problem = "Choose at least one coin, or use automatic selection.".into();
        } else {
            // Before the form is filled in, coins can be chosen all the same.
            if let Ok(req) = self.picker_request(p, &w) {
                match w.estimate(&req) {
                    Ok(e) => {
                        fee = fmt::sats(e.fee);
                        change = fmt::amount(e.change, unit);
                        payment =
                            format!("Payment: {}", fmt::amount(e.to_others + e.to_self, unit));
                    }
                    Err(e) => {
                        // Send says it too; from Review it has to work.
                        can_use = p.request.is_none();
                        problem = self.build_problem(&e, &w, &req.coins);
                    }
                }
            } else {
                payment = "The fee and the change show once the payment is filled in.".into();
            }
        }
        if p.gone.get() > 0 {
            problem = format!(
                "{} you had chosen {} spent meanwhile. {problem}",
                n_coins(p.gone.get()),
                if p.gone.get() == 1 { "was" } else { "were" }
            );
        }
        sums.push(field("Estimated fee", fee));
        sums.push(field("Estimated change", change));
        d.set_sums(vm(sums));
        d.set_payment(payment.into());
        d.set_problem(problem.trim_end().into());
        d.set_can_use(can_use);
    }

    /// The selection (or `automatic`) becomes the payment's: Send's, and a
    /// review is made anew.
    fn picker_use(&mut self, automatic: bool) {
        self.refresh_picker();
        let Some(p) = &self.picker else { return };
        let Some(s) = self.session().filter(|s| s.key == p.session) else {
            return self.close_picker();
        };
        let d = &p.dialog;
        let mixed = d.get_mixed().row_count() > 1;
        let confirmed = d.get_allow_mixing() && d.get_mix_confirm() == "MIX";
        if !automatic && (!d.get_can_use() || (mixed && !confirmed)) {
            return;
        }
        let coins = if automatic {
            Vec::new()
        } else {
            in_order(&s.wallet.borrow(), p.selected.borrow().iter().copied())
        };
        let request = p.request.clone();
        if let Some(mut req) = request {
            if !self.review_editable() {
                d.set_problem(
                    "This transaction is being signed, or is closed: its coins cannot change."
                        .into(),
                );
                return;
            }
            req.coins = if automatic {
                CoinChoice::Auto
            } else {
                CoinChoice::Manual(coins.clone())
            };
            req.allow_mixing = !automatic && mixed;
            let built = {
                let w = s.wallet.borrow();
                w.build(&req)
                    .map_err(|e| self.build_problem(&e, &w, &req.coins))
            };
            let draft = match built {
                Ok(draft) => draft,
                Err(e) => return d.set_problem(e.into()),
            };
            let label = self
                .review
                .as_ref()
                .map(|r| r.dialog.get_label().to_string())
                .unwrap_or_default();
            // The form goes along, if it still pays from there.
            let g = self.ui.global::<WalletUi>();
            if self.comp_at(g.get_send_comp()) == req.compartment {
                self.picker_to_form(coins, !automatic && mixed);
            }
            // A review of its own: nothing of the old one is carried over.
            self.open_review(draft, label, Some(req));
        } else {
            self.picker_to_form(coins, !automatic && mixed);
        }
        self.close_picker();
        self.refresh_send();
    }

    fn picker_to_form(&mut self, coins: Vec<OutPoint>, mixing: bool) {
        self.set_send_coins(coins);
        if mixing {
            let g = self.ui.global::<WalletUi>();
            g.set_send_allow_mixing(true);
            g.set_send_mix_confirm("MIX".into());
        }
    }

    /// For a picture: a list of payments, with a rate of one's own.
    #[cfg(feature = "screenshot")]
    pub fn shot_send_many(&mut self, to: &str) {
        self.pictured.set(false);
        let g = self.ui.global::<WalletUi>();
        g.set_send_to(format!("{to}, 0.05\n{to}, 0.12").into());
        g.set_send_fee_custom("3.5".into());
        g.set_send_fee_kind(CUSTOM);
        self.refresh_send();
    }

    /// The real addresses in "Pay to" made ones no wallet accepts, once the
    /// page is made: the picture is taken with nothing checked again.
    #[cfg(feature = "screenshot")]
    pub fn shot_send_unusable(&mut self) {
        // Nothing is left for the timer to refresh.
        self.refresh();
        let g = self.ui.global::<WalletUi>();
        let real = g.get_send_to();
        g.set_send_to(fmt::shown(real.to_string()).into());
        self.pictured.set(true);
    }

    /// Back to one payment.
    #[cfg(feature = "screenshot")]
    pub fn shot_send_one(&mut self, to: &str) {
        self.close_picker();
        self.pictured.set(false);
        let g = self.ui.global::<WalletUi>();
        g.set_send_many(false);
        g.set_send_to(to.into());
        g.set_send_fee_kind(1);
        self.refresh_send();
    }

    /// For a picture: the picker over the form, or its other views.
    #[cfg(feature = "screenshot")]
    pub fn shot_picker(&mut self, view: i32) {
        if self.picker.is_none() {
            self.picker_from_send();
        }
        if let Some(p) = &self.picker {
            p.dialog.set_grouped(view == 1);
            p.dialog.set_others(view == 2);
            p.dialog.set_hide_unavailable(view != 2);
        }
        self.refresh_picker();
        if view == 2 {
            // One of another compartment with it.
            let other = self.picker.as_ref().and_then(|p| {
                (0..p.model.row_count()).find(|i| {
                    p.model.row_data(*i).is_some_and(|r| {
                        r.enabled && r.state == 0 && r.compartment != p.dialog.get_compartment()
                    })
                })
            });
            if let Some(i) = other {
                self.picker_toggle(i as i32);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
    const B: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

    #[test]
    fn pasted_lines_come_apart_again() {
        // As a one-line field joins them.
        let one = format!("{A}, 0.1 {B},0.2  {A}, 1 000.5");
        let lines = format!("{A}, 0.1\n{B},0.2\n{A}, 1 000.5");
        assert_eq!(payment_lines(&one), lines);
        assert_eq!(payment_lines(&lines), lines);
        assert_eq!(payment_lines(""), "");
    }

    #[test]
    fn one_payment_or_several() {
        assert!(!is_many(A));
        assert!(!is_many(&format!("bitcoin:{A}?label=a,b")));
        assert!(is_many(&format!("{A}, 0.1")));
        assert!(is_many(&format!("{A}\n{B}")));
    }

    #[test]
    fn typed_rates() {
        assert_eq!(typed_rate(" 2,5 "), 2.5);
        for none in ["", "0", "0.9", "-3", "NaN", "inf", "1e9", "ten"] {
            assert_eq!(typed_rate(none), 0.0, "{none}");
        }
        assert_eq!(
            (rate_text(5.0), rate_text(2.54)),
            ("5".into(), "2.5".into())
        );
    }
}
