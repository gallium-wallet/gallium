//! The approval log window (≡ menu → Approvals…): what this signer signed
//! with each open wallet, newest first, as a list with filters and the
//! selected entry in full. Read only; the log lives in the wallet files.

use std::cell::RefCell;

use gallium_core::policy::{Approval, ApprovalKind};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::device::with_device;
use crate::settings::utc;
use crate::{ApprovalRow, SignerApprovals};

thread_local! {
    static WINDOW: RefCell<Option<SignerApprovals>> = const { RefCell::new(None) };
}

/// Shows the window, filled in afresh.
pub fn open() {
    WINDOW.with(|cell| {
        let mut c = cell.borrow_mut();
        if c.is_none() {
            let Ok(w) = SignerApprovals::new() else {
                return;
            };
            let weak = w.as_weak();
            w.on_dismiss(move || {
                if let Some(w) = weak.upgrade() {
                    let _ = w.hide();
                    crate::focus::back_to_app();
                }
            });
            w.window().on_close_requested(|| {
                crate::focus::back_to_app();
                slint::CloseRequestResponse::HideWindow
            });
            let weak = w.as_weak();
            w.on_filter_changed(move || {
                if let Some(w) = weak.upgrade() {
                    fill(&w);
                }
            });
            *c = Some(w);
        }
        if let Some(w) = c.as_ref() {
            fill(w);
            let _ = w.show();
        }
    });
}

/// Fills the window again if it is open (something new was signed). Runs
/// from the event loop, not inside the device.
pub fn refresh() {
    slint::Timer::single_shot(std::time::Duration::ZERO, || {
        WINDOW.with(|cell| {
            if let Some(w) = cell.borrow().as_ref()
                && w.window().is_visible()
            {
                fill(w);
            }
        });
    });
}

fn fill(w: &SignerApprovals) {
    let mut records = Vec::new();
    with_device(|d| records = d.records());
    let mut names: Vec<SharedString> = vec!["All wallets".into()];
    names.extend(records.iter().map(|r| SharedString::from(r.1.as_str())));
    let pick = (w.get_wallet_index().max(0) as usize).min(records.len());
    w.set_wallet_index(pick as i32);
    w.set_wallets(ModelRc::new(VecModel::from(names)));
    let kind = w.get_kind_index();
    let entries: Vec<(&str, &Approval)> = records
        .iter()
        .enumerate()
        .filter(|(i, _)| pick == 0 || *i + 1 == pick)
        .flat_map(|(_, r)| r.2.log.iter().map(move |a| (r.1.as_str(), a)))
        .filter(|(_, a)| match kind {
            1 => a.kind == ApprovalKind::Transaction,
            2 => a.kind == ApprovalKind::Message,
            _ => true,
        })
        .collect();
    let rows = rows(entries);
    w.set_empty_text(
        if records.is_empty() {
            "No wallet is open. Open one in the wallet app to see what was signed with it."
        } else {
            "Nothing approved here yet."
        }
        .into(),
    );
    if w.get_selected() >= rows.len() as i32 {
        w.set_selected(-1);
    }
    w.set_rows(ModelRc::new(VecModel::from(rows)));
}

/// List rows, newest first.
fn rows(mut entries: Vec<(&str, &Approval)>) -> Vec<ApprovalRow> {
    entries.sort_by_key(|(_, a)| std::cmp::Reverse(a.time));
    entries
        .into_iter()
        .map(|(wallet, a)| {
            let tx = a.kind == ApprovalKind::Transaction;
            ApprovalRow {
                time: utc(a.time).into(),
                wallet: wallet.into(),
                kind: if tx { "Transaction" } else { "Message" }.into(),
                sent: if tx { btc(a.sent) } else { String::new() }.into(),
                fee: if tx {
                    format!("{} sat", a.fee)
                } else {
                    String::new()
                }
                .into(),
                summary: a.summary.as_str().into(),
                txid: a.txid.clone().unwrap_or_default().into(),
            }
        })
        .collect()
}

/// `0.12000000 BTC`.
fn btc(sats: u64) -> String {
    format!("{}.{:08} BTC", sats / 100_000_000, sats % 100_000_000)
}

/// Sample rows for the screenshot.
#[cfg(feature = "screenshot")]
pub fn sample() -> Vec<ApprovalRow> {
    let a = |time, kind, sent, fee, summary: &str, txid: Option<&str>| Approval {
        time,
        kind,
        txid: txid.map(String::from),
        sent,
        fee,
        summary: summary.into(),
    };
    let savings = [
        a(
            1_797_609_371,
            ApprovalKind::Transaction,
            12_000_000,
            924,
            "0.12000000 BTC to bc1pdem0…qnqx9eq; fee 924 sat",
            Some("0510aed413689b6a7204fa11933869429421885ecfaaed5de916f3f9ac594d27"),
        ),
        a(
            1_797_520_000,
            ApprovalKind::Message,
            0,
            0,
            "“I control this address.” with bc1qdem0e4kr609gcawutmrza0j4xv80jy8z306fyu",
            None,
        ),
        a(
            1_797_400_000,
            ApprovalKind::Transaction,
            250_000,
            1_120,
            "0.00250000 BTC to 3J98t1Wp…WNLy; fee 1120 sat",
            Some("6ebc203f4c1f0e2e5b3a9d8f7c6b5a4e3d2c1b0a9f8e7d6c5b4a3f2e1dbce78151"),
        ),
    ];
    let spending = [a(
        1_797_580_000,
        ApprovalKind::Transaction,
        48_000,
        300,
        "0.00048000 BTC to bc1qdem0…f5mdq; fee 300 sat",
        Some("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"),
    )];
    let entries: Vec<(&str, &Approval)> = savings
        .iter()
        .map(|a| ("Savings", a))
        .chain(spending.iter().map(|a| ("Spending", a)))
        .collect();
    rows(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_first_with_amounts() {
        let a = |time, kind| Approval {
            time,
            kind,
            txid: Some("ab".into()),
            sent: 150_000_000,
            fee: 300,
            summary: "s".into(),
        };
        let (x, y) = (
            a(10, ApprovalKind::Transaction),
            a(20, ApprovalKind::Message),
        );
        let r = rows(vec![("A", &x), ("B", &y)]);
        assert_eq!(r[0].kind, "Message");
        assert_eq!(r[0].sent, "");
        assert_eq!(r[1].sent, "1.50000000 BTC");
        assert_eq!(r[1].fee, "300 sat");
        assert_eq!(r[1].wallet, "A");
    }
}
