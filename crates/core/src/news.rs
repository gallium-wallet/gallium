//! What is new in an open wallet and worth a notification. Only finds it:
//! wording and showing it are the app's.
//!
//! Everything here may come from a server. An unconfirmed payment can be
//! invented by one, so the app says when a payment is not confirmed.

use std::collections::HashMap;

use bitcoin::Txid;

use crate::wallet::{TxKind, TxSummary, Wallet};

/// Block times may be off by up to two hours (consensus), so a block this
/// much older than the newest one known can still be a new one.
const BLOCK_TIME_SLACK: u64 = 2 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewsKind {
    /// A payment from someone else, seen for the first time.
    Incoming { confirmed: bool },
    /// A transaction sent from here has confirmed.
    Confirmed,
    /// Coins of this wallet were spent by a transaction not sent from here
    /// (a cosigner, the same seed elsewhere).
    Spent,
    /// A new entry in the wallet's alerts.
    Alert,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct News {
    pub kind: NewsKind,
    pub txid: Option<Txid>,
    /// What the wallet gained or lost (0 for an alert).
    pub sats: u64,
}

/// Remembers what of a wallet is not news any more.
pub struct Watcher {
    /// Transactions in blocks before this (unix seconds) are history.
    since: u64,
    /// Transactions seen, and whether they were ever confirmed: a
    /// confirmation taken back and given again is not news twice.
    known: HashMap<Txid, bool>,
    next_alert: u64,
}

impl Watcher {
    /// Starts from what `w` has now. A wallet synced before has news since
    /// its last known block; one that never was, since `now`.
    pub fn new(w: &Wallet, now: u64) -> Self {
        let since = match w.tip_time() {
            0 => now,
            t => t.min(now),
        };
        Watcher {
            since: since.saturating_sub(BLOCK_TIME_SLACK),
            known: w
                .history()
                .iter()
                .map(|t| (t.txid, t.height.is_some()))
                .collect(),
            next_alert: w.next_alert,
        }
    }

    /// What is new since the last call.
    pub fn news(&mut self, w: &Wallet) -> Vec<News> {
        let mut out = Vec::new();
        // A transaction that lost a conflict says nothing (an alert does,
        // where it matters); it is looked at again if it wins after all.
        for t in w.history().iter().filter(|t| !t.conflicted) {
            let confirmed = t.height.is_some();
            let before = self.known.get(&t.txid).copied();
            if before == Some(true) || before == Some(confirmed) {
                continue;
            }
            self.known.insert(t.txid, confirmed);
            if confirmed && t.time < self.since {
                continue;
            }
            if let Some(kind) = kind(w, t, before.is_none()) {
                out.push(News {
                    kind,
                    txid: Some(t.txid),
                    sats: t.delta.unsigned_abs(),
                });
            }
        }
        for a in w.alerts().iter().filter(|a| a.id >= self.next_alert) {
            out.push(News {
                kind: NewsKind::Alert,
                txid: a.txid,
                sats: 0,
            });
        }
        self.next_alert = w.next_alert;
        out
    }
}

/// What `t`, which is new or has just confirmed, is worth saying.
fn kind(w: &Wallet, t: &TxSummary, first_seen: bool) -> Option<NewsKind> {
    let confirmed = t.height.is_some();
    if t.ours {
        return confirmed.then_some(NewsKind::Confirmed);
    }
    if !first_seen {
        return None;
    }
    match t.kind {
        TxKind::Incoming => (!w.only_dust(&t.txid)).then_some(NewsKind::Incoming { confirmed }),
        TxKind::Outgoing | TxKind::Internal => Some(NewsKind::Spent),
    }
}
