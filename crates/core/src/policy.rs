//! The signer's own rules for a wallet and its record of what it approved.
//!
//! Both live in the wallet file next to the keys vault
//! ([`crate::persist::WalletData::signer`]); only the signer reads and
//! changes them, on its own screen. The main app never receives them and
//! cannot change them: the signer keeps its copy over whatever a save
//! brings.
//!
//! What the rules can see is the signer's review of the PSBT (amounts from
//! full parents, change proven by derivation) and the wallet's own
//! compartments. Which compartment a coin is in comes from the wallet's
//! saved data, which the main app writes: the mixing rule catches a
//! mistake or a contradiction, not a main app that rewrote the wallet.

use serde::{Deserialize, Serialize};

use crate::device::Review;
use crate::types::CompartmentId;

/// The longest log kept; older entries are dropped first.
pub const MAX_LOG: usize = 1000;
/// Longest summary in a log entry.
pub const MAX_SUMMARY: usize = 200;
const DAY: u64 = 24 * 60 * 60;

/// Limits on what the signer agrees to sign. Zero turns a limit off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Refuse a transaction spending coins of more than one compartment.
    pub no_mixing: bool,
    /// Most leaving the wallet in one transaction (sat).
    pub max_send: u64,
    /// Most leaving the wallet in any 24 hours, counting the approved
    /// transactions in the log (sat).
    pub max_daily: u64,
    /// Highest fee rate (sat/vB).
    pub max_fee_rate: u64,
    /// Highest fee as a share of the amount sent to others (percent).
    pub max_fee_percent: u64,
}

impl Default for Policy {
    /// Mixing refused, fees guarded against typos, amounts unlimited.
    fn default() -> Policy {
        Policy {
            no_mixing: true,
            max_send: 0,
            max_daily: 0,
            max_fee_rate: 500,
            max_fee_percent: 10,
        }
    }
}

/// One thing the signer approved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Seconds since 1970 (the signer's clock).
    pub time: u64,
    pub kind: ApprovalKind,
    /// Transactions: the txid once signed (changes with more signatures
    /// only for legacy inputs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    /// Sent to others (sat).
    #[serde(default)]
    pub sent: u64,
    #[serde(default)]
    pub fee: u64,
    /// What the screen said, short: recipients, amount, the message.
    pub summary: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Transaction,
    Message,
}

/// The signer's part of a wallet file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignerRecord {
    pub policy: Policy,
    pub log: Vec<Approval>,
}

impl SignerRecord {
    /// Adds an entry, dropping the oldest past [`MAX_LOG`].
    pub fn record(&mut self, mut a: Approval) {
        if a.summary.len() > MAX_SUMMARY {
            let mut end = MAX_SUMMARY;
            while !a.summary.is_char_boundary(end) {
                end -= 1;
            }
            a.summary.truncate(end);
            a.summary.push('…');
        }
        self.log.push(a);
        if self.log.len() > MAX_LOG {
            let extra = self.log.len() - MAX_LOG;
            self.log.drain(..extra);
        }
    }

    /// Sent to others by transactions approved in the 24 hours before `now`.
    pub fn sent_since_yesterday(&self, now: u64) -> u64 {
        self.log
            .iter()
            .filter(|a| a.kind == ApprovalKind::Transaction && a.time + DAY > now)
            .fold(0u64, |s, a| s.saturating_add(a.sent))
    }
}

/// A rule a transaction breaks, said plainly for the device screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    Mixing {
        compartments: usize,
    },
    Send {
        sending: u64,
        limit: u64,
    },
    Daily {
        sending: u64,
        earlier: u64,
        limit: u64,
    },
    FeeRate {
        rate: u64,
        limit: u64,
    },
    FeePercent {
        percent: u64,
        limit: u64,
    },
}

impl Violation {
    pub fn title(&self) -> &'static str {
        match self {
            Violation::Mixing { .. } => "MIXES COMPARTMENTS",
            Violation::Send { .. } => "OVER THE LIMIT",
            Violation::Daily { .. } => "OVER THE DAILY LIMIT",
            Violation::FeeRate { .. } | Violation::FeePercent { .. } => "FEE TOO HIGH",
        }
    }

    /// Plain words for the device; `amount` writes an amount in sat.
    pub fn explain(&self, amount: impl Fn(u64) -> String) -> String {
        match self {
            Violation::Mixing { compartments } => format!(
                "Spends coins of {compartments} compartments together.\nThis wallet keeps them apart."
            ),
            Violation::Send { sending, limit } => format!(
                "Sends {}.\nLimit per transaction:\n{}",
                amount(*sending),
                amount(*limit)
            ),
            Violation::Daily {
                sending,
                earlier,
                limit,
            } => format!(
                "Sends {}\nafter {} in 24 hours.\nLimit per 24 hours:\n{}",
                amount(*sending),
                amount(*earlier),
                amount(*limit)
            ),
            Violation::FeeRate { rate, limit } => {
                format!("{rate} sat/vB.\nHighest allowed: {limit} sat/vB.")
            }
            Violation::FeePercent { percent, limit } => {
                format!("{percent} % of the amount.\nHighest allowed: {limit} %.")
            }
        }
    }
}

/// The rules `review` breaks. `compartments`: the compartment of each of
/// our inputs (as the wallet's data has them); `now`: seconds since 1970.
pub fn check(
    p: &Policy,
    record: &SignerRecord,
    review: &Review,
    compartments: &[CompartmentId],
    now: u64,
) -> Vec<Violation> {
    let mut out = Vec::new();
    if p.no_mixing {
        let mut c = compartments.to_vec();
        c.sort_unstable();
        c.dedup();
        if c.len() > 1 {
            out.push(Violation::Mixing {
                compartments: c.len(),
            });
        }
    }
    let sending = review.sending();
    if p.max_send > 0 && sending > p.max_send {
        out.push(Violation::Send {
            sending,
            limit: p.max_send,
        });
    }
    if p.max_daily > 0 && sending > 0 {
        let earlier = record.sent_since_yesterday(now);
        if earlier.saturating_add(sending) > p.max_daily {
            out.push(Violation::Daily {
                sending,
                earlier,
                limit: p.max_daily,
            });
        }
    }
    // Whole sat/vB, rounded down: the limit is a guard, not a price.
    let rate = (review.fee as f64 / review.vsize.max(1.0)) as u64;
    if p.max_fee_rate > 0 && rate > p.max_fee_rate {
        out.push(Violation::FeeRate {
            rate,
            limit: p.max_fee_rate,
        });
    }
    if p.max_fee_percent > 0 && sending > 0 {
        let percent = (review.fee as u128 * 100 / sending as u128) as u64;
        if percent > p.max_fee_percent {
            out.push(Violation::FeePercent {
                percent,
                limit: p.max_fee_percent,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::ReviewOutput;

    fn review(sending: u64, fee: u64, vsize: f64) -> Review {
        Review {
            inputs: Vec::new(),
            outputs: vec![ReviewOutput {
                no_rules: false,
                far: None,
                address: "bc1q…".into(),
                amount: sending,
                ours: None,
                change: false,
                stray: None,
            }],
            fee,
            vsize,
            rbf: true,
        }
    }

    fn approval(time: u64, sent: u64) -> Approval {
        Approval {
            time,
            kind: ApprovalKind::Transaction,
            txid: None,
            sent,
            fee: 0,
            summary: String::new(),
        }
    }

    #[test]
    fn defaults_pass_an_ordinary_payment() {
        let r = review(100_000, 1_000, 150.0);
        assert!(check(&Policy::default(), &SignerRecord::default(), &r, &[0, 0], 0).is_empty());
    }

    #[test]
    fn mixing() {
        let p = Policy::default();
        let r = review(100_000, 1_000, 150.0);
        let v = check(&p, &SignerRecord::default(), &r, &[0, 2, 0], 0);
        assert_eq!(v, vec![Violation::Mixing { compartments: 2 }]);
        let off = Policy {
            no_mixing: false,
            ..p
        };
        assert!(check(&off, &SignerRecord::default(), &r, &[0, 2], 0).is_empty());
    }

    #[test]
    fn fees() {
        let p = Policy::default();
        let v = check(
            &p,
            &SignerRecord::default(),
            &review(100_000, 150 * 501, 150.0),
            &[],
            0,
        );
        assert!(matches!(
            v[0],
            Violation::FeeRate {
                rate: 501,
                limit: 500
            }
        ));
        let v = check(
            &p,
            &SignerRecord::default(),
            &review(10_000, 1_100, 150.0),
            &[],
            0,
        );
        assert_eq!(
            v,
            vec![Violation::FeePercent {
                percent: 11,
                limit: 10
            }]
        );
        // Moving coins to yourself sends nothing: no percentage.
        let mut own = review(10_000, 1_100, 150.0);
        own.outputs[0].ours = Some("m/84'/0'/0'/0/1".into());
        assert!(check(&p, &SignerRecord::default(), &own, &[], 0).is_empty());
    }

    #[test]
    fn daily_limit_counts_the_last_24_hours() {
        let p = Policy {
            max_daily: 1_000_000,
            ..Policy::default()
        };
        let mut rec = SignerRecord::default();
        rec.record(approval(1_000, 600_000)); // more than a day ago
        rec.record(approval(DAY + 10_000, 300_000));
        let now = DAY + 20_000;
        assert_eq!(rec.sent_since_yesterday(now), 300_000);
        assert!(check(&p, &rec, &review(700_000, 1_000, 150.0), &[], now).is_empty());
        let v = check(&p, &rec, &review(700_001, 1_000, 150.0), &[], now);
        assert!(matches!(
            v[0],
            Violation::Daily {
                earlier: 300_000,
                ..
            }
        ));
    }

    #[test]
    fn send_limit() {
        let p = Policy {
            max_send: 50_000,
            ..Policy::default()
        };
        let v = check(
            &p,
            &SignerRecord::default(),
            &review(50_001, 100, 150.0),
            &[],
            0,
        );
        assert_eq!(
            v,
            vec![Violation::Send {
                sending: 50_001,
                limit: 50_000
            }]
        );
    }

    #[test]
    fn log_is_bounded() {
        let mut rec = SignerRecord::default();
        for i in 0..MAX_LOG as u64 + 5 {
            rec.record(Approval {
                summary: "é".repeat(MAX_SUMMARY),
                ..approval(i, 1)
            });
        }
        assert_eq!(rec.log.len(), MAX_LOG);
        assert_eq!(rec.log[0].time, 5);
        assert!(rec.log[0].summary.len() <= MAX_SUMMARY + '…'.len_utf8());
    }

    #[test]
    fn old_files_get_the_default_policy() {
        let r: SignerRecord = serde_json::from_str("{}").unwrap();
        assert_eq!(r.policy, Policy::default());
    }
}
