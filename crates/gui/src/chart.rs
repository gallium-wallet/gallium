//! The balance-over-time chart on top of History: a step line of the
//! wallet balance, downsampled to a fixed number of columns so 200k
//! transactions draw as fast as 20. Each column keeps its low and high, so
//! a short spike still shows as a vertical stroke.
//!
//! Coordinates: the path is in a 1000 × 100 viewbox (y down, 0 = top);
//! ticks and hover points are fractions 0..1 of the plot.

use gallium_core::wallet::TxSummary;

use crate::fmt::{self, Unit};

/// Columns the time range is divided into.
pub const COLUMNS: usize = 240;
const VIEW_W: f64 = 1000.0;
const VIEW_H: f64 = 100.0;

pub struct Tick {
    /// 0..1 along the axis (x: left to right; y: bottom to top).
    pub pos: f32,
    pub label: String,
}

pub struct Point {
    /// 0..1 from the left.
    pub x: f32,
    /// 0..1 from the top.
    pub y: f32,
    pub tip: String,
}

pub struct Chart {
    pub path: String,
    /// The same, closed along the bottom.
    pub area: String,
    /// The balance now: 0..1 from the top.
    pub end: f32,
    pub y_ticks: Vec<Tick>,
    pub x_ticks: Vec<Tick>,
    pub points: Vec<Point>,
}

#[derive(Clone, Copy)]
struct Column {
    min: i64,
    max: i64,
    last: i64,
    /// Time of the last transaction in this column, if any.
    time: Option<u64>,
    txs: usize,
}

/// A step size of 1, 2 or 5 × 10^n giving about `n` steps up to `max`.
fn nice_step(max: u64, n: u64) -> u64 {
    let raw = (max / n).max(1);
    let mut p = 1u64;
    while p.saturating_mul(10) <= raw {
        p *= 10;
    }
    [1, 2, 5, 10]
        .iter()
        .map(|m| m * p)
        .find(|s| *s >= raw)
        .unwrap_or(10 * p)
}

/// The ranges to choose from, as in the window: 1M, 3M, 6M, 1Y and All.
pub const RANGES: [Option<u64>; 5] = [Some(30), Some(91), Some(182), Some(365), None];

/// The chart for `history` (oldest first, as the wallet keeps it), up to
/// `now`: of the last `days`, or (also where the history is shorter) from
/// the first transaction. None without transactions.
pub fn build(history: &[TxSummary], now: u64, days: Option<u64>, unit: Unit) -> Option<Chart> {
    let first = history.first()?;
    // Times are not strictly ordered (unconfirmed ones use first-seen):
    // keep them monotonic so the line never goes back in time.
    let mut t = first.time;
    let times: Vec<u64> = history
        .iter()
        .map(|s| {
            t = t.max(s.time);
            t
        })
        .collect();
    let t1 = now.max(*times.last()?).max(first.time + 3600);
    let t0 = days.map_or(first.time, |d| {
        t1.saturating_sub(d * 86_400).max(first.time)
    });
    // The balance the range opens with: of the last one before it.
    let skip = times.partition_point(|&t| t < t0);
    let start_balance = match skip.checked_sub(1) {
        Some(i) => history[i].balance_after,
        None => first.balance_after - first.delta,
    };
    let (history, times) = (&history[skip..], &times[skip..]);
    let span = (t1 - t0) as f64;
    let col_of = |t: u64| (((t - t0) as f64 / span * COLUMNS as f64) as usize).min(COLUMNS - 1);

    let mut cols: Vec<Option<Column>> = vec![None; COLUMNS];
    for (s, &t) in history.iter().zip(times) {
        let c = cols[col_of(t)].get_or_insert(Column {
            min: s.balance_after,
            max: s.balance_after,
            last: s.balance_after,
            time: None,
            txs: 0,
        });
        c.min = c.min.min(s.balance_after);
        c.max = c.max.max(s.balance_after);
        c.last = s.balance_after;
        c.time = Some(t);
        c.txs += 1;
    }
    let top = cols
        .iter()
        .flatten()
        .map(|c| c.max)
        .chain([start_balance])
        .max()
        .unwrap_or(0)
        .max(1) as u64;
    let step = nice_step(top, 3);
    let y_max = top.div_ceil(step) * step;
    let y = |v: i64| VIEW_H - (v.max(0) as f64 / y_max as f64) * VIEW_H;

    let mut path = format!("M 0 {:.2}", y(start_balance));
    let mut points = Vec::with_capacity(COLUMNS);
    let mut level = start_balance;
    for (i, c) in cols.iter().enumerate() {
        let x = i as f64 / COLUMNS as f64 * VIEW_W;
        let col_end = t0 + ((i + 1) as f64 / COLUMNS as f64 * span) as u64;
        match c {
            Some(c) => {
                path += &format!(" L {x:.2} {:.2}", y(level));
                if c.min != c.max {
                    path += &format!(" L {x:.2} {:.2} L {x:.2} {:.2}", y(c.min), y(c.max));
                }
                path += &format!(" L {x:.2} {:.2}", y(c.last));
                level = c.last;
                let n = if c.txs == 1 {
                    "1 transaction".to_string()
                } else {
                    format!("{} transactions", c.txs)
                };
                points.push(Point {
                    x: (i as f32 + 0.5) / COLUMNS as f32,
                    y: (y(level) / VIEW_H) as f32,
                    tip: format!(
                        "{}\n{}  ·  {n}",
                        fmt::date(c.time.unwrap_or(col_end)),
                        fmt::amount(level.max(0) as u64, unit)
                    ),
                });
            }
            None => points.push(Point {
                x: (i as f32 + 0.5) / COLUMNS as f32,
                y: (y(level) / VIEW_H) as f32,
                tip: format!(
                    "{}\n{}",
                    fmt::date(col_end),
                    fmt::amount(level.max(0) as u64, unit)
                ),
            }),
        }
    }
    path += &format!(" L {VIEW_W} {:.2}", y(level));
    let area = format!("{path} L {VIEW_W} {VIEW_H} L 0 {VIEW_H} Z");

    let y_ticks = (0..=y_max / step)
        .map(|k| Tick {
            pos: (k * step) as f32 / y_max as f32,
            label: fmt::axis(k * step, unit),
        })
        .collect();
    let label = |t: u64| {
        if span <= 2.0 * 86_400.0 {
            fmt::time(t)
        } else if span <= 300.0 * 86_400.0 {
            fmt::day(t)
        } else {
            fmt::month(t)
        }
    };
    let x_ticks = (0..=4)
        .map(|k| {
            let f = k as f64 / 4.0;
            Tick {
                pos: f as f32,
                label: label(t0 + (f * span) as u64),
            }
        })
        .collect();
    Some(Chart {
        path,
        area,
        end: (y(level) / VIEW_H) as f32,
        y_ticks,
        x_ticks,
        points,
    })
}

#[cfg(test)]
mod tests {
    use gallium_core::wallet::TxKind;

    use super::*;

    fn tx(time: u64, delta: i64, balance_after: i64) -> TxSummary {
        TxSummary {
            txid: bitcoin::hashes::Hash::from_byte_array([0; 32]),
            height: Some(1),
            time,
            kind: if delta >= 0 {
                TxKind::Incoming
            } else {
                TxKind::Outgoing
            },
            delta,
            fee: None,
            vsize: 0,
            compartments: Vec::new(),
            mixed: false,
            counterparty: None,
            balance_after,
            label: String::new(),
            ours: false,
            conflicted: false,
            replaced_by: None,
            server_dropped: false,
        }
    }

    #[test]
    fn steps() {
        assert_eq!(nice_step(300_000, 3), 100_000);
        assert_eq!(nice_step(184_956, 3), 100_000);
        assert_eq!(nice_step(50, 3), 20);
        assert_eq!(nice_step(0, 3), 1);
    }

    #[test]
    fn empty_history_has_no_chart() {
        assert!(build(&[], 1000, None, Unit::Sat).is_none());
    }

    #[test]
    fn step_line_axes_and_tips() {
        let day = 86_400;
        let t0 = 1_761_436_800; // 26 Oct 2025
        let h = [tx(t0, 210_000, 210_000), tx(t0 + 2 * day, -25_044, 184_956)];
        let c = build(&h, t0 + 60 * day, None, Unit::Sat).unwrap();
        assert!(c.path.starts_with("M 0 100.00"));
        assert!(c.path.ends_with(" L 1000 38.35"));
        // 0, 100 000, 200 000, 300 000 sat.
        let labels: Vec<&str> = c.y_ticks.iter().map(|t| t.label.as_str()).collect();
        assert_eq!(labels, ["0", "100 000", "200 000", "300 000"]);
        assert_eq!(c.x_ticks.first().unwrap().label, "26 Oct");
        assert_eq!(c.points.len(), COLUMNS);
        assert!(c.points[0].tip.contains("210 000 sat"));
        assert!(c.points.last().unwrap().tip.contains("184 956 sat"));
        assert!(c.points.iter().all(|p| (0.0..=1.0).contains(&p.y)));
    }

    #[test]
    fn a_range_opens_with_the_balance_before_it() {
        let day = 86_400;
        let t0 = 1_761_436_800;
        let h = [
            tx(t0, 300_000, 300_000),
            tx(t0 + 100 * day, -100_000, 200_000),
        ];
        // The payment of day 100 is inside the last 30 days of day 110.
        let c = build(&h, t0 + 110 * day, Some(30), Unit::Sat).unwrap();
        assert!(c.path.starts_with("M 0 0.00"), "{}", c.path);
        assert!(c.points[0].tip.contains("300 000 sat"));
        assert!(c.points.last().unwrap().tip.contains("200 000 sat"));
        assert!((c.end - 1.0 / 3.0).abs() < 0.001);
        // Nothing in the last 30 days of day 200: the balance, level.
        let c = build(&h, t0 + 200 * day, Some(30), Unit::Sat).unwrap();
        assert_eq!(c.path, "M 0 0.00 L 1000 0.00");
        assert!(c.points[0].tip.contains("200 000 sat"));
        // Longer than the history: all of it.
        let all = build(&h, t0 + 110 * day, None, Unit::Sat).unwrap();
        let year = build(&h, t0 + 110 * day, Some(365), Unit::Sat).unwrap();
        assert_eq!(year.path, all.path);
        assert!(all.path.starts_with("M 0 100.00"));
    }

    #[test]
    fn many_transactions_stay_bounded() {
        let h: Vec<TxSummary> = (0..200_000u64)
            .map(|i| tx(1_700_000_000 + i * 60, 1, (i + 1) as i64))
            .collect();
        let c = build(&h, 1_700_000_000 + 200_000 * 60, None, Unit::Btc).unwrap();
        // At most a handful of segments per column, whatever the history.
        assert!(c.path.matches('L').count() <= 4 * COLUMNS + 1);
        assert_eq!(c.points.len(), COLUMNS);
    }
}
