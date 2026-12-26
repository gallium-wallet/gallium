//! System notifications about the open wallets (off by default): which news
//! go into one, their wording, and what a click opens. What is news is
//! found in `gallium_core::news`; showing it is `system`, per platform.
//!
//! A notification can be read on a locked screen and stays in the system's
//! own history, so the text names no wallet and no address, and amounts
//! only when asked for.

use std::time::{Duration, Instant};

use gallium_core::bitcoin::Txid;
use gallium_core::news::{News, NewsKind};

use crate::fmt::{self, Unit};

#[cfg(target_os = "macos")]
#[path = "notify/macos.rs"]
mod system;
#[cfg(target_os = "linux")]
#[path = "notify/linux.rs"]
mod system;
#[cfg(windows)]
#[path = "notify/windows.rs"]
mod system;

/// What the user can know or do when the system shows none.
pub use system::WHY_BLOCKED;

/// News come in bursts (one block, a wallet catching up): they are shown
/// once it has been quiet for this long, or after `GAP` at the latest.
const QUIET: Duration = Duration::from_secs(2);
/// At most one notification in this time, whatever a server sends.
const GAP: Duration = Duration::from_secs(30);
/// Clicks are answered for this many of the last notifications.
const REMEMBERED: usize = 50;

/// How the id of a test notification starts: macOS shows it also while
/// Gallium is the active program.
const TEST: &str = "test-";

/// What the system says back.
pub enum Answer {
    /// Whether it lets Gallium show notifications.
    Allowed(bool),
    /// The notification with this id was clicked. `token`: what lets a
    /// window come to the front (Linux, where the desktop gives one).
    Clicked { id: String, token: Option<String> },
}

/// What a click opens, besides bringing Gallium to the front.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A transaction, in the wallet (`Session::key`) it was news in.
    Tx(u64, Txid),
    Alerts,
    /// The test notification: the About window.
    About,
    Nothing,
}

#[derive(Default)]
struct Queue {
    /// With the wallet each is about (`Session::key`).
    news: Vec<(u64, News)>,
    first: Option<Instant>,
    last: Option<Instant>,
    shown: Option<Instant>,
}

impl Queue {
    fn add(&mut self, wallet: u64, news: Vec<News>, now: Instant) {
        if !news.is_empty() {
            self.first.get_or_insert(now);
            self.last = Some(now);
            self.news.extend(news.into_iter().map(|n| (wallet, n)));
        }
    }

    /// The news for one notification, if it is time for it.
    fn take(&mut self, now: Instant) -> Vec<(u64, News)> {
        let past = |t: Option<Instant>, d| t.is_none_or(|t| now.duration_since(t) >= d);
        if self.news.is_empty()
            || !past(self.shown, GAP)
            || !(past(self.last, QUIET) || past(self.first, GAP))
        {
            return Vec::new();
        }
        self.shown = Some(now);
        self.first = None;
        std::mem::take(&mut self.news)
    }
}

/// Title and text. `amounts`: the unit to show the amount in, if at all
/// (only for a single transaction: wallets may be on different networks).
fn text(news: &[(u64, News)], amounts: Option<Unit>) -> (String, String) {
    if let [(_, n)] = news {
        let (title, body) = match n.kind {
            NewsKind::Incoming { confirmed: false } => ("Incoming payment", "Not confirmed yet."),
            NewsKind::Incoming { confirmed: true } => ("Incoming payment", "Confirmed."),
            NewsKind::Confirmed => ("Payment confirmed", "A payment you sent is in a block."),
            NewsKind::Spent => (
                "Coins were spent",
                "By a transaction this Gallium did not send.",
            ),
            NewsKind::Alert => ("Gallium has an alert", "Open Gallium to read it."),
        };
        let body = match amounts {
            Some(u) if n.txid.is_some() && n.kind != NewsKind::Alert => {
                format!("{}. {body}", fmt::amount(n.sats, u))
            }
            _ => body.to_string(),
        };
        return (title.into(), body);
    }
    let count = |f: fn(&NewsKind) -> bool| news.iter().filter(|(_, n)| f(&n.kind)).count();
    let line = |n: usize, one: &str, many: &str| match n {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{} {many}", fmt::count(n as u64))),
    };
    // What may need the user first: a long text is cut at the end.
    let lines: Vec<String> = [
        line(
            count(|k| *k == NewsKind::Spent),
            "spend this Gallium did not send",
            "spends this Gallium did not send",
        ),
        line(count(|k| *k == NewsKind::Alert), "alert", "alerts"),
        line(
            count(|k| matches!(k, NewsKind::Incoming { .. })),
            "incoming payment",
            "incoming payments",
        ),
        line(
            count(|k| *k == NewsKind::Confirmed),
            "sent payment confirmed",
            "sent payments confirmed",
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    ("News in your wallets".into(), lines.join(", "))
}

fn target(news: &[(u64, News)]) -> Target {
    if news.iter().any(|(_, n)| n.kind == NewsKind::Alert) {
        return Target::Alerts;
    }
    // One transaction can be news in several open wallets: a spend is what
    // the user should look at.
    let spent = news.iter().find(|(_, n)| n.kind == NewsKind::Spent);
    match spent.or(news.first()) {
        Some((wallet, first)) if news.iter().all(|(_, n)| n.txid == first.txid) => first
            .txid
            .map_or(Target::Nothing, |t| Target::Tx(*wallet, t)),
        _ => Target::Nothing,
    }
}

pub struct Notifier {
    system: Option<system::System>,
    queue: Queue,
    /// Ids of this run start with it: a click on one from an earlier run
    /// only brings Gallium to the front.
    run: u64,
    count: u64,
    targets: Vec<(String, Target)>,
    /// A test notification waits for the system's word that it may be shown.
    test: bool,
}

impl Notifier {
    pub fn new() -> Self {
        Notifier {
            system: system::System::new(),
            queue: Queue::default(),
            run: gallium_core::bitcoin::secp256k1::rand::random(),
            count: 0,
            targets: Vec::new(),
            test: false,
        }
    }

    /// Whether this system (and this way of running Gallium) has them.
    pub fn supported(&self) -> bool {
        self.system.is_some()
    }

    /// Asks the system for its permission: it asks the user the first time.
    pub fn ask(&self) {
        if let Some(s) = &self.system {
            s.ask();
        }
    }

    /// Asks whether they are allowed, without asking the user.
    pub fn check(&self) {
        if let Some(s) = &self.system {
            s.check();
        }
    }

    /// `wallet`: its `Session::key`.
    pub fn add(&mut self, wallet: u64, news: Vec<News>) {
        self.queue.add(wallet, news, Instant::now());
    }

    /// Turned off: what waits is not shown, and what was set up in the
    /// system for them is removed.
    pub fn turn_off(&mut self) {
        self.queue = Queue::default();
        self.test = false;
        if let Some(s) = &self.system {
            s.forget();
        }
    }

    /// Asked for a test notification: shown by [`Self::allowed`], once the
    /// system (and there the user, the first time) allows it.
    pub fn test(&mut self) {
        self.test = true;
        self.ask();
    }

    /// The system's answer came: shows the test notification if one waits
    /// for it. Returns whether it did.
    pub fn allowed(&mut self, ok: bool) -> bool {
        let Some(s) = self.system.as_ref().filter(|_| self.test) else {
            return false;
        };
        self.test = false;
        if ok {
            self.count += 1;
            let id = format!("{TEST}{:016x}-{}", self.run, self.count);
            s.show(
                &id,
                "Test notification",
                "Notifications from Gallium look like this.",
            );
            self.remember(id, Target::About);
        }
        ok
    }

    /// Shows what is due. `amounts` as in [`text`].
    pub fn show_due(&mut self, amounts: Option<Unit>) {
        let news = self.queue.take(Instant::now());
        let Some(s) = self.system.as_ref().filter(|_| !news.is_empty()) else {
            return;
        };
        self.count += 1;
        let id = format!("{:016x}-{}", self.run, self.count);
        let (title, body) = text(&news, amounts);
        s.show(&id, &title, &body);
        self.remember(id, target(&news));
    }

    fn remember(&mut self, id: String, target: Target) {
        if self.targets.len() == REMEMBERED {
            self.targets.remove(0);
        }
        self.targets.push((id, target));
    }

    pub fn answers(&self) -> Vec<Answer> {
        self.system
            .as_ref()
            .map(|s| s.answers())
            .unwrap_or_default()
    }

    pub fn target(&self, id: &str) -> Target {
        self.targets
            .iter()
            .find(|(i, _)| i == id)
            .map_or(Target::Nothing, |(_, t)| *t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gallium_core::bitcoin::hashes::Hash;

    /// News of the wallet with key 3.
    fn news(kind: NewsKind) -> (u64, News) {
        let news = News {
            kind,
            txid: Some(Txid::from_byte_array([7; 32])),
            sats: 1_234_567,
        };
        (3, news)
    }

    const ALL: [NewsKind; 5] = [
        NewsKind::Incoming { confirmed: false },
        NewsKind::Incoming { confirmed: true },
        NewsKind::Confirmed,
        NewsKind::Spent,
        NewsKind::Alert,
    ];

    #[test]
    fn amounts_only_when_asked_for() {
        for k in ALL {
            let (title, body) = text(&[news(k)], None);
            assert!(!format!("{title}{body}").contains(|c: char| c.is_ascii_digit()));
        }
        let one = [news(NewsKind::Incoming { confirmed: false })];
        assert_eq!(
            text(&one, Some(Unit::Sat)).1,
            "1 234 567 sat. Not confirmed yet."
        );
        // Several: counts only, what may need the user first.
        let (_, body) = text(&ALL.map(news), Some(Unit::Sat));
        assert_eq!(
            body,
            "1 spend this Gallium did not send, 1 alert, 2 incoming payments, 1 sent payment confirmed"
        );
    }

    #[test]
    fn a_click_opens_what_it_was_about() {
        let tx = Txid::from_byte_array([7; 32]);
        assert_eq!(target(&[news(NewsKind::Spent)]), Target::Tx(3, tx));
        assert_eq!(target(&[news(NewsKind::Alert)]), Target::Alerts);
        assert_eq!(target(&ALL.map(news)), Target::Alerts);
        // One payment between two open wallets, sent by another program:
        // the wallet it was spent from (3), whichever came first.
        let (_, incoming) = news(NewsKind::Incoming { confirmed: false });
        let both = [(5, incoming), news(NewsKind::Spent)];
        assert_eq!(target(&both), Target::Tx(3, tx));
        // Different transactions.
        let mut other = news(NewsKind::Spent);
        other.1.txid = Some(Txid::from_byte_array([8; 32]));
        assert_eq!(target(&[news(NewsKind::Spent), other]), Target::Nothing);
    }

    #[test]
    fn bursts_become_one_and_floods_are_held_back() {
        let s = Duration::from_secs;
        let t = Instant::now();
        let mut q = Queue::default();
        let one = || vec![news(NewsKind::Confirmed).1];
        q.add(1, one(), t);
        q.add(2, one(), t + s(1));
        assert!(q.take(t + s(2)).is_empty(), "still coming in");
        // Each still with its own wallet: a payment from one open wallet
        // to another is in both.
        let wallets: Vec<u64> = q.take(t + s(3)).iter().map(|n| n.0).collect();
        assert_eq!(wallets, [1, 2]);
        assert!(q.take(t + s(100)).is_empty());
        // One each second, without end: one notification per GAP.
        let t = t + s(200);
        let mut shown = Vec::new();
        for i in 0..120 {
            q.add(1, one(), t + s(i));
            if !q.take(t + s(i)).is_empty() {
                shown.push(i);
            }
        }
        assert_eq!(shown, [30, 61, 92]);
    }
}
