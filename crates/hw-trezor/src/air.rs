//! Finding a Trezor: plugged in, or (the Safe 7) nearby over Bluetooth.
//!
//! Bluetooth is only used once the user chooses it, or if a Trezor was used
//! that way before (its name is in the pairing file): looking makes the
//! system ask for permission the first time. A name proves nothing; what
//! the device is, its encrypted channel (THP) shows.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use gallium_hw::radio::{CLOSED, Nearby, Radio, RadioLink, Search};
use gallium_hw::{Choice, Error, Prompt, Question, Ui, Via};

use crate::link::{Kind, Link};

/// How often to look for a device while none is found.
const LOOK: Duration = Duration::from_millis(500);
/// How long a Trezor used before has to show up before others are offered.
const KNOWN_FIRST: Duration = Duration::from_secs(4);
/// How long a search goes on with a problem before it is started anew.
const RETRY: Duration = Duration::from_secs(5);
/// How long connecting to one used before may take before the signer says
/// what may be needed (pairing it with the computer again).
const SLOW: Duration = Duration::from_secs(4);

/// Chosen, but turned off (or not there: on Windows).
const OFF: &str = "Bluetooth is off: turn it on in the signer's Settings (Devices)";

/// The way to plugged in Trezors.
pub trait Cable {
    fn present(&self) -> bool;
    /// Opens the first one, if any.
    fn open(&self) -> Result<Option<Box<dyn Link>>, Error>;
}

struct Air {
    link: Box<dyn RadioLink>,
    name: String,
}

/// The user closed Bluetooth: the call is over.
pub fn closed() -> Error {
    Error::Device(CLOSED.into())
}

fn lost(e: String) -> Error {
    if e == CLOSED {
        return closed();
    }
    Error::Device(format!("Trezor over Bluetooth: {e}"))
}

impl Link for Air {
    fn write(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.link.write(packet).map_err(lost)
    }

    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        self.link.read(timeout).map_err(lost)
    }

    fn kind(&self) -> Kind {
        Kind::Bluetooth
    }

    fn name(&self) -> Option<&str> {
        Some(&self.name)
    }
}

/// How the user connects it.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    Ask,
    Cable,
    Air,
}

pub fn ways() -> Question {
    let choice = |title: &str, detail: &str| Choice {
        title: title.into(),
        detail: detail.into(),
    };
    Question {
        title: "Connect your Trezor".into(),
        choices: vec![
            choice("Pair via cable", "Model One, T, Safe 3, Safe 5, Safe 7"),
            choice("Pair via Bluetooth", "Safe 7"),
        ],
        note: String::new(),
    }
}

/// What it says of itself, where that helps: one in neither state may well
/// be paired with this computer, or was not heard to say it.
fn state(d: &Nearby) -> &'static str {
    match (d.pairing, d.full) {
        (true, true) => "Its list of paired computers is full",
        (true, false) => "Ready to pair",
        (false, _) => "",
    }
}

/// The error of connecting to `d`, and what may be the reason. `known`: it
/// was used from here before.
fn hinted(e: Error, d: &Nearby, known: bool) -> Error {
    let hint = match (d.pairing, d.full) {
        (true, true) => "Its list of paired computers is full: remove one in its menu",
        (false, _) if !known => "If this computer is new to it, start pairing in its menu",
        _ => return e,
    };
    match e {
        Error::Device(why) if why != CLOSED && !why.contains("start pairing in its menu") => {
            Error::Device(format!("{}. {hint}", why.trim_end_matches('.')))
        }
        e => e,
    }
}

pub fn which(nearby: &[Nearby]) -> Question {
    Question {
        title: "Which one is yours?".into(),
        choices: nearby
            .iter()
            .map(|d| Choice {
                title: d.name.clone(),
                detail: state(d).into(),
            })
            .collect(),
        note: "Not here? Start pairing in its menu.".into(),
    }
}

/// The screen, told only what is new.
struct Screen<'a> {
    ui: &'a dyn Ui,
    shown: Option<Prompt>,
}

impl Screen<'_> {
    fn show(&mut self, p: Prompt) {
        if self.shown.as_ref() != Some(&p) {
            self.ui.prompt(p.clone());
            self.shown = Some(p);
        }
    }

    fn choose(
        &mut self,
        what: Question,
        moot: &mut dyn FnMut() -> bool,
    ) -> Result<Option<usize>, Error> {
        self.shown = None;
        self.ui.choose(what, moot)
    }

    /// `known`: used before, so nothing should have to be done for it.
    fn connect(
        &mut self,
        search: Box<dyn Search>,
        device: u32,
        name: String,
        known: bool,
    ) -> Result<Box<dyn Link>, Error> {
        self.ui.step("Connecting");
        self.shown = None;
        if !known {
            self.show(Prompt::Linking(name.clone()));
        }
        let start = Instant::now();
        let ui = self.ui;
        let screen = RefCell::new(&mut *self);
        let cancelled = || {
            if start.elapsed() > SLOW {
                screen.borrow_mut().show(Prompt::Linking(name.clone()));
            }
            ui.cancelled()
        };
        let same = |code: &str, moot: &mut dyn FnMut() -> bool| {
            let yes = ui.same_code(&name, code, moot);
            let mut screen = screen.borrow_mut();
            screen.shown = None;
            if !ui.cancelled() {
                screen.show(Prompt::Linking(name.clone()));
            }
            yes
        };
        let link = search.connect(device, &cancelled, &same);
        match link {
            Ok(link) => Ok(Box::new(Air { link, name })),
            Err(_) if ui.cancelled() => Err(Error::Cancelled),
            Err(e) => Err(lost(e)),
        }
    }
}

/// True at most every [`LOOK`], if one is plugged in.
fn plugged(cable: &dyn Cable) -> impl FnMut() -> bool {
    let mut last = Instant::now();
    move || {
        if last.elapsed() < LOOK {
            return false;
        }
        last = Instant::now();
        cable.present()
    }
}

/// Waits for a Trezor and connects to it. `known`: the names of those used
/// over Bluetooth before.
///
/// One plugged in goes first, then a known one, then the user is asked;
/// unless they chose the way already ([`Ui::via`]): then only that way is
/// used, and over Bluetooth they pick the Trezor, known or not. `again`:
/// the one picked, when the same call connects once more.
pub fn find(
    cable: &dyn Cable,
    radio: Option<&dyn Radio>,
    known: &[String],
    again: Option<&str>,
    ui: &dyn Ui,
) -> Result<Box<dyn Link>, Error> {
    let mut screen = Screen { ui, shown: None };
    let mut way = match ui.via() {
        Some(Via::Usb) => Way::Cable,
        Some(Via::Bluetooth) => Way::Air,
        None if known.is_empty() => Way::Ask,
        None => Way::Air,
    };
    let only_air = ui.via() == Some(Via::Bluetooth);
    let direct = |name: &String| match only_air {
        true => again == Some(name.as_str()),
        false => known.contains(name),
    };
    // Such a one is connected to without asking, once.
    let mut tried = match only_air {
        true => again.is_none(),
        false => known.is_empty(),
    };
    let mut search: Option<(Box<dyn Search>, Instant)> = None;
    loop {
        if ui.cancelled() {
            return Err(Error::Cancelled);
        }
        if !only_air && let Some(l) = cable.open()? {
            ui.bluetooth(false);
            return Ok(l);
        }
        let radio = radio.filter(|r| r.on());
        if only_air && radio.is_none() {
            return Err(Error::Device(OFF.into()));
        }
        if radio.is_some() && way == Way::Ask {
            way = match screen.choose(ways(), &mut plugged(cable))? {
                Some(0) => Way::Cable,
                Some(_) => Way::Air,
                None => Way::Ask,
            };
            continue;
        }
        let Some(radio) = radio.filter(|_| way == Way::Air) else {
            search = None;
            ui.bluetooth(false);
            screen.show(Prompt::Connect);
            std::thread::sleep(LOOK);
            continue;
        };
        let Some((s, since)) = &search else {
            ui.bluetooth(true);
            if !tried {
                ui.step("Starting Bluetooth");
            }
            search = Some((radio.look("trezor").map_err(lost)?, Instant::now()));
            if !tried {
                ui.step("Looking for it nearby");
            }
            continue;
        };
        if s.closed() {
            return Err(closed());
        }
        if let Some(why) = s.problem() {
            screen.show(Prompt::Searching {
                problem: Some(why),
                cable: !only_air,
            });
            if since.elapsed() > RETRY {
                search = None;
            }
            std::thread::sleep(LOOK);
            continue;
        }
        let found = s.found();
        if !tried && let Some(d) = found.iter().find(|d| direct(&d.name)) {
            tried = true;
            let (device, name) = (d.device, d.name.clone());
            let Some((s, _)) = search.take() else {
                continue;
            };
            match screen.connect(s, device, name, true) {
                // Out of reach by now, or not paired with this computer
                // any more: the user chooses.
                Err(e @ Error::Device(_)) if e != closed() => continue,
                r => return r,
            }
        }
        if !tried && since.elapsed() < KNOWN_FIRST {
            std::thread::sleep(LOOK / 2);
            continue;
        }
        if found.is_empty() {
            // A problem shown stays until it is known to be over.
            let first = !matches!(
                screen.shown,
                Some(Prompt::Searching {
                    problem: Some(_),
                    ..
                })
            );
            if first || since.elapsed() > 2 * LOOK {
                screen.show(Prompt::Searching {
                    problem: None,
                    cable: !only_air,
                });
            }
            std::thread::sleep(LOOK / 2);
            continue;
        }
        let mut plugged = plugged(cable);
        // Asked anew when the list changes, or there is no radio.
        let mut moot = || (!only_air && plugged()) || s.problem().is_some() || s.found() != found;
        let picked = screen.choose(which(&found), &mut moot)?;
        if let Some(d) = picked.and_then(|i| found.get(i))
            && let Some((s, _)) = search.take()
        {
            let used = known.contains(&d.name);
            return screen
                .connect(s, d.device, d.name.clone(), only_air && used)
                .map_err(|e| hinted(e, d, used));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};

    use gallium_hw::radio::{Nearby, Same};

    use super::*;
    use crate::link::Closed;

    #[derive(Default)]
    struct World {
        nearby: Mutex<Vec<&'static str>>,
        problem: Mutex<Option<String>>,
        off: AtomicBool,
        /// The next connection fails.
        fails: AtomicBool,
        /// The user closes Bluetooth instead of a connection.
        closes: AtomicBool,
        plugged: AtomicBool,
        /// It is paired with the computer first.
        pairs: AtomicBool,
        /// They say so of themselves.
        pairing: AtomicBool,
        full: AtomicBool,
        looks: AtomicUsize,
    }

    #[derive(Clone)]
    struct W(Arc<World>);

    impl Radio for W {
        fn on(&self) -> bool {
            !self.0.off.load(Relaxed)
        }
        fn look(&self, kind: &'static str) -> Result<Box<dyn Search>, String> {
            assert_eq!(kind, "trezor");
            self.0.looks.fetch_add(1, Relaxed);
            Ok(Box::new(self.clone()))
        }
    }

    impl Search for W {
        fn found(&self) -> Vec<Nearby> {
            let n = self.0.nearby.lock().unwrap();
            (0..)
                .zip(n.iter())
                .map(|(device, name)| Nearby {
                    device,
                    name: name.to_string(),
                    pairing: self.0.pairing.load(Relaxed),
                    full: self.0.full.load(Relaxed),
                })
                .collect()
        }
        fn closed(&self) -> bool {
            self.0.closes.load(Relaxed) && self.0.nearby.lock().unwrap().is_empty()
        }
        fn problem(&self) -> Option<String> {
            self.0.problem.lock().unwrap().clone()
        }
        fn connect(
            self: Box<Self>,
            _: u32,
            _: &dyn Fn() -> bool,
            same: &Same,
        ) -> Result<Box<dyn RadioLink>, String> {
            if self.0.pairs.load(Relaxed) && !same("012 345", &mut || false) {
                return Err("not paired".into());
            }
            if self.0.closes.load(Relaxed) {
                return Err(CLOSED.into());
            }
            match self.0.fails.swap(false, Relaxed) {
                true => Err("out of reach".into()),
                false => Ok(self),
            }
        }
    }

    impl RadioLink for W {
        fn write(&mut self, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn read(&mut self, _: Duration) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    impl Cable for W {
        fn present(&self) -> bool {
            self.0.plugged.load(Relaxed)
        }
        fn open(&self) -> Result<Option<Box<dyn Link>>, Error> {
            Ok(self
                .present()
                .then(|| Box::new(Closed(Kind::Usb)) as Box<dyn Link>))
        }
    }

    #[derive(Clone, Copy)]
    enum Pick {
        Item(usize),
        Moot,
        Stop,
    }
    use Pick::*;

    /// Answers from a script; `on_prompt` acts when something is shown.
    struct Script<'a> {
        /// The choices expected, and the answer.
        answers: Mutex<Vec<(Vec<&'static str>, Pick)>>,
        steps: Mutex<Vec<&'static str>>,
        bluetooth: AtomicBool,
        on_prompt: &'a (dyn Fn(&Prompt) + Sync),
        via: Option<Via>,
    }

    impl Ui for Script<'_> {
        fn prompt(&self, p: Prompt) {
            (self.on_prompt)(&p);
        }
        fn cancelled(&self) -> bool {
            false
        }
        fn via(&self) -> Option<Via> {
            self.via
        }
        fn same_code(&self, device: &str, code: &str, _: &mut dyn FnMut() -> bool) -> bool {
            assert_eq!((device, code), ("A", "012 345"));
            self.steps.lock().unwrap().push("Compared");
            true
        }
        fn step(&self, what: &'static str) {
            self.steps.lock().unwrap().push(what);
        }
        fn bluetooth(&self, on: bool) {
            self.bluetooth.store(on, Relaxed);
        }
        fn choose(
            &self,
            what: Question,
            moot: &mut dyn FnMut() -> bool,
        ) -> Result<Option<usize>, Error> {
            let mut a = self.answers.lock().unwrap();
            assert!(!a.is_empty(), "not expected: {what:?}");
            let (expected, pick) = a.remove(0);
            let titles: Vec<_> = what.choices.iter().map(|c| c.title.as_str()).collect();
            assert_eq!(titles, expected);
            match pick {
                Item(i) => Ok(Some(i)),
                Stop => Err(Error::Cancelled),
                Moot => {
                    while !moot() {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(None)
                }
            }
        }
    }

    const WAYS: [&str; 2] = ["Pair via cable", "Pair via Bluetooth"];

    /// Runs `find`; the name connected to (none: by cable) and the steps.
    fn run(
        w: &W,
        known: &[&str],
        answers: Vec<(Vec<&'static str>, Pick)>,
        on_prompt: &(dyn Fn(&Prompt) + Sync),
    ) -> Result<(Option<String>, Vec<&'static str>), Error> {
        run_via(w, None, known, None, answers, on_prompt)
    }

    fn run_via(
        w: &W,
        via: Option<Via>,
        known: &[&str],
        again: Option<&str>,
        answers: Vec<(Vec<&'static str>, Pick)>,
        on_prompt: &(dyn Fn(&Prompt) + Sync),
    ) -> Result<(Option<String>, Vec<&'static str>), Error> {
        let ui = Script {
            answers: Mutex::new(answers),
            steps: Mutex::default(),
            bluetooth: AtomicBool::new(false),
            on_prompt,
            via,
        };
        let known: Vec<String> = known.iter().map(|s| s.to_string()).collect();
        let l = find(w, Some(w), &known, again, &ui).map(|l| l.name().map(str::to_string));
        assert!(ui.answers.lock().unwrap().is_empty(), "all asked");
        if let Ok(name) = &l {
            assert_eq!(ui.bluetooth.load(Relaxed), name.is_some());
        }
        l.map(|n| (n, ui.steps.into_inner().unwrap()))
    }

    fn world(nearby: &[&'static str]) -> W {
        let w = World::default();
        *w.nearby.lock().unwrap() = nearby.to_vec();
        W(Arc::new(w))
    }

    /// Everything to choose fits its line on the signer.
    #[test]
    fn short_enough_for_the_signer() {
        for c in ways().choices {
            assert!(c.title.len() <= 28 && c.detail.len() <= 40, "{c:?}");
        }
        for (pairing, full) in [(true, true), (true, false), (false, true)] {
            assert!(state(&near(pairing, full)).len() <= 40);
        }
    }

    fn near(pairing: bool, full: bool) -> Nearby {
        Nearby {
            device: 0,
            name: "A".into(),
            pairing,
            full,
        }
    }

    /// What a Trezor says of itself is told with its name, and with the
    /// error if it cannot be connected to.
    #[test]
    fn what_it_says_is_told() {
        let detail = |p, f| which(&[near(p, f)]).choices[0].detail.clone();
        assert_eq!(detail(false, false), "");
        assert_eq!(detail(false, true), "");
        assert_eq!(detail(true, false), "Ready to pair");
        assert_eq!(detail(true, true), "Its list of paired computers is full");
        let fails = |pairing, full, known: &[&str]| {
            let w = world(&["A"]);
            w.0.fails.store(true, Relaxed);
            w.0.pairing.store(pairing, Relaxed);
            w.0.full.store(full, Relaxed);
            let ask = vec![(vec!["A"], Item(0))];
            match run_via(&w, Some(Via::Bluetooth), known, None, ask, &|_| {}) {
                Err(Error::Device(e)) => e,
                r => panic!("{r:?}"),
            }
        };
        let plain = "Trezor over Bluetooth: out of reach";
        assert_eq!(fails(true, false, &[]), plain);
        assert_eq!(fails(false, false, &["A"]), plain);
        assert!(fails(false, false, &[]).ends_with("start pairing in its menu"));
        assert!(fails(true, true, &["A"]).ends_with("remove one in its menu"));
        // Not said twice, and nothing added to what the user did.
        let e = Error::Device("x: start pairing in its menu, then try again".into());
        assert_eq!(hinted(e.clone(), &near(false, false), false), e);
        for e in [closed(), Error::Cancelled] {
            assert_eq!(hinted(e.clone(), &near(true, true), false), e);
        }
    }

    /// Heard later, it is added to the list.
    #[test]
    fn the_list_follows_what_they_say() {
        let w = world(&["A"]);
        let w2 = w.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            w2.0.pairing.store(true, Relaxed);
        });
        let ask = vec![
            (WAYS.to_vec(), Item(1)),
            (vec!["A"], Moot),
            (vec!["A"], Item(0)),
        ];
        assert_eq!(run(&w, &[], ask, &|_| {}), named("A", &["Connecting"]));
        t.join().unwrap();
    }

    fn named(
        name: &str,
        steps: &[&'static str],
    ) -> Result<(Option<String>, Vec<&'static str>), Error> {
        Ok((Some(name.into()), steps.to_vec()))
    }

    #[test]
    fn chosen_by_the_user() {
        let w = world(&["A", "B"]);
        let ask = vec![(WAYS.to_vec(), Item(1)), (vec!["A", "B"], Item(1))];
        assert_eq!(run(&w, &[], ask, &|_| {}), named("B", &["Connecting"]));
        // Stopped, or by cable: nothing is looked for.
        let w = world(&["A"]);
        let got = run(&w, &[], vec![(WAYS.to_vec(), Stop)], &|_| {});
        assert_eq!(got, Err(Error::Cancelled));
        let got = run(&w, &[], vec![(WAYS.to_vec(), Item(0))], &|p| {
            assert_eq!(*p, Prompt::Connect);
            w.0.plugged.store(true, Relaxed);
        });
        assert_eq!(got, Ok((None, vec![])));
        assert_eq!(w.0.looks.load(Relaxed), 0);
    }

    /// One that shows up later is added to the list.
    #[test]
    fn the_list_follows_what_is_nearby() {
        let w = world(&["A"]);
        let w2 = w.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            w2.0.nearby.lock().unwrap().push("B");
        });
        let ask = vec![
            (WAYS.to_vec(), Item(1)),
            (vec!["A"], Moot),
            (vec!["A", "B"], Item(1)),
        ];
        assert_eq!(run(&w, &[], ask, &|_| {}), named("B", &["Connecting"]));
        t.join().unwrap();
    }

    /// The computer's pairing code is compared while it connects.
    #[test]
    fn paired_with_the_computer() {
        let w = world(&["A"]);
        w.0.pairs.store(true, Relaxed);
        let ask = vec![(WAYS.to_vec(), Item(1)), (vec!["A"], Item(0))];
        let steps = ["Connecting", "Compared"];
        assert_eq!(run(&w, &[], ask, &|_| {}), named("A", &steps));
    }

    #[test]
    fn a_known_one_is_not_asked_about() {
        let w = world(&["A", "B"]);
        let start = ["Starting Bluetooth", "Looking for it nearby"];
        let direct = [start[0], start[1], "Connecting"];
        assert_eq!(run(&w, &["B"], vec![], &|_| {}), named("B", &direct));
        // Unless it cannot be reached: then the user chooses.
        w.0.fails.store(true, Relaxed);
        let ask = vec![(vec!["A", "B"], Item(0))];
        let steps = [start[0], start[1], "Connecting", "Connecting"];
        assert_eq!(run(&w, &["B"], ask, &|_| {}), named("A", &steps));
        // Not there: others are offered after a while.
        let ask = vec![(vec!["A", "B"], Item(0))];
        assert_eq!(run(&w, &["C"], ask, &|_| {}), named("A", &direct));
    }

    /// Closed in its window, while looking or while connecting: over, and
    /// not looked for again.
    #[test]
    fn closed_by_the_user() {
        for nearby in [&[][..], &["A"]] {
            let w = world(nearby);
            w.0.closes.store(true, Relaxed);
            assert_eq!(run(&w, &["A"], vec![], &|_| {}), Err(closed()));
            assert_eq!(w.0.looks.load(Relaxed), 1);
        }
    }

    #[test]
    fn the_cable_goes_first() {
        let w = world(&["A"]);
        w.0.plugged.store(true, Relaxed);
        assert_eq!(run(&w, &["A"], vec![], &|_| {}), Ok((None, vec![])));
        assert_eq!(w.0.looks.load(Relaxed), 0);
        // Plugged in while the question is up.
        w.0.plugged.store(false, Relaxed);
        let w2 = w.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            w2.0.plugged.store(true, Relaxed);
        });
        let ask = vec![(WAYS.to_vec(), Moot)];
        assert_eq!(run(&w, &[], ask, &|_| {}), Ok((None, vec![])));
        t.join().unwrap();
    }

    /// Chosen in the app: only that way, whatever was used before or is
    /// plugged in.
    #[test]
    fn the_way_chosen_is_the_only_one() {
        let usb = Some(Via::Usb);
        let w = world(&["A"]);
        let got = run_via(&w, usb, &["A"], None, vec![], &|p| {
            assert_eq!(*p, Prompt::Connect);
            w.0.plugged.store(true, Relaxed);
        });
        assert_eq!(got, Ok((None, vec![])));
        assert_eq!(w.0.looks.load(Relaxed), 0);
        // Over Bluetooth: a known one is offered with the others.
        let air = Some(Via::Bluetooth);
        let w = world(&["A", "B"]);
        w.0.plugged.store(true, Relaxed);
        let ask = vec![(vec!["A", "B"], Item(1))];
        let got = run_via(&w, air, &["A"], None, ask, &|_| {});
        assert_eq!(got, named("B", &["Connecting"]));
        // Connecting once more: the one picked, not asked again.
        let got = run_via(&w, air, &["A"], Some("B"), vec![], &|_| {});
        let steps = ["Starting Bluetooth", "Looking for it nearby", "Connecting"];
        assert_eq!(got, named("B", &steps));
        // Turned off in Settings: said, not waited for.
        w.0.off.store(true, Relaxed);
        let got = run_via(&w, air, &["A"], None, vec![], &|_| {});
        assert_eq!(got, Err(Error::Device(OFF.into())));
    }

    #[test]
    fn a_problem_is_shown_until_it_is_over() {
        let w = world(&["A"]);
        *w.0.problem.lock().unwrap() = Some("off".into());
        let shown = Mutex::new(Vec::new());
        let ask = vec![(WAYS.to_vec(), Item(1)), (vec!["A"], Item(0))];
        let got = run(&w, &[], ask, &|p| {
            shown.lock().unwrap().push(p.clone());
            *w.0.problem.lock().unwrap() = None;
        });
        assert_eq!(got, named("A", &["Connecting"]));
        assert_eq!(
            *shown.lock().unwrap(),
            [
                Prompt::Searching {
                    problem: Some("off".into()),
                    cable: true
                },
                Prompt::Linking("A".into())
            ]
        );
        // Turned off in Settings: only the cable, nothing asked.
        w.0.off.store(true, Relaxed);
        let got = run(&w, &["A"], vec![], &|p| {
            assert_eq!(*p, Prompt::Connect);
            w.0.plugged.store(true, Relaxed);
        });
        assert_eq!(got, Ok((None, vec![])));
    }
}
