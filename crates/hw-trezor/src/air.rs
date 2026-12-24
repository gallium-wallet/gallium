//! Finding a Trezor: plugged in, or (the Safe 7) nearby over Bluetooth.
//!
//! Bluetooth is only used once the user says so, or if a Trezor was used
//! that way before (its name is in the pairing file): looking makes the
//! system ask for permission the first time. A name proves nothing; what
//! the device is, its encrypted channel (THP) shows.

use std::time::{Duration, Instant};

use gallium_hw::radio::{Radio, RadioLink, Search};
use gallium_hw::{Answer, Error, Offer, Prompt, Ui};

use crate::link::{Kind, Link};

/// How often to look for a device while none is found.
const LOOK: Duration = Duration::from_millis(500);
/// How long a Trezor used before has to show up before others are offered.
const KNOWN_FIRST: Duration = Duration::from_secs(4);
/// How long a search goes on with a problem before it is started anew.
const RETRY: Duration = Duration::from_secs(5);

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

fn lost(e: String) -> Error {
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

    fn offer(&mut self, what: Offer, moot: &mut dyn FnMut() -> bool) -> Result<Answer, Error> {
        self.shown = None;
        self.ui.offer(what, moot)
    }

    fn connect(
        &mut self,
        search: Box<dyn Search>,
        device: u32,
        name: String,
    ) -> Result<Box<dyn Link>, Error> {
        self.show(Prompt::Linking(name.clone()));
        match search.connect(device, &|| self.ui.cancelled()) {
            Ok(link) => Ok(Box::new(Air { link, name })),
            Err(_) if self.ui.cancelled() => Err(Error::Cancelled),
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

/// Waits for a Trezor and connects to it. One plugged in always goes
/// first. `known`: the names of those used over Bluetooth before.
pub fn find(
    cable: &dyn Cable,
    radio: Option<&dyn Radio>,
    known: &[String],
    ui: &dyn Ui,
) -> Result<Box<dyn Link>, Error> {
    let mut screen = Screen { ui, shown: None };
    let mut agreed = !known.is_empty();
    // A known one is connected to without asking, once.
    let mut tried = known.is_empty();
    let mut search: Option<(Box<dyn Search>, Instant)> = None;
    let mut passed: Vec<u32> = Vec::new();
    loop {
        if ui.cancelled() {
            return Err(Error::Cancelled);
        }
        if let Some(l) = cable.open()? {
            return Ok(l);
        }
        let Some(radio) = radio.filter(|r| r.on()) else {
            search = None;
            screen.show(Prompt::Connect);
            std::thread::sleep(LOOK);
            continue;
        };
        if !agreed {
            agreed = screen.offer(Offer::Look, &mut plugged(cable))? == Answer::Yes;
            continue;
        }
        let Some((s, since)) = &search else {
            passed.clear();
            search = Some((radio.look("trezor").map_err(lost)?, Instant::now()));
            continue;
        };
        if let Some(why) = s.problem() {
            screen.show(Prompt::Searching(Some(why)));
            if since.elapsed() > RETRY {
                search = None;
            }
            std::thread::sleep(LOOK);
            continue;
        }
        let found = s.found();
        if !tried && let Some(d) = found.iter().find(|d| known.contains(&d.name)) {
            tried = true;
            let (device, name) = (d.device, d.name.clone());
            let Some((s, _)) = search.take() else {
                continue;
            };
            match screen.connect(s, device, name) {
                // Out of reach by now, or not paired with this computer
                // any more: the user chooses.
                Err(Error::Device(_)) => continue,
                r => return r,
            }
        }
        let left: Vec<_> = found
            .iter()
            .filter(|d| !passed.contains(&d.device))
            .collect();
        let wait = !tried && since.elapsed() < KNOWN_FIRST;
        let Some(d) = left.first().filter(|_| !wait) else {
            // A problem shown stays until it is known to be over.
            let first = !matches!(screen.shown, Some(Prompt::Searching(Some(_))));
            if first || since.elapsed() > 2 * LOOK {
                screen.show(Prompt::Searching(None));
            }
            std::thread::sleep(LOOK / 2);
            continue;
        };
        let offer = Offer::Nearby {
            name: d.name.clone(),
            more: left.len() > 1,
        };
        let device = d.device;
        let mut plugged = plugged(cable);
        // Asked anew when there is another to choose, or no radio.
        let mut moot = || {
            plugged()
                || s.problem().is_some()
                || s.found().iter().filter(|d| !found.contains(d)).count() > 0
        };
        match screen.offer(offer, &mut moot)? {
            Answer::Yes => {
                let name = d.name.clone();
                if let Some((s, _)) = search.take() {
                    return screen.connect(s, device, name);
                }
            }
            Answer::Next => passed.push(device),
            Answer::Moot => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};

    use gallium_hw::radio::Nearby;

    use super::*;
    use crate::link::Closed;

    #[derive(Default)]
    struct World {
        nearby: Mutex<Vec<&'static str>>,
        problem: Mutex<Option<String>>,
        off: AtomicBool,
        /// The next connection fails.
        fails: AtomicBool,
        plugged: AtomicBool,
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
                })
                .collect()
        }
        fn problem(&self) -> Option<String> {
            self.0.problem.lock().unwrap().clone()
        }
        fn connect(
            self: Box<Self>,
            _: u32,
            _: &dyn Fn() -> bool,
        ) -> Result<Box<dyn RadioLink>, String> {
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

    /// Answers from a script (`None`: cancels); `on_prompt` acts when
    /// something is shown.
    struct Script<'a> {
        answers: Mutex<Vec<(Offer, Option<Answer>)>>,
        cancelled: AtomicBool,
        on_prompt: &'a (dyn Fn(&Prompt) + Sync),
    }

    impl Ui for Script<'_> {
        fn prompt(&self, p: Prompt) {
            (self.on_prompt)(&p);
        }
        fn cancelled(&self) -> bool {
            self.cancelled.load(Relaxed)
        }
        fn offer(&self, what: Offer, moot: &mut dyn FnMut() -> bool) -> Result<Answer, Error> {
            let mut a = self.answers.lock().unwrap();
            assert!(!a.is_empty(), "not expected: {what:?}");
            let (expected, answer) = a.remove(0);
            assert_eq!(what, expected);
            if answer == Some(Answer::Moot) {
                while !moot() {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            answer.ok_or(Error::Cancelled)
        }
    }

    fn nearby(name: &str, more: bool) -> Offer {
        Offer::Nearby {
            name: name.into(),
            more,
        }
    }

    /// Runs `find`; the name connected to (none: by cable).
    fn run(
        w: &W,
        known: &[&str],
        answers: Vec<(Offer, Option<Answer>)>,
        on_prompt: &(dyn Fn(&Prompt) + Sync),
    ) -> Result<Option<String>, Error> {
        let ui = Script {
            answers: Mutex::new(answers),
            cancelled: AtomicBool::new(false),
            on_prompt,
        };
        let known: Vec<String> = known.iter().map(|s| s.to_string()).collect();
        let l = find(w, Some(w), &known, &ui).map(|l| l.name().map(str::to_string));
        assert!(ui.answers.lock().unwrap().is_empty(), "all asked");
        l
    }

    fn world(nearby: &[&'static str]) -> W {
        let w = World::default();
        *w.nearby.lock().unwrap() = nearby.to_vec();
        W(Arc::new(w))
    }

    use Answer::*;

    #[test]
    fn chosen_by_the_user() {
        let w = world(&["A", "B"]);
        let got = run(
            &w,
            &[],
            vec![
                (Offer::Look, Some(Yes)),
                (nearby("A", true), Some(Next)),
                (nearby("B", false), Some(Yes)),
            ],
            &|_| {},
        );
        assert_eq!(got, Ok(Some("B".into())));
        // Refused: nothing is looked for.
        let w = world(&["A"]);
        let got = run(&w, &[], vec![(Offer::Look, None)], &|_| {});
        assert_eq!(got, Err(Error::Cancelled));
        assert_eq!(w.0.looks.load(Relaxed), 0);
    }

    #[test]
    fn a_known_one_is_not_asked_about() {
        let w = world(&["A", "B"]);
        assert_eq!(run(&w, &["B"], vec![], &|_| {}), Ok(Some("B".into())));
        // Unless it cannot be reached: then the user chooses.
        w.0.fails.store(true, Relaxed);
        let ask = vec![(nearby("A", true), Some(Yes))];
        assert_eq!(run(&w, &["B"], ask, &|_| {}), Ok(Some("A".into())));
        // Not there: others are offered after a while.
        let ask = vec![(nearby("A", true), Some(Yes))];
        assert_eq!(run(&w, &["C"], ask, &|_| {}), Ok(Some("A".into())));
    }

    #[test]
    fn the_cable_goes_first() {
        let w = world(&["A"]);
        w.0.plugged.store(true, Relaxed);
        assert_eq!(run(&w, &["A"], vec![], &|_| {}), Ok(None));
        assert_eq!(w.0.looks.load(Relaxed), 0);
        // Plugged in while the question is up.
        w.0.plugged.store(false, Relaxed);
        let w2 = w.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            w2.0.plugged.store(true, Relaxed);
        });
        let ask = vec![(Offer::Look, Some(Moot))];
        assert_eq!(run(&w, &[], ask, &|_| {}), Ok(None));
        t.join().unwrap();
    }

    #[test]
    fn a_problem_is_shown_until_it_is_over() {
        let w = world(&["A"]);
        *w.0.problem.lock().unwrap() = Some("off".into());
        let shown = Mutex::new(Vec::new());
        let got = run(
            &w,
            &[],
            vec![(Offer::Look, Some(Yes)), (nearby("A", false), Some(Yes))],
            &|p| {
                shown.lock().unwrap().push(p.clone());
                *w.0.problem.lock().unwrap() = None;
            },
        );
        assert_eq!(got, Ok(Some("A".into())));
        assert_eq!(
            *shown.lock().unwrap(),
            [
                Prompt::Searching(Some("off".into())),
                Prompt::Linking("A".into())
            ]
        );
        // Turned off in Settings: only the cable, nothing asked.
        w.0.off.store(true, Relaxed);
        let got = run(&w, &["A"], vec![], &|p| {
            assert_eq!(*p, Prompt::Connect);
            w.0.plugged.store(true, Relaxed);
        });
        assert_eq!(got, Ok(None));
    }
}
