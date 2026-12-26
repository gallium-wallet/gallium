//! Linux: the desktop's notification service, `org.freedesktop.Notifications`
//! on the session's D-Bus. One thread makes the calls, so a slow or missing
//! service never holds up the windows; another hears the clicks. Nothing
//! connects before there is something to ask or show.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use zbus::blocking::connection::Builder;
use zbus::blocking::proxy::SignalIterator;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::Value;

use super::Answer;

pub const WHY_BLOCKED: &str = "No program on this desktop answers to show them.";

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
/// The .desktop file, and the icon in it.
const ENTRY: &str = "org.gallium.wallet";
/// The service may have to be started first.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The action a click on the notification itself stands for.
const DEFAULT: &str = "default";
/// Ids kept to know a click by; the oldest are forgotten.
const REMEMBERED: usize = 50;
const MAX_TOKEN: usize = 1024;

enum Call {
    Check,
    Show {
        id: String,
        title: String,
        body: String,
    },
}

pub struct System {
    calls: Sender<Call>,
    answers: Receiver<Answer>,
}

impl System {
    pub fn new() -> Option<Self> {
        Self::on(None)
    }

    /// `bus`: the address of a bus other than the session's (tests).
    fn on(bus: Option<String>) -> Option<Self> {
        let (calls, todo) = channel();
        let (tx, answers) = channel();
        std::thread::Builder::new()
            .name("notifications".into())
            .spawn(move || work(bus.as_deref(), &todo, &tx))
            .ok()?;
        Some(System { calls, answers })
    }

    /// There is no permission to ask for, only a service to find.
    pub fn ask(&self) {
        self.check();
    }

    pub fn check(&self) {
        let _ = self.calls.send(Call::Check);
    }

    pub fn show(&self, id: &str, title: &str, body: &str) {
        let _ = self.calls.send(Call::Show {
            id: id.into(),
            title: title.into(),
            body: body.into(),
        });
    }

    /// Nothing of Gallium's is set up in the system.
    pub fn forget(&self) {}

    pub fn answers(&self) -> Vec<Answer> {
        self.answers.try_iter().collect()
    }
}

fn work(bus: Option<&str>, todo: &Receiver<Call>, answers: &Sender<Answer>) {
    let mut link: Option<Link> = None;
    for call in todo {
        // Once more on a new connection: the old one may be gone since.
        let old = link.is_some();
        let mut done = run(&mut link, bus, &call, answers);
        if done.is_err() && old {
            done = run(&mut link, bus, &call, answers);
        }
        let told = match call {
            Call::Check => answers.send(Answer::Allowed(done.is_ok())),
            Call::Show { .. } if done.is_err() => answers.send(Answer::Allowed(false)),
            Call::Show { .. } => Ok(()),
        };
        if told.is_err() {
            return;
        }
    }
}

fn run(
    link: &mut Option<Link>,
    bus: Option<&str>,
    call: &Call,
    answers: &Sender<Answer>,
) -> zbus::Result<()> {
    let l = match link {
        Some(l) => l,
        None => link.insert(Link::open(bus, answers.clone())?),
    };
    let r = l.call(call);
    if r.is_err() {
        *link = None;
    }
    r
}

/// The service's numbers for our notifications, oldest first, with our ids.
type Shown = Arc<Mutex<Vec<(u32, String)>>>;

struct Link {
    service: Proxy<'static>,
    shown: Shown,
}

impl Link {
    fn open(bus: Option<&str>, answers: Sender<Answer>) -> zbus::Result<Self> {
        let builder = match bus {
            Some(a) => Builder::address(a)?,
            None => Builder::session()?,
        };
        let conn: Connection = builder.method_timeout(TIMEOUT).build()?;
        let service = Proxy::new_owned(conn, SERVICE, PATH, SERVICE)?;
        // Only signals from the service itself, not from other programs.
        let signals = service.receive_all_signals()?;
        let shown = Shown::default();
        let ids = shown.clone();
        std::thread::Builder::new()
            .name("notification-clicks".into())
            .spawn(move || listen(signals, &ids, &answers))?;
        Ok(Link { service, shown })
    }

    fn call(&self, call: &Call) -> zbus::Result<()> {
        match call {
            Call::Check => {
                let _: (String, String, String, String) =
                    self.service.call("GetServerInformation", &())?;
            }
            Call::Show { id, title, body } => {
                let hints = HashMap::from([("desktop-entry", Value::from(ENTRY))]);
                // Name, replaces none, icon, text, a click as the only
                // action, whose it is, gone when the desktop sees fit.
                let args = (
                    "Gallium",
                    0u32,
                    ENTRY,
                    title.as_str(),
                    body.as_str(),
                    [DEFAULT, "Open"].as_slice(),
                    hints,
                    -1i32,
                );
                // Held over the call: a click waits until its id is known.
                let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
                let n: u32 = self.service.call("Notify", &args)?;
                shown.retain(|(old, _)| *old != n);
                if shown.len() == REMEMBERED {
                    shown.remove(0);
                }
                shown.push((n, id.clone()));
            }
        }
        Ok(())
    }
}

/// Passes clicks on until the connection ends.
fn listen(signals: SignalIterator<'static>, shown: &Shown, answers: &Sender<Answer>) {
    // Sent right before the click it belongs to, by newer services.
    let mut token: Option<(u32, String)> = None;
    for m in signals {
        let header = m.header();
        let Some(name) = header.member() else {
            continue;
        };
        let click = name.as_str() == "ActionInvoked";
        if !click && name.as_str() != "ActivationToken" {
            continue;
        }
        let Ok((n, text)) = m.body().deserialize::<(u32, String)>() else {
            continue;
        };
        if !click {
            token = usable(&text).then_some((n, text));
            continue;
        }
        let token = token.take().filter(|(of, _)| *of == n).map(|(_, t)| t);
        let id = shown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(of, _)| *of == n)
            .map(|(_, id)| id.clone());
        if let Some(id) = id
            && text == DEFAULT
            && answers.send(Answer::Clicked { id, token }).is_err()
        {
            return;
        }
    }
}

/// Plain printable text of a sane length: it goes to the window system.
fn usable(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN
        && token.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

/// With a real bus (`dbus-daemon`) and a made-up service on it.
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    struct Bus(Child, String);

    impl Bus {
        fn start() -> Self {
            let mut c = Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--nopidfile", "--print-address"])
                .stdout(Stdio::piped())
                .spawn()
                .expect("dbus-daemon (in the build image)");
            let mut line = String::new();
            std::io::BufReader::new(c.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            Bus(c, line.trim().into())
        }
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    type Notified = (String, String, String, Vec<String>);

    /// Numbers what it is given from 7 on and passes it to the test.
    struct Desktop(Sender<Notified>, u32);

    #[zbus::interface(name = "org.freedesktop.Notifications")]
    impl Desktop {
        fn get_server_information(&self) -> (String, String, String, String) {
            ("made-up".into(), "".into(), "".into(), "1.2".into())
        }

        #[allow(clippy::too_many_arguments)] // the standard's
        fn notify(
            &mut self,
            app: String,
            _replaces: u32,
            _icon: String,
            title: String,
            body: String,
            actions: Vec<String>,
            _hints: HashMap<String, zbus::zvariant::OwnedValue>,
            _expires: i32,
        ) -> u32 {
            let _ = self.0.send((app, title, body, actions));
            self.1 += 1;
            self.1
        }
    }

    fn desktop(bus: &Bus) -> (Connection, Receiver<Notified>) {
        let (tx, rx) = channel();
        let c = Builder::address(bus.1.as_str())
            .and_then(|b| b.name(SERVICE))
            .and_then(|b| b.serve_at(PATH, Desktop(tx, 6)))
            .and_then(|b| b.build())
            .unwrap();
        (c, rx)
    }

    fn signal(from: &Connection, name: &str, n: u32, text: &str) {
        from.emit_signal(None::<&str>, PATH, SERVICE, name, &(n, text))
            .unwrap();
    }

    fn answer(s: &System) -> Answer {
        s.answers.recv_timeout(Duration::from_secs(20)).unwrap()
    }

    #[test]
    fn shown_and_clicked() {
        let bus = Bus::start();
        let (service, got) = desktop(&bus);
        let s = System::on(Some(bus.1.clone())).unwrap();
        s.ask();
        assert!(matches!(answer(&s), Answer::Allowed(true)));
        s.show("a-1", "Incoming payment", "Not confirmed yet.");
        s.show("a-2", "Payment confirmed", "");
        let first = got.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(
            first,
            (
                "Gallium".into(),
                "Incoming payment".into(),
                "Not confirmed yet.".into(),
                vec!["default".into(), "Open".into()]
            )
        );
        got.recv_timeout(Duration::from_secs(20)).unwrap();

        // Not ours, another action, and one from another program: ignored.
        let other = Builder::address(bus.1.as_str()).unwrap().build().unwrap();
        signal(&other, "ActionInvoked", 7, "default");
        signal(&service, "ActionInvoked", 99, "default");
        signal(&service, "ActionInvoked", 7, "else");
        // With a token of its own, then without one, whatever else came.
        signal(&service, "ActivationToken", 8, "token 8");
        signal(&service, "ActionInvoked", 8, "default");
        signal(&service, "ActivationToken", 8, "again");
        signal(&service, "ActionInvoked", 7, "default");
        let clicked = |s: &System| match answer(s) {
            Answer::Clicked { id, token } => (id, token),
            Answer::Allowed(_) => panic!("not a click"),
        };
        assert_eq!(clicked(&s), ("a-2".into(), Some("token 8".into())));
        assert_eq!(clicked(&s), ("a-1".into(), None));
        assert!(s.answers().is_empty());
    }

    #[test]
    fn no_service_is_said() {
        let bus = Bus::start();
        let s = System::on(Some(bus.1.clone())).unwrap();
        s.check();
        assert!(matches!(answer(&s), Answer::Allowed(false)));
        // One that comes later is found.
        let (_service, got) = desktop(&bus);
        s.show("a-1", "t", "b");
        assert!(got.recv_timeout(Duration::from_secs(20)).is_ok());
        // No bus at all: said, without waiting long.
        let gone = bus.1.clone();
        drop(bus);
        let s = System::on(Some(gone)).unwrap();
        let t = Instant::now();
        s.show("a-1", "t", "b");
        assert!(matches!(answer(&s), Answer::Allowed(false)));
        assert!(t.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_test_is_shown_once_allowed() {
        use crate::notify::{Notifier, Target};
        let bus = Bus::start();
        let mut n = Notifier::new();
        n.system = System::on(Some(bus.1.clone()));
        let told = |n: &Notifier| match answer(n.system.as_ref().unwrap()) {
            Answer::Allowed(ok) => ok,
            Answer::Clicked { .. } => panic!("not a click"),
        };
        // Nobody to show it: not kept for later.
        n.test();
        let ok = told(&n);
        assert!(!ok && !n.allowed(ok));
        let (service, got) = desktop(&bus);
        assert!(!n.allowed(true));
        n.test();
        assert!(got.try_recv().is_err(), "not before the answer");
        let ok = told(&n);
        assert!(ok && n.allowed(ok));
        let shown = got.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(shown.1, "Test notification");
        // One for each time it is asked for; a click on it opens About.
        assert!(!n.allowed(true));
        signal(&service, "ActionInvoked", 7, "default");
        let Answer::Clicked { id, .. } = answer(n.system.as_ref().unwrap()) else {
            panic!("not a click");
        };
        assert_eq!(n.target(&id), Target::About);
    }

    #[test]
    fn odd_tokens_are_dropped() {
        assert!(usable("gnome-shell/Files/12-3-host_TIME45"));
        let long = "a".repeat(MAX_TOKEN + 1);
        for t in ["", "a\0b", "a\nb", "é", long.as_str()] {
            assert!(!usable(t));
        }
    }
}
