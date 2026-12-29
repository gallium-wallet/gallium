//! Finding devices of the known types and passing their packets. How the
//! system does it is in [`crate::system`].

use std::future::pending;
use std::time::Duration;

use gallium_pipe::radio::{Code, FromRadio, MAX_FOUND, Packet, Says, Status, Text, ToRadio, serve};
use gallium_pipe::{Incoming, Outbox};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::system::{self, Device, Id, Radio};
use crate::table::Kind;
use crate::window::Show;

/// To connect, and to list what the device offers.
pub const CONNECT: Duration = Duration::from_secs(20);
/// For the user to pair the device with the computer.
pub const PAIR: Duration = Duration::from_secs(120);
/// To take one packet.
pub const WRITE: Duration = Duration::from_secs(10);
/// To disconnect.
const DISCONNECT: Duration = Duration::from_secs(3);

/// Ends every connection and the program, as the user says in its window.
#[derive(Clone)]
pub struct Kill {
    asked: mpsc::UnboundedSender<ToRadio>,
    out: Outbox<FromRadio>,
}

impl Kill {
    /// Returns at once. The system drops the connections with the program,
    /// should the device not be told in time.
    pub fn all(&self) {
        self.out.send(FromRadio::Closed);
        let _ = self.asked.send(ToRadio::Off);
        let out = self.out.clone();
        std::thread::spawn(move || {
            out.flush(Duration::from_millis(500));
            std::thread::sleep(Duration::from_secs(1));
            gallium_harden::end_now();
        });
    }
}

/// Starts to listen to the app. The work itself is in the second part, to be
/// run where there is a thread for it.
pub fn start() -> (Kill, impl FnOnce(Show) + Send + 'static) {
    let (tx, rx) = mpsc::unbounded_channel();
    let asked = tx.clone();
    let out = serve(std::io::stdin(), std::io::stdout(), move |m| {
        let end = !matches!(m, Incoming::Msg(ref m) if *m != ToRadio::Off);
        if let Incoming::Msg(m) = m {
            let _ = tx.send(m);
        }
        if end {
            // Ends the loop below, unless it waits for the system: then it
            // ends here.
            let _ = tx.send(ToRadio::Off);
            std::thread::sleep(DISCONNECT + Duration::from_secs(1));
            gallium_harden::end_now();
        }
    });
    let kill = Kill {
        asked,
        out: out.clone(),
    };
    let run = move |show| {
        match tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
        {
            Ok(rt) => rt.block_on(work(rx, out.clone(), show)),
            Err(e) => eprintln!("gallium-bluetooth: {e}"),
        }
        out.flush(Duration::from_secs(1));
    };
    (kill, run)
}

/// What the system's Bluetooth reports.
pub enum Event {
    Status(Status),
    /// A device nearby, of any type; new or changed.
    Seen(Id),
}

/// A device nearby of a known type.
pub struct About {
    pub kind: &'static Kind,
    pub name: Text,
    pub says: Says,
}

/// What the app has for a connection.
pub enum Say {
    Packet(Packet),
    /// The user says the device shows this pairing code too.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Same(Code),
}

/// A device found in this scan; its place in the list is its number.
struct Found {
    id: Id,
    kind: &'static Kind,
    name: Text,
    says: Says,
}

/// The connection's task and the ways to it.
struct Link {
    id: u32,
    said: mpsc::UnboundedSender<Say>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Link {
    /// Ends it and waits until it is over.
    async fn end(self) {
        let _ = self.stop.send(());
        let _ = timeout(DISCONNECT * 2, self.task).await;
    }
}

/// The next event, or never without a radio.
async fn event(radio: &mut Option<Radio>) -> Option<Event> {
    match radio {
        Some(r) => r.next().await,
        None => pending().await,
    }
}

async fn work(mut asked: mpsc::UnboundedReceiver<ToRadio>, out: Outbox<FromRadio>, show: Show) {
    let mut radio: Option<Radio> = None;
    let mut found: Vec<Found> = Vec::new();
    // The scan going on, if any, and the last one's number.
    let mut scanning = false;
    let mut scan_no = 0;
    let mut link: Option<Link> = None;
    loop {
        tokio::select! {
            m = asked.recv() => match m {
                None | Some(ToRadio::Off) => break,
                Some(ToRadio::Scan { scan }) => {
                    found.clear();
                    scan_no = scan;
                    show.status("Looking for devices".into(), true);
                    if radio.is_none() {
                        match Radio::new().await {
                            Ok(r) => radio = Some(r),
                            Err(status) => {
                                out.send(FromRadio::Status { status });
                                show.status("Bluetooth cannot be used".into(), false);
                                continue;
                            }
                        }
                    }
                    if let Some(r) = &mut radio {
                        let status = r.status().await;
                        out.send(FromRadio::Status { status });
                        scanning = true;
                        // Otherwise once it is on.
                        if status == Status::On {
                            r.scan().await;
                        }
                    }
                }
                Some(ToRadio::Connect { scan, device, link: id }) => {
                    if let Some(l) = link.take() {
                        l.end().await;
                    }
                    let to = found.get(device as usize).filter(|_| scan == scan_no);
                    let (Some(r), Some(f)) = (&radio, to) else {
                        ended(&out, id, "the device is not there any more");
                        continue;
                    };
                    if std::mem::take(&mut scanning) {
                        r.stop_scan().await;
                    }
                    match r.device(&f.id).await {
                        Ok(d) => {
                            let to = To {
                                id,
                                kind: f.kind,
                                name: f.name.as_str().into(),
                                out: out.clone(),
                                show: show.clone(),
                            };
                            link = Some(open(d, to));
                        }
                        Err(e) => ended(&out, id, &e),
                    }
                }
                Some(ToRadio::Send { link: id, data }) => {
                    if let Some(l) = link.as_ref().filter(|l| l.id == id) {
                        let _ = l.said.send(Say::Packet(data));
                    }
                }
                Some(ToRadio::Same { link: id, code }) => {
                    if let Some(l) = link.as_ref().filter(|l| l.id == id) {
                        let _ = l.said.send(Say::Same(code));
                    }
                }
                // The app's.
                Some(ToRadio::Window { .. }) => {}
                Some(ToRadio::Disconnect { link: id }) => {
                    if let Some(l) = link.take_if(|l| l.id == id) {
                        l.end().await;
                    }
                }
            },
            e = event(&mut radio) => match e {
                None => {
                    // The system's Bluetooth service went away.
                    radio = None;
                    out.send(FromRadio::Status { status: Status::Unavailable });
                }
                Some(Event::Status(status)) => {
                    out.send(FromRadio::Status { status });
                    if scanning && status == Status::On && let Some(r) = &mut radio {
                        r.scan().await;
                    }
                }
                Some(Event::Seen(id)) if scanning => {
                    if let Some(r) = &radio {
                        seen(r, id, scan_no, &mut found, &out).await;
                        if !found.is_empty() {
                            let n = found.len();
                            show.status(format!("Looking for devices: {n} nearby"), true);
                        }
                    }
                }
                Some(Event::Seen(_)) => {}
            },
        }
    }
    if let Some(l) = link.take() {
        l.end().await;
    }
}

fn ended(out: &Outbox<FromRadio>, link: u32, why: &str) {
    out.send(FromRadio::Ended {
        link,
        why: Text::tame(why),
    });
}

/// Reports a device nearby if it is of a known type, once and when its
/// name changes or what it says of itself.
async fn seen(radio: &Radio, id: Id, scan: u32, found: &mut Vec<Found>, out: &Outbox<FromRadio>) {
    let Some(About { kind, name, says }) = radio.about(&id).await else {
        return;
    };
    let at = match found.iter().position(|f| f.id == id) {
        Some(at) if found[at].name == name && found[at].says == says => return,
        Some(at) => at,
        None if found.len() < MAX_FOUND => {
            found.push(Found {
                id,
                kind,
                name: Text::default(),
                says,
            });
            found.len() - 1
        }
        None => return,
    };
    found[at].name = name.clone();
    found[at].says = says;
    out.send(FromRadio::Found {
        scan,
        device: at as u32,
        kind: Text::tame(kind.id),
        name,
        says,
    });
}

/// A connection being made: its number, to what, and who hears of it.
pub struct To {
    pub id: u32,
    pub kind: &'static Kind,
    pub name: String,
    pub out: Outbox<FromRadio>,
    pub show: Show,
}

/// Starts a connection to `device`.
fn open(device: Device, to: To) -> Link {
    let id = to.id;
    let (said, mut to_device) = mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        to.show.status(format!("Connecting to {}", to.name), true);
        let why = tokio::select! {
            r = device.talk(&to, &mut to_device) => match r {
                Ok(()) => "the device disconnected".into(),
                Err(e) => e,
            },
            _ = stopped => "disconnected".into(),
        };
        let _ = timeout(DISCONNECT, device.disconnect()).await;
        to.show.status("Nothing is connected".into(), false);
        ended(&to.out, id, system::explained(&why));
    });
    Link {
        id,
        said,
        stop,
        task,
    }
}
