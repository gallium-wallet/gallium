//! Finding devices of the known types and passing their packets, with
//! btleplug.

use std::future::pending;
use std::time::Duration;

use btleplug::api::{
    Central, CentralEvent, CentralState, Characteristic, Manager as _, Peripheral as _, ScanFilter,
    WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral, PeripheralId};
use futures::StreamExt;
use futures::stream::BoxStream;
use gallium_pipe::radio::{FromRadio, MAX_FOUND, Packet, Status, Text, ToRadio, serve};
use gallium_pipe::{Incoming, Outbox};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::table::{KINDS, Kind};

/// To connect, and to list what the device offers.
const CONNECT: Duration = Duration::from_secs(20);
/// For the user to pair the device with the computer.
const PAIR: Duration = Duration::from_secs(120);
/// To take one packet.
const WRITE: Duration = Duration::from_secs(10);
/// To disconnect.
const DISCONNECT: Duration = Duration::from_secs(3);

pub fn run() {
    let (tx, rx) = mpsc::unbounded_channel();
    let out = serve(std::io::stdin(), std::io::stdout(), move |m| {
        let end = !matches!(m, Incoming::Msg(ref m) if *m != ToRadio::Off);
        if let Incoming::Msg(m) = m {
            let _ = tx.send(m);
        }
        if end {
            // Dropping `tx` ends the loop below, unless it waits for the
            // system: then it ends here.
            let _ = tx.send(ToRadio::Off);
            std::thread::sleep(DISCONNECT + Duration::from_secs(1));
            std::process::exit(0);
        }
    });
    match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    {
        Ok(rt) => rt.block_on(work(rx, out.clone())),
        Err(e) => eprintln!("gallium-bluetooth: {e}"),
    }
    out.flush(Duration::from_secs(1));
}

/// The computer's radio, from the first scan on.
struct Radio {
    adapter: Adapter,
    events: BoxStream<'static, CentralEvent>,
}

impl Radio {
    /// The OS asks the user for permission here, the first time.
    async fn new() -> Result<Radio, Status> {
        let status = |e: btleplug::Error| match e {
            btleplug::Error::PermissionDenied => Status::Denied,
            _ => Status::Unavailable,
        };
        let manager = Manager::new().await.map_err(status)?;
        let adapter = manager
            .adapters()
            .await
            .map_err(status)?
            .into_iter()
            .next()
            .ok_or(Status::Unavailable)?;
        let events = adapter.events().await.map_err(status)?;
        Ok(Radio { adapter, events })
    }

    async fn status(&self) -> Status {
        self.adapter
            .adapter_state()
            .await
            .map_or(Status::Waiting, status_of)
    }

    async fn scan(&self) {
        let filter = ScanFilter {
            services: KINDS.iter().map(|k| k.service).collect(),
        };
        if let Err(e) = self.adapter.start_scan(filter).await {
            eprintln!("gallium-bluetooth: scan: {e}");
        }
    }
}

fn status_of(s: CentralState) -> Status {
    match s {
        CentralState::PoweredOn => Status::On,
        CentralState::PoweredOff => Status::Off,
        CentralState::Unknown => Status::Waiting,
    }
}

/// A device found in this scan; its place in the list is its number.
struct Found {
    id: PeripheralId,
    kind: &'static Kind,
    name: Text,
}

/// The connection's task and the ways to it.
struct Link {
    id: u32,
    packets: mpsc::UnboundedSender<Packet>,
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
async fn event(radio: &mut Option<Radio>) -> Option<CentralEvent> {
    match radio {
        Some(r) => r.events.next().await,
        None => pending().await,
    }
}

async fn work(mut asked: mpsc::UnboundedReceiver<ToRadio>, out: Outbox<FromRadio>) {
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
                    if radio.is_none() {
                        match Radio::new().await {
                            Ok(r) => radio = Some(r),
                            Err(status) => {
                                out.send(FromRadio::Status { status });
                                continue;
                            }
                        }
                    }
                    if let Some(r) = &radio {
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
                        let _ = r.adapter.stop_scan().await;
                    }
                    match r.adapter.peripheral(&f.id).await {
                        Ok(p) => link = Some(open(p, r.adapter.clone(), f.kind, id, out.clone())),
                        Err(e) => ended(&out, id, &e.to_string()),
                    }
                }
                Some(ToRadio::Send { link: id, data }) => {
                    if let Some(l) = link.as_ref().filter(|l| l.id == id) {
                        let _ = l.packets.send(data);
                    }
                }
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
                Some(CentralEvent::StateUpdate(s)) => {
                    let status = status_of(s);
                    out.send(FromRadio::Status { status });
                    if scanning && status == Status::On && let Some(r) = &radio {
                        r.scan().await;
                    }
                }
                Some(
                    CentralEvent::DeviceDiscovered(id) | CentralEvent::DeviceUpdated(id),
                ) if scanning => {
                    if let Some(r) = &radio {
                        seen(&r.adapter, id, scan_no, &mut found, &out).await;
                    }
                }
                Some(_) => {}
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
/// name changes.
async fn seen(
    adapter: &Adapter,
    id: PeripheralId,
    scan: u32,
    found: &mut Vec<Found>,
    out: &Outbox<FromRadio>,
) {
    let Ok(p) = adapter.peripheral(&id).await else {
        return;
    };
    let Ok(Some(about)) = p.properties().await else {
        return;
    };
    let Some(kind) = KINDS.iter().find(|k| about.services.contains(&k.service)) else {
        return;
    };
    let name = Text::tame(
        about
            .advertisement_name
            .or(about.local_name)
            .as_deref()
            .unwrap_or_default(),
    );
    let at = match found.iter().position(|f| f.id == id) {
        Some(at) if found[at].name == name => return,
        Some(at) => at,
        None if found.len() < MAX_FOUND => {
            found.push(Found {
                id,
                kind,
                name: Text::default(),
            });
            found.len() - 1
        }
        None => return,
    };
    found[at].name = name.clone();
    out.send(FromRadio::Found {
        scan,
        device: at as u32,
        kind: Text::tame(kind.id),
        name,
    });
}

/// Starts connection `id` to `p`.
fn open(
    p: Peripheral,
    adapter: Adapter,
    kind: &'static Kind,
    id: u32,
    out: Outbox<FromRadio>,
) -> Link {
    let (packets, mut to_device) = mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let why = tokio::select! {
            r = talk(&p, &adapter, kind, id, &mut to_device, &out) => match r {
                Ok(()) => "the device disconnected".into(),
                Err(e) => e,
            },
            _ = stopped => "disconnected".into(),
        };
        let _ = timeout(DISCONNECT, p.disconnect()).await;
        ended(&out, id, explained(&why));
    });
    Link {
        id,
        packets,
        stop,
        task,
    }
}

/// CoreBluetooth's reason (in English; in other languages as it is) in
/// words that say what to do.
fn explained(why: &str) -> &str {
    if why.contains("Peer removed pairing information") {
        "it has forgotten this computer. Forget it in macOS's Bluetooth settings too, then pair again"
    } else {
        why
    }
}

/// `f`, or an error after `limit`.
async fn within<T>(
    limit: Duration,
    what: &str,
    f: impl Future<Output = btleplug::Result<T>>,
) -> Result<T, String> {
    match timeout(limit, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer")),
    }
}

/// Connects and passes packets until the device disconnects (`Ok`) or
/// something fails.
async fn talk(
    p: &Peripheral,
    adapter: &Adapter,
    kind: &'static Kind,
    link: u32,
    to_device: &mut mpsc::UnboundedReceiver<Packet>,
    out: &Outbox<FromRadio>,
) -> Result<(), String> {
    let mut events = adapter.events().await.map_err(|e| e.to_string())?;
    within(CONNECT, "connecting", p.connect()).await?;
    let id = p.id();
    let gone = async {
        while let Some(e) = events.next().await {
            if matches!(e, CentralEvent::DeviceDisconnected(d) if d == id) {
                break;
            }
        }
    };
    let pass = async {
        within(CONNECT, "reading its services", p.discover_services()).await?;
        let find = |uuid| -> Result<Characteristic, String> {
            p.characteristics()
                .into_iter()
                .find(|c| c.service_uuid == kind.service && c.uuid == uuid)
                .ok_or_else(|| "the device does not offer what it should".into())
        };
        let (write, notify) = (find(kind.write)?, find(kind.notify)?);
        let mut packets = p.notifications().await.map_err(|e| e.to_string())?;
        timeout(PAIR, subscribe(p, &notify))
            .await
            .map_err(|_| "it was not paired with this computer")?;
        out.send(FromRadio::Linked { link });
        // Both ways at once: a slow write must not hold up what arrives.
        let from = async {
            while let Some(n) = packets.next().await {
                if n.uuid != kind.notify {
                    continue;
                }
                let data = Packet::new(&n.value).ok_or("a bad packet from the device")?;
                out.send(FromRadio::Packet { link, data });
            }
            Ok(())
        };
        let to = async {
            let how = if kind.acknowledged {
                WriteType::WithResponse
            } else {
                WriteType::WithoutResponse
            };
            while let Some(d) = to_device.recv().await {
                if !kind.takes(d.bytes().len()) {
                    return Err("a packet of the wrong length".into());
                }
                within(WRITE, "sending", p.write(&write, d.bytes(), how)).await?;
            }
            Ok(())
        };
        tokio::select! { r = from => r, r = to => r }
    };
    tokio::select! {
        r = pass => r,
        () = gone => Ok(()),
    }
}

/// Asks for the device's packets until it lets us have them: it refuses
/// while the user has not paired it with this computer yet, which the
/// first refusal makes the system ask for.
async fn subscribe(p: &Peripheral, notify: &Characteristic) {
    while p.subscribe(notify).await.is_err() {
        let _ = p.unsubscribe(notify).await;
        sleep(Duration::from_secs(1)).await;
    }
}
