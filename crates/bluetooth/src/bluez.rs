//! Bluetooth on Linux: BlueZ, the system's Bluetooth service, over D-Bus.
//!
//! A device is paired with the computer from here: BlueZ asks the program
//! that wants the pairing (its "agent"), and the answer is the user's, who
//! compares the code on the signer. This agent agrees to nothing else.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures::StreamExt;
use futures::stream::select_all;
use gallium_pipe::radio::{Code, FromRadio, Packet, Status, Text};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use uuid::Uuid;
use zbus::message::Header;
use zbus::names::{InterfaceName, OwnedUniqueName};
use zbus::zvariant::{DynamicType, ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, Message, MessageStream};

use crate::ble::{About, CONNECT, Event, PAIR, Say, To, WRITE};
use crate::pairing::{Ask, compared};
use crate::table::{KINDS, Kind};

const BLUEZ: &str = "org.bluez";
const ADAPTER: &str = "org.bluez.Adapter1";
const DEVICE: &str = "org.bluez.Device1";
const CHARACTERISTIC: &str = "org.bluez.GattCharacteristic1";
const SERVICE: &str = "org.bluez.GattService1";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const OBJECTS: &str = "org.freedesktop.DBus.ObjectManager";
/// Why a device paired once hangs up at once.
const HUNG_UP: &str = "it hung up. If it forgot this computer, remove it in this computer's Bluetooth settings too, then pair again";
const GONE: &str = "the device disconnected";
/// A search keeps the radio from the link, which breaks. The desktop's
/// Bluetooth settings search as long as they are open.
const SEARCHED: &str = "another program looks for Bluetooth devices, which breaks the connection. Close the Bluetooth settings, then try again";
const LOST: &str =
    "the connection was lost. If the Bluetooth settings are open, close them, then try again";
const SILENT: &str = "no answer. Unlock it and try again. If it forgot this computer, remove it in this computer's Bluetooth settings";
/// BlueZ takes about two seconds to disconnect, and radio links fail at
/// times: how often a connection is made, and the pause before the next.
const TRIES: u32 = 4;
const PAUSE: Duration = Duration::from_millis(1000);
/// Until BlueZ no longer reports a search that was ended.
const SETTLED: Duration = Duration::from_millis(300);
/// Where BlueZ finds the agent below on this connection.
const AGENT: &str = "/org/gallium/agent";

/// A device's place in BlueZ.
pub type Id = OwnedObjectPath;
type Properties = HashMap<String, OwnedValue>;
/// Everything BlueZ has: per object, its interfaces and their properties.
type Objects = HashMap<OwnedObjectPath, HashMap<String, Properties>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A task that ends with its owner.
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Calls BlueZ.
async fn call<B>(
    bus: &Connection,
    path: &ObjectPath<'_>,
    interface: &str,
    method: &str,
    body: &B,
) -> zbus::Result<Message>
where
    B: zbus::export::serde::Serialize + DynamicType,
{
    bus.call_method(Some(BLUEZ), path, Some(interface), method, body)
        .await
}

async fn objects(bus: &Connection) -> zbus::Result<Message> {
    let root = ObjectPath::from_static_str_unchecked("/");
    call(bus, &root, OBJECTS, "GetManagedObjects", &()).await
}

async fn properties(bus: &Connection, of: &Id, interface: &str) -> Option<Properties> {
    let all = call(bus, of, PROPERTIES, "GetAll", &(interface,)).await;
    all.ok()?.body().deserialize().ok()
}

fn flag(p: &Properties, name: &str) -> Option<bool> {
    bool::try_from(p.get(name)?).ok()
}

fn text<'a>(p: &'a Properties, name: &str) -> Option<&'a str> {
    <&str>::try_from(p.get(name)?).ok()
}

/// The identifiers in `UUIDs`.
fn offers(p: &Properties, service: Uuid) -> bool {
    let Some(Value::Array(a)) = p.get("UUIDs").map(|v| &**v) else {
        return false;
    };
    a.iter()
        .any(|v| matches!(v, Value::Str(s) if is(Some(s.as_str()), service)))
}

/// What the device broadcast as of this maker (`ManufacturerData`).
fn broadcast(p: &Properties, company: u16) -> Option<Vec<u8>> {
    let Value::Dict(all) = &**p.get("ManufacturerData")? else {
        return None;
    };
    let (_, data) = all.iter().find(|(k, _)| **k == Value::U16(company))?;
    let Value::Value(data) = data else {
        return None;
    };
    data.try_clone().ok()?.try_into().ok()
}

fn is(text: Option<&str>, uuid: Uuid) -> bool {
    text.and_then(|t| Uuid::try_parse(t).ok()) == Some(uuid)
}

/// Whether `path` is an object of BlueZ's inside `of`.
fn inside(path: &str, of: &str) -> bool {
    path.strip_prefix(of).is_some_and(|r| r.starts_with('/'))
}

/// What a signal of BlueZ's says.
enum Heard {
    /// These properties of an object changed.
    Changed(OwnedObjectPath, String, Properties),
    Added(OwnedObjectPath, HashMap<String, Properties>),
    Removed(OwnedObjectPath, Vec<String>),
    /// BlueZ is gone, or another has taken its place.
    Gone,
}

fn heard(m: &Message) -> Option<Heard> {
    let h = m.header();
    let body = m.body();
    match h.member()?.as_str() {
        "PropertiesChanged" => {
            let (interface, changed, _): (InterfaceName, Properties, Vec<String>) =
                body.deserialize().ok()?;
            let path = h.path()?.to_owned().into();
            Some(Heard::Changed(path, interface.to_string(), changed))
        }
        "InterfacesAdded" => {
            let (path, all) = body.deserialize().ok()?;
            Some(Heard::Added(path, all))
        }
        "InterfacesRemoved" => {
            let (path, all) = body.deserialize().ok()?;
            Some(Heard::Removed(path, all))
        }
        "NameOwnerChanged" => Some(Heard::Gone),
        _ => None,
    }
}

/// BlueZ's signals: changes at `path` and, if `below`, of all in it, and
/// objects that come and go. Read by a task of their own: zbus reads no
/// answers either while a signal waits.
async fn listen(
    bus: &Connection,
    bluez: &OwnedUniqueName,
    path: &OwnedObjectPath,
    below: bool,
) -> zbus::Result<(mpsc::UnboundedReceiver<Heard>, Task)> {
    let from_bluez = || {
        MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(bluez.clone())
    };
    let changes = from_bluez()?
        .interface(PROPERTIES)?
        .member("PropertiesChanged")?;
    let changes = if below {
        changes.path_namespace(path.clone())?
    } else {
        changes.path(path.clone())?
    };
    let objects = from_bluez()?.interface(OBJECTS)?.path("/")?;
    let owner = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.freedesktop.DBus")?
        .interface("org.freedesktop.DBus")?
        .member("NameOwnerChanged")?
        .add_arg(BLUEZ)?;
    let mut streams = Vec::new();
    for rule in [changes.build(), objects.build(), owner.build()] {
        streams.push(MessageStream::for_match_rule(rule, bus, None).await?);
    }
    let mut all = select_all(streams);
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(m) = all.next().await {
            if let Some(h) = m.ok().as_ref().and_then(heard)
                && tx.send(h).is_err()
            {
                return;
            }
        }
        // The bus itself is gone.
        let _ = tx.send(Heard::Gone);
    });
    Ok((rx, Task(task)))
}

// ------------------------------------------------------------- pairing

/// The device being paired, if any, and who asks the user.
type Pairing = Arc<Mutex<Option<(Id, mpsc::UnboundedSender<Ask>)>>>;

/// What BlueZ asks while a device is being paired.
struct Agent {
    bluez: OwnedUniqueName,
    pairing: Pairing,
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.bluez.Error")]
enum Refusal {
    #[zbus(error)]
    ZBus(zbus::Error),
    Rejected(String),
}

fn refused<T>() -> Result<T, Refusal> {
    Err(Refusal::Rejected("not by Gallium".into()))
}

#[zbus::interface(name = "org.bluez.Agent1")]
impl Agent {
    /// Both sides show this code: does the user see the same on both?
    async fn request_confirmation(
        &self,
        #[zbus(header)] from: Header<'_>,
        device: OwnedObjectPath,
        passkey: u32,
    ) -> Result<(), Refusal> {
        if from.sender() != Some(self.bluez.inner()) {
            return refused();
        }
        let (yes, answer) = oneshot::channel();
        let asked = match (&*lock(&self.pairing), Code::new(passkey)) {
            (Some((d, ask)), Some(code)) if *d == device => ask.send(Ask { code, yes }).is_ok(),
            _ => false,
        };
        // Dropped unanswered when the connection is given up.
        if asked && answer.await.is_ok() {
            Ok(())
        } else {
            refused()
        }
    }

    // Ways to pair without comparing a code, and what only other kinds of
    // device ask for.
    fn request_pin_code(&self, _device: OwnedObjectPath) -> Result<String, Refusal> {
        refused()
    }
    fn display_pin_code(&self, _device: OwnedObjectPath, _code: String) -> Result<(), Refusal> {
        refused()
    }
    fn request_passkey(&self, _device: OwnedObjectPath) -> Result<u32, Refusal> {
        refused()
    }
    fn display_passkey(&self, _device: OwnedObjectPath, _passkey: u32, _entered: u16) {}
    fn request_authorization(&self, _device: OwnedObjectPath) -> Result<(), Refusal> {
        refused()
    }
    fn authorize_service(&self, _device: OwnedObjectPath, _uuid: String) -> Result<(), Refusal> {
        refused()
    }
    /// The pairing failed: what asked for it hears that too.
    fn cancel(&self) {}
    fn release(&self) {}
}

// ----------------------------------------------------------- the radio

/// The computer's radio, from the first scan on.
pub struct Radio {
    bus: Connection,
    bluez: OwnedUniqueName,
    adapter: OwnedObjectPath,
    heard: mpsc::UnboundedReceiver<Heard>,
    _listening: Task,
    pairing: Pairing,
    /// Devices BlueZ knew when the scan began, to be looked at.
    known: Vec<Id>,
    /// Those heard in this scan.
    near: HashSet<Id>,
}

impl Radio {
    pub async fn new() -> Result<Radio, Status> {
        let status = |e: zbus::Error| {
            eprintln!("gallium-bluetooth: BlueZ: {e}");
            match &e {
                zbus::Error::MethodError(name, ..)
                    if name.as_str() == "org.freedesktop.DBus.Error.AccessDenied" =>
                {
                    Status::Denied
                }
                _ => Status::Unavailable,
            }
        };
        let bus = Connection::system().await.map_err(status)?;
        // Starts BlueZ if need be; the answer tells who it is on the bus.
        let answer = timeout(CONNECT, objects(&bus))
            .await
            .map_err(|_| Status::Unavailable)?
            .map_err(status)?;
        let bluez: OwnedUniqueName = answer
            .header()
            .sender()
            .ok_or(Status::Unavailable)?
            .to_owned()
            .into();
        let all: Objects = answer.body().deserialize().map_err(status)?;
        // The first radio, one that is on if there are several.
        let adapter = all
            .iter()
            .filter_map(|(path, i)| Some((path, flag(i.get(ADAPTER)?, "Powered") != Some(true))))
            .min_by_key(|(path, off)| (*off, path.as_str()))
            .map(|(path, _)| path.clone())
            .ok_or(Status::Unavailable)?;
        let (heard, listening) = listen(&bus, &bluez, &adapter, true).await.map_err(status)?;
        let pairing = Pairing::default();
        let agent = Agent {
            bluez: bluez.clone(),
            pairing: pairing.clone(),
        };
        bus.object_server().at(AGENT, agent).await.map_err(status)?;
        // Not the system's default agent: BlueZ asks it only for what this
        // program pairs.
        let agent = ObjectPath::from_static_str_unchecked(AGENT);
        let manager = ObjectPath::from_static_str_unchecked("/org/bluez");
        call(
            &bus,
            &manager,
            "org.bluez.AgentManager1",
            "RegisterAgent",
            &(agent, "DisplayYesNo"),
        )
        .await
        .map_err(status)?;
        Ok(Radio {
            bus,
            bluez,
            adapter,
            heard,
            _listening: listening,
            pairing,
            known: Vec::new(),
            near: HashSet::new(),
        })
    }

    pub async fn status(&self) -> Status {
        properties(&self.bus, &self.adapter, ADAPTER)
            .await
            .and_then(|p| flag(&p, "Powered"))
            .map_or(Status::Waiting, status_of)
    }

    /// Looks for all devices, not only those with a service of ours: BlueZ
    /// would drop a Safe 7, which names its service in the second packet of
    /// its advertisement (the scan response), and may not send that one at
    /// all once it is paired.
    pub async fn scan(&mut self) {
        self.near.clear();
        let filter: HashMap<&str, Value> = HashMap::from([("Transport", Value::from("le"))]);
        let started = async {
            call(
                &self.bus,
                &self.adapter,
                ADAPTER,
                "SetDiscoveryFilter",
                &(filter,),
            )
            .await?;
            match call(&self.bus, &self.adapter, ADAPTER, "StartDiscovery", &()).await {
                // Still looking, for the scan before.
                Err(zbus::Error::MethodError(n, ..))
                    if n.as_str() == "org.bluez.Error.InProgress" => {}
                r => drop(r?),
            }
            objects(&self.bus).await?.body().deserialize::<Objects>()
        };
        match started.await {
            Ok(all) => {
                self.known = all
                    .into_iter()
                    .filter(|(p, i)| i.contains_key(DEVICE) && inside(p, &self.adapter))
                    .map(|(p, _)| p)
                    .collect();
            }
            Err(e) => eprintln!("gallium-bluetooth: scan: {e}"),
        }
    }

    pub async fn stop_scan(&self) {
        let _ = call(&self.bus, &self.adapter, ADAPTER, "StopDiscovery", &()).await;
    }

    /// The next event; None once the system's Bluetooth service, or the
    /// radio, is gone.
    pub async fn next(&mut self) -> Option<Event> {
        if let Some(id) = self.known.pop() {
            return Some(Event::Seen(id));
        }
        loop {
            match self.heard.recv().await? {
                Heard::Changed(path, i, p) if i == ADAPTER && path == self.adapter => {
                    if let Some(on) = flag(&p, "Powered") {
                        return Some(Event::Status(status_of(on)));
                    }
                }
                // Every device around, several times a second: its signal
                // counts only the first time.
                Heard::Changed(path, i, p) if i == DEVICE && inside(&path, &self.adapter) => {
                    let first = p.contains_key("RSSI") && self.near.insert(path.clone());
                    let news = ["UUIDs", "Name", "Connected", "ManufacturerData"];
                    if first || news.iter().any(|n| p.contains_key(*n)) {
                        return Some(Event::Seen(path));
                    }
                }
                Heard::Added(path, all)
                    if all.contains_key(DEVICE) && inside(&path, &self.adapter) =>
                {
                    return Some(Event::Seen(path));
                }
                Heard::Removed(path, all)
                    if path == self.adapter && all.iter().any(|i| i == ADAPTER) =>
                {
                    return None;
                }
                Heard::Gone => return None,
                _ => {}
            }
        }
    }

    /// The device, if it is of a known type and nearby: BlueZ also lists
    /// those paired once.
    pub async fn about(&self, id: &Id) -> Option<About> {
        let p = properties(&self.bus, id, DEVICE).await?;
        let nearby = p.contains_key("RSSI") || flag(&p, "Connected") == Some(true);
        // Not `Alias`: without a name, that is its address.
        let name = text(&p, "Name").unwrap_or_default();
        // Its service comes in a second packet, which may not be heard; the
        // name is in the first. What it offers is checked once connected.
        let known = |k: &&Kind| offers(&p, k.service) || name.starts_with(k.name);
        let kind = KINDS.iter().find(|k| nearby && known(k))?;
        // Of a paired device BlueZ keeps what it broadcast long ago.
        let says = match flag(&p, "Paired") {
            Some(true) => None,
            _ => broadcast(&p, kind.company),
        };
        Some(About {
            kind,
            says: says.map(|d| (kind.says)(&d)).unwrap_or_default(),
            name: Text::tame(name),
        })
    }

    pub async fn device(&self, id: &Id) -> Result<Device, String> {
        Ok(Device {
            bus: self.bus.clone(),
            bluez: self.bluez.clone(),
            path: id.clone(),
            adapter: self.adapter.clone(),
            pairing: self.pairing.clone(),
            looking: AtomicBool::new(false),
        })
    }
}

fn status_of(powered: bool) -> Status {
    if powered { Status::On } else { Status::Off }
}

/// Whether this error is a link that broke, or what it leaves behind: BlueZ
/// answers a write with 0x0e when the link breaks during it, and
/// "InProgress" while it is not done with the link before.
fn lost_link(why: &str) -> bool {
    [
        GONE,
        "ATT error: 0x0e",
        "InProgress",
        "NotConnected",
        "Not connected",
        "le-connection-abort-by-local",
    ]
    .iter()
    .any(|p| why.contains(p))
}

/// BlueZ's reason in words that say what to do.
pub fn explained(why: &str) -> &str {
    let has = |parts: &[&str]| parts.iter().any(|p| why.contains(p));
    if has(&[
        "key-missing",
        "Key Missing",
        "NotPermitted",
        "NotAuthorized",
    ]) {
        "it has forgotten this computer. Remove it in this computer's Bluetooth settings too, then pair again"
    } else if has(&["AuthenticationTimeout"]) {
        "pairing took too long: try again"
    } else if has(&["AuthenticationRejected", "AuthenticationCanceled"]) {
        "it was not paired: the code has to be confirmed on both within 30 seconds"
    } else if has(&["AuthenticationFailed"]) {
        "it was not paired: start pairing in its menu, then try again"
    } else {
        why
    }
}

/// An error in one line: BlueZ's own name for it and what it adds.
fn words(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, detail, _) => {
            let name = name.as_str();
            let name = name.strip_prefix("org.bluez.Error.").unwrap_or(name);
            match detail {
                Some(d) if !d.is_empty() => format!("{d} ({name})"),
                _ => name.into(),
            }
        }
        e => e.to_string(),
    }
}

// ---------------------------------------------------------- a connection

pub struct Device {
    bus: Connection,
    bluez: OwnedUniqueName,
    path: Id,
    adapter: OwnedObjectPath,
    pairing: Pairing,
    /// A search of its own runs, to connect.
    looking: AtomicBool,
}

/// Why a device was not reached.
enum Reach {
    Failed(String),
    /// Nothing was heard of it in time.
    Silent,
}

/// The device's two characteristics.
struct Ends {
    write: OwnedObjectPath,
    notify: OwnedObjectPath,
}

impl Device {
    pub async fn disconnect(&self) {
        let pairing = lock(&self.pairing).take().is_some();
        if pairing {
            let _ = self.call("CancelPairing").await;
        }
        let _ = self.call("Disconnect").await;
        self.look_no_more().await;
    }

    /// Starts a search of its own.
    async fn look(&self) {
        self.looking.store(true, Relaxed);
        // The filter is still the one of the scan before.
        if let Err(e) = call(&self.bus, &self.adapter, ADAPTER, "StartDiscovery", &()).await {
            eprintln!("gallium-bluetooth: search: {}", words(&e));
        }
    }

    /// Whether this says that the device is connected, and it still is: it
    /// may tell of the try before.
    async fn up(&self, h: &Heard) -> bool {
        let said = matches!(h, Heard::Changed(path, i, p)
            if i == DEVICE && *path == self.path && flag(p, "Connected") == Some(true));
        said && self.connected().await
    }

    async fn look_no_more(&self) {
        if self.looking.swap(false, Relaxed) {
            let _ = call(&self.bus, &self.adapter, ADAPTER, "StopDiscovery", &()).await;
        }
    }

    /// Connects while a search runs, and ends the search as soon as the
    /// link is there. Both are needed (seen with a Safe 7 and an Intel
    /// radio): without a search the kernel leaves it to the radio to know a
    /// paired device by its changing address, and the radio never reported
    /// it; with the search going on, the link broke within a second.
    async fn reach(&self, heard: &mut mpsc::UnboundedReceiver<Heard>) -> Result<(), Reach> {
        self.look().await;
        let connect = self.call("Connect");
        tokio::pin!(connect);
        let done = timeout(CONNECT, async {
            loop {
                tokio::select! {
                    r = &mut connect => return r,
                    Some(h) = heard.recv() => {
                        if self.up(&h).await {
                            self.look_no_more().await;
                        }
                    }
                }
            }
        })
        .await;
        self.look_no_more().await;
        match done {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(Reach::Failed(format!("connecting: {}", words(&e)))),
            Err(_) => Err(Reach::Silent),
        }
    }

    async fn call(&self, method: &str) -> zbus::Result<Message> {
        call(&self.bus, &self.path, DEVICE, method, &()).await
    }

    /// Connects and passes packets until the device disconnects or
    /// something fails: always ends with the reason.
    pub async fn talk(
        &self,
        to: &To,
        to_device: &mut mpsc::UnboundedReceiver<Say>,
    ) -> Result<(), String> {
        let why = match self.run(to, to_device).await {
            Ok(()) => GONE.into(),
            Err(e) => e,
        };
        let lost = lost_link(&why);
        if !lost && why != SILENT && why != HUNG_UP {
            return Err(why);
        }
        // A search of its own is over by then.
        self.look_no_more().await;
        sleep(SETTLED).await;
        let adapter = properties(&self.bus, &self.adapter, ADAPTER).await;
        let searched = adapter.is_some_and(|p| flag(&p, "Discovering") == Some(true));
        Err(match (searched, lost) {
            (true, _) => SEARCHED.into(),
            (false, true) => LOST.into(),
            (false, false) => why,
        })
    }

    async fn run(
        &self,
        to: &To,
        to_device: &mut mpsc::UnboundedReceiver<Say>,
    ) -> Result<(), String> {
        let (mut heard, _listening) = listen(&self.bus, &self.bluez, &self.path, true)
            .await
            .map_err(|e| words(&e))?;
        let paired = flag(&self.now().await?, "Paired") == Some(true);
        if !paired {
            self.pair(to, to_device, &mut heard).await?;
        }
        let mut tries = 0;
        let ends = loop {
            tries += 1;
            // Also after pairing, which may leave it disconnected.
            if !self.connected().await
                && let Err(e) = self.reach(&mut heard).await
            {
                // Otherwise BlueZ goes on with this one and refuses the next.
                let _ = self.call("Disconnect").await;
                match e {
                    Reach::Silent => return Err(SILENT.into()),
                    Reach::Failed(e) if tries == TRIES => return Err(e),
                    Reach::Failed(_) => sleep(PAUSE).await,
                }
                continue;
            }
            match self.begin(to.kind, &mut heard).await {
                Ok(ends) => break ends,
                Err(_) if tries < TRIES => sleep(PAUSE).await,
                // Paired before, it hangs up when it does not know the key.
                Err(e) if paired && (e == GONE || !self.connected().await) => {
                    return Err(HUNG_UP.into());
                }
                Err(e) => return Err(e),
            }
        };
        to.out.send(FromRadio::Linked { link: to.id });
        to.show.connected(to.name.clone());
        // Both ways at once: a slow write must not hold up what arrives.
        tokio::select! {
            r = self.receive(to, &ends.notify, &mut heard) => r,
            r = self.send(to, &ends.write, to_device) => r,
        }
    }

    async fn now(&self) -> Result<Properties, String> {
        properties(&self.bus, &self.path, DEVICE)
            .await
            .ok_or_else(|| "the device is not there any more".into())
    }

    async fn connected(&self) -> bool {
        let now = self.now().await;
        now.is_ok_and(|p| flag(&p, "Connected") == Some(true))
    }

    /// Finds the two ends and asks for the device's packets.
    async fn begin(
        &self,
        kind: &Kind,
        heard: &mut mpsc::UnboundedReceiver<Heard>,
    ) -> Result<Ends, String> {
        let ends = timeout(CONNECT, self.ends(kind, heard))
            .await
            .map_err(|_| "reading its services: no answer")??;
        let start = call(&self.bus, &ends.notify, CHARACTERISTIC, "StartNotify", &());
        within(CONNECT, "asking for its packets", start).await?;
        Ok(ends)
    }

    /// Pairs the device with the computer; the user compares the code.
    async fn pair(
        &self,
        to: &To,
        to_device: &mut mpsc::UnboundedReceiver<Say>,
        heard: &mut mpsc::UnboundedReceiver<Heard>,
    ) -> Result<(), String> {
        // As in `reach`.
        self.look().await;
        let (tx, asks) = mpsc::unbounded_channel();
        *lock(&self.pairing) = Some((self.path.clone(), tx));
        let pair = async {
            let pair = timeout(PAIR, self.call("Pair"));
            tokio::pin!(pair);
            loop {
                tokio::select! {
                    r = &mut pair => break r,
                    Some(h) = heard.recv() => {
                        if self.up(&h).await {
                            self.look_no_more().await;
                        }
                    }
                }
            }
        };
        let done = compared(pair, asks, to, to_device).await?;
        self.look_no_more().await;
        match done {
            Ok(Err(zbus::Error::MethodError(name, ..)))
                if name.as_str() == "org.bluez.Error.AlreadyExists" => {}
            Ok(Err(e)) => return Err(format!("pairing: {}", words(&e))),
            Err(_) => return Err("it was not paired with this computer".into()),
            Ok(Ok(_)) => {}
        }
        lock(&self.pairing).take();
        Ok(())
    }

    /// Waits until BlueZ has read what the device offers, and finds the
    /// two ends for packets in it.
    async fn ends(
        &self,
        kind: &Kind,
        heard: &mut mpsc::UnboundedReceiver<Heard>,
    ) -> Result<Ends, String> {
        // By what is now, not by what was said: that may have been passed
        // over while connecting, or tell of a connection before this one.
        loop {
            let now = self.now().await?;
            if flag(&now, "Connected") != Some(true) {
                return Err(GONE.into());
            }
            if flag(&now, "ServicesResolved") == Some(true) {
                break;
            }
            if let None | Some(Heard::Gone) = heard.recv().await {
                return Err("Bluetooth went away".into());
            }
        }
        let answer = objects(&self.bus).await.map_err(|e| words(&e))?;
        let all: Objects = answer
            .body()
            .deserialize()
            .map_err(|e| format!("BlueZ: {e}"))?;
        ends(&all, &self.path, kind)
            .ok_or_else(|| "the device does not offer what it should".into())
    }

    /// Whether this says that the device is not connected any more.
    fn lost(&self, h: &Heard) -> bool {
        match h {
            Heard::Changed(path, i, p) => {
                i == DEVICE && *path == self.path && flag(p, "Connected") == Some(false)
            }
            Heard::Removed(path, all) => *path == self.path && all.iter().any(|i| i == DEVICE),
            Heard::Gone => true,
            Heard::Added(..) => false,
        }
    }

    async fn receive(
        &self,
        to: &To,
        notify: &OwnedObjectPath,
        heard: &mut mpsc::UnboundedReceiver<Heard>,
    ) -> Result<(), String> {
        while let Some(h) = heard.recv().await {
            if self.lost(&h) && !self.connected().await {
                break;
            }
            let Heard::Changed(path, i, mut p) = h else {
                continue;
            };
            if path != *notify || i != CHARACTERISTIC {
                continue;
            }
            if let Some(v) = p.remove("Value") {
                let data = Vec::<u8>::try_from(v)
                    .ok()
                    .and_then(|v| Packet::new(&v))
                    .ok_or("a bad packet from the device")?;
                to.out.send(FromRadio::Packet { link: to.id, data });
                to.show.packet();
            }
        }
        Ok(())
    }

    async fn send(
        &self,
        to: &To,
        write: &OwnedObjectPath,
        to_device: &mut mpsc::UnboundedReceiver<Say>,
    ) -> Result<(), String> {
        let how = if to.kind.acknowledged {
            "request"
        } else {
            "command"
        };
        while let Some(say) = to_device.recv().await {
            let Say::Packet(d) = say else { continue };
            if !to.kind.takes(d.bytes().len()) {
                return Err("a packet of the wrong length".into());
            }
            let options = HashMap::from([("type", Value::from(how))]);
            let body = (d.bytes(), options);
            let write = call(&self.bus, write, CHARACTERISTIC, "WriteValue", &body);
            within(WRITE, "sending", write).await?;
            to.show.packet();
        }
        Ok(())
    }
}

/// `f`, or an error after `limit`.
async fn within(
    limit: Duration,
    what: &str,
    f: impl Future<Output = zbus::Result<Message>>,
) -> Result<(), String> {
    match timeout(limit, f).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("{what}: {}", words(&e))),
        Err(_) => Err(format!("{what}: no answer")),
    }
}

/// The characteristics of `kind` in its service on `device`.
fn ends(all: &Objects, device: &Id, kind: &Kind) -> Option<Ends> {
    let service = all
        .iter()
        .filter(|(p, _)| inside(p, device))
        .find(|(_, i)| {
            i.get(SERVICE)
                .is_some_and(|s| is(text(s, "UUID"), kind.service))
        })?
        .0;
    let find = |uuid| {
        all.iter()
            .filter(|(p, _)| inside(p, service))
            .find(|(_, i)| {
                i.get(CHARACTERISTIC)
                    .is_some_and(|c| is(text(c, "UUID"), uuid))
            })
            .map(|(p, _)| p.clone())
    };
    Some(Ends {
        write: find(kind.write)?,
        notify: find(kind.notify)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inside_means_below() {
        let a = "/org/bluez/hci0";
        assert!(inside("/org/bluez/hci0/dev_1", a));
        for other in [a, "/org/bluez/hci01", "/org/bluez/hci01/dev_1", "/"] {
            assert!(!inside(other, a), "{other}");
        }
    }

    #[test]
    fn a_broken_link_is_known() {
        for why in [
            "sending: Operation failed with ATT error: 0x0e (Failed)",
            "connecting: In Progress (InProgress)",
            "asking for its packets: Not Connected (NotConnected)",
            GONE,
        ] {
            assert!(lost_link(why), "{why}");
        }
        for why in [HUNG_UP, SILENT, "pairing: x (AuthenticationFailed)"] {
            assert!(!lost_link(why), "{why}");
        }
    }

    #[test]
    fn reasons_say_what_to_do() {
        for (why, part) in [
            (
                "connecting: le-connection-key-missing (Failed)",
                "forgotten",
            ),
            (
                "pairing: Authentication Timeout (AuthenticationTimeout)",
                "too long",
            ),
            ("pairing: x (AuthenticationRejected)", "30 seconds"),
            ("pairing: x (AuthenticationFailed)", "in its menu"),
            ("something else", "something else"),
        ] {
            assert!(explained(why).contains(part), "{why}");
            assert!(
                explained(why).len() <= gallium_pipe::radio::MAX_TEXT,
                "{why}"
            );
        }
        for whole in [HUNG_UP, SILENT, SEARCHED, LOST] {
            assert!(whole.len() <= gallium_pipe::radio::MAX_TEXT, "{whole}");
        }
    }
}
