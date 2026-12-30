//! The program itself with a made-up BlueZ on a bus of its own: what it
//! lists, the pairing code, packets both ways, and what it says when
//! something ends.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::BufRead;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use gallium_harden::spawn::Process;
use gallium_pipe::radio::{Code, Radio, RadioLink, Says, begin};
use gallium_pipe::{Call, Client, Incoming, Outbox, Reply, Request, serve};
use zbus::blocking::connection::Builder;
use zbus::message::Header;
use zbus::object_server::ObjectServer;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

const EXE: &str = env!("CARGO_BIN_EXE_gallium-bluetooth");
const WAIT: Duration = Duration::from_secs(10);
const ADAPTER: &str = "/org/bluez/hci0";
const SAFE7: &str = "/org/bluez/hci0/dev_1";
const SERVICE: &str = "8c000001-a59b-4d58-a9ad-073df69fa1b1";

/// One at a time: each writes a script and starts it.
static ONE: Mutex<()> = Mutex::new(());

// ------------------------------------------------------ the made-up BlueZ

#[derive(Default)]
struct State {
    paired: bool,
    connected: bool,
    scanning: bool,
    /// Another program searches.
    others: bool,
    /// Its second packet, with its service, has arrived.
    told: bool,
    /// That packet never arrives.
    silent: bool,
    agent: Option<(String, OwnedObjectPath)>,
    /// What it was asked, in order.
    calls: Vec<String>,
    /// The device does not know the computer any more.
    forgot: bool,
    /// So many connections break at once.
    breaks: u32,
    /// `RequestConfirmation` is called by a program that is not BlueZ.
    impostor: Option<zbus::Connection>,
}

type Shared = Arc<Mutex<State>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.bluez.Error")]
enum Failure {
    #[zbus(error)]
    ZBus(zbus::Error),
    AuthenticationRejected(String),
    NotConnected(String),
}

async fn changed(bus: &zbus::Connection, path: &str, interface: &str, p: &[(&str, Value<'_>)]) {
    let p: HashMap<&str, &Value> = p.iter().map(|(k, v)| (*k, v)).collect();
    bus.emit_signal(
        None::<&str>,
        path,
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
        &(interface, p, Vec::<&str>::new()),
    )
    .await
    .unwrap();
}

struct Manager(Shared);

#[zbus::interface(name = "org.bluez.AgentManager1")]
impl Manager {
    fn register_agent(
        &self,
        #[zbus(header)] h: Header<'_>,
        path: OwnedObjectPath,
        capability: String,
    ) {
        assert_eq!(capability, "DisplayYesNo");
        lock(&self.0).agent = Some((h.sender().unwrap().to_string(), path));
    }
}

struct Adapter(Shared);

#[zbus::interface(name = "org.bluez.Adapter1")]
impl Adapter {
    #[zbus(property)]
    fn powered(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn discovering(&self) -> bool {
        let s = lock(&self.0);
        s.scanning || s.others
    }
    fn set_discovery_filter(&self, filter: HashMap<String, OwnedValue>) {
        assert_eq!(<&str>::try_from(&filter["Transport"]).unwrap(), "le");
        // A search for its service did not find a real Safe 7.
        assert!(!filter.contains_key("UUIDs"));
    }
    /// The device appears without its service, which comes a little later;
    /// paired, BlueZ knows it from before.
    async fn start_discovery(
        &self,
        #[zbus(object_server)] at: &ObjectServer,
        #[zbus(connection)] bus: &zbus::Connection,
    ) {
        {
            let mut s = lock(&self.0);
            s.calls.push("scan".into());
            s.scanning = true;
        }
        // Again, it is there already.
        let _ = at.at(SAFE7, Device(self.0.clone())).await;
        let near = [("RSSI", Value::from(-50i16))];
        changed(bus, SAFE7, "org.bluez.Device1", &near).await;
        let silent = lock(&self.0).silent;
        if !lock(&self.0).paired && !silent {
            lock(&self.0).told = true;
            let service = [("UUIDs", Value::from(vec![SERVICE]))];
            changed(bus, SAFE7, "org.bluez.Device1", &service).await;
            // What it says of itself comes with that.
            let maker = Device(self.0.clone()).manufacturer_data();
            let maker = [("ManufacturerData", Value::from(maker))];
            changed(bus, SAFE7, "org.bluez.Device1", &maker).await;
        }
    }
    fn stop_discovery(&self) {
        let mut s = lock(&self.0);
        s.calls.push("stop".into());
        s.scanning = false;
    }
}

/// Another device: nearby but no wallet, or a Trezor that is not there.
struct Other {
    service: &'static str,
}

#[zbus::interface(name = "org.bluez.Device1")]
impl Other {
    #[zbus(property)]
    fn name(&self) -> &str {
        "Another"
    }
    #[zbus(property)]
    fn connected(&self) -> bool {
        // The one that is no wallet.
        self.service != SERVICE
    }
    #[zbus(property, name = "UUIDs")]
    fn uuids(&self) -> Vec<String> {
        vec![self.service.into()]
    }
}

struct Device(Shared);

impl Device {
    /// Up, with what it offers.
    async fn up(&self, bus: &zbus::Connection) {
        lock(&self.0).connected = true;
        let on = |name| [(name, Value::from(true))];
        changed(bus, SAFE7, "org.bluez.Device1", &on("Connected")).await;
        let at = bus.object_server();
        let _ = at.at(format!("{SAFE7}/service1"), Service).await;
        for n in [2, 3] {
            let path = format!("{SAFE7}/service1/char{n}");
            let _ = at.at(path, Characteristic(n, self.0.clone())).await;
        }
        changed(bus, SAFE7, "org.bluez.Device1", &on("ServicesResolved")).await;
    }

    async fn down(&self, bus: &zbus::Connection) {
        lock(&self.0).connected = false;
        let off = [("Connected", Value::from(false))];
        changed(bus, SAFE7, "org.bluez.Device1", &off).await;
    }
}

#[zbus::interface(name = "org.bluez.Device1")]
impl Device {
    #[zbus(property)]
    fn name(&self) -> &str {
        "Trezor Safe 7"
    }
    #[zbus(property, name = "RSSI")]
    fn rssi(&self) -> i16 {
        -50
    }
    #[zbus(property, name = "UUIDs")]
    fn uuids(&self) -> Vec<String> {
        let s = lock(&self.0);
        let known = s.paired || s.told;
        known.then(|| SERVICE.to_uppercase()).into_iter().collect()
    }
    /// In pairing mode, its list full. Paired since, BlueZ still says so.
    #[zbus(property)]
    fn manufacturer_data(&self) -> HashMap<u16, Value<'static>> {
        let s = lock(&self.0);
        let known = s.paired || s.told;
        let says = Value::from(vec![0x03u8, 1, 6, 0, 0, 0]);
        let other = (0x004c, Value::from(vec![0xffu8]));
        let maker = known.then_some((0x0f29, says));
        maker.into_iter().chain([other]).collect()
    }
    #[zbus(property)]
    fn paired(&self) -> bool {
        lock(&self.0).paired
    }
    #[zbus(property)]
    fn connected(&self) -> bool {
        lock(&self.0).connected
    }
    #[zbus(property)]
    fn services_resolved(&self) -> bool {
        let s = lock(&self.0);
        s.connected && !s.forgot
    }

    async fn pair(&self, #[zbus(connection)] bus: &zbus::Connection) -> Result<(), Failure> {
        assert!(lock(&self.0).scanning, "paired without a search");
        lock(&self.0).connected = true;
        let on = [("Connected", Value::from(true))];
        changed(bus, SAFE7, "org.bluez.Device1", &on).await;
        let ((to, path), from) = {
            let mut s = lock(&self.0);
            s.calls.push("pair".into());
            (
                s.agent.clone().unwrap(),
                s.impostor.clone().unwrap_or_else(|| bus.clone()),
            )
        };
        let device = ObjectPath::from_static_str_unchecked(SAFE7);
        let r = from
            .call_method(
                Some(to.as_str()),
                &path,
                Some("org.bluez.Agent1"),
                "RequestConfirmation",
                &(device, 12_345u32),
            )
            .await;
        if r.is_err() {
            return Err(Failure::AuthenticationRejected("rejected".into()));
        }
        lock(&self.0).paired = true;
        self.up(bus).await;
        Ok(())
    }
    fn cancel_pairing(&self) {
        lock(&self.0).calls.push("cancel".into());
    }
    /// As recorded with a Safe 7 and an Intel radio: without a search the
    /// paired device is never heard; with one going on, the link breaks.
    async fn connect(&self, #[zbus(connection)] bus: &zbus::Connection) {
        let scanning = {
            let mut s = lock(&self.0);
            s.calls.push("connect".into());
            s.scanning
        };
        if !scanning {
            std::future::pending::<()>().await;
        }
        self.up(bus).await;
        let (state, bus2) = (self.0.clone(), bus.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(420));
            if lock(&state).scanning {
                zbus::block_on(Device(state).down(&bus2));
            }
        });
        let breaks = {
            let mut s = lock(&self.0);
            let now = s.breaks > 0;
            s.breaks = s.breaks.saturating_sub(1);
            now || s.forgot
        };
        if breaks {
            self.down(bus).await;
        }
    }
    async fn disconnect(&self, #[zbus(connection)] bus: &zbus::Connection) {
        lock(&self.0).calls.push("disconnect".into());
        self.down(bus).await;
    }
}

struct Service;

#[zbus::interface(name = "org.bluez.GattService1")]
impl Service {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> &str {
        SERVICE
    }
}

/// 2 takes packets, 3 has them: here each comes back.
struct Characteristic(u8, Shared);

#[zbus::interface(name = "org.bluez.GattCharacteristic1")]
impl Characteristic {
    #[zbus(property, name = "UUID")]
    fn uuid(&self) -> String {
        SERVICE.replacen('1', &self.0.to_string(), 1)
    }
    fn start_notify(&self) -> Result<(), Failure> {
        assert_eq!(self.0, 3);
        let mut s = lock(&self.1);
        if !s.connected {
            return Err(Failure::NotConnected("Not Connected".into()));
        }
        s.calls.push("notify".into());
        Ok(())
    }
    async fn write_value(
        &self,
        #[zbus(connection)] bus: &zbus::Connection,
        data: Vec<u8>,
        options: HashMap<String, OwnedValue>,
    ) {
        assert_eq!(self.0, 2);
        assert_eq!(<&str>::try_from(&options["type"]).unwrap(), "request");
        let path = format!("{SAFE7}/service1/char3");
        let v = [("Value", Value::from(data))];
        changed(bus, &path, "org.bluez.GattCharacteristic1", &v).await;
    }
}

/// The bus, BlueZ on it, and a script that starts the program there.
struct World {
    daemon: Child,
    address: String,
    bluez: zbus::blocking::Connection,
    state: Shared,
    dir: PathBuf,
    _one: MutexGuard<'static, ()>,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = std::fs::remove_file(self.dir.join("start"));
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn world() -> World {
    let one = lock(&ONE);
    let mut daemon = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--nopidfile", "--print-address"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("dbus-daemon (in the build image)");
    let mut address = String::new();
    std::io::BufReader::new(daemon.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let address = address.trim().to_string();
    let state = Shared::default();
    let other = |service| Other { service };
    let bluez = Builder::address(address.as_str())
        .and_then(|b| b.serve_at("/", zbus::fdo::ObjectManager))
        .and_then(|b| b.serve_at("/org/bluez", Manager(state.clone())))
        .and_then(|b| b.serve_at(ADAPTER, Adapter(state.clone())))
        .and_then(|b| b.serve_at("/org/bluez/hci0/dev_2", other(SERVICE)))
        .and_then(|b| {
            let headphones = "0000110b-0000-1000-8000-00805f9b34fb";
            b.serve_at("/org/bluez/hci0/dev_3", other(headphones))
        })
        .and_then(|b| b.name("org.bluez"))
        .and_then(|b| b.build())
        .unwrap();
    let dir = std::env::temp_dir().join(format!("gallium-bluez-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = format!("#!/bin/sh\nDBUS_SYSTEM_BUS_ADDRESS='{address}' exec '{EXE}' \"$@\"\n");
    std::fs::write(dir.join("start"), script).unwrap();
    std::fs::set_permissions(dir.join("start"), PermissionsExt::from_mode(0o700)).unwrap();
    World {
        daemon,
        address,
        bluez,
        state,
        dir,
        _one: one,
    }
}

impl World {
    /// A signer's end and an app's, over OS pipes, with the real program.
    fn session(&self) -> (Arc<Radio>, Client) {
        let (sr, aw) = std::io::pipe().unwrap();
        let (ar, sw) = std::io::pipe().unwrap();
        let outbox: Arc<OnceLock<Outbox<Reply>>> = Arc::default();
        let radio = Arc::new(Radio::new({
            let ob = outbox.clone();
            move |msg| ob.get().is_some_and(|o| o.send(Reply::Radio { msg }))
        }));
        radio.allow(true);
        let r = radio.clone();
        let out = serve(sr, sw, move |m| {
            if let Incoming::Msg(Call {
                req: Request::Radio { msg },
                ..
            }) = m
            {
                r.deliver(msg);
            }
        });
        let _ = outbox.set(out);
        let exe = self.dir.join("start");
        let mut client = Client::with_radio(ar, aw, move |w| {
            let (program, pipes) = Process::spawn_own(&exe, &["--pipe"])?;
            begin(pipes, Box::new(program), w)
        });
        client.hello("test").unwrap();
        (radio, client)
    }

    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.state).calls)
    }

    fn says(&self, path: &str, interface: &str, name: &str, value: bool) {
        let p = HashMap::from([(name, Value::from(value))]);
        self.bluez
            .emit_signal(
                None::<&str>,
                path,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &(interface, p, Vec::<&str>::new()),
            )
            .unwrap();
    }
}

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Scans and connects to the one device there is.
fn connect(radio: &Arc<Radio>, same: bool) -> Result<RadioLink, String> {
    radio.scan().unwrap();
    until("a device", || !radio.found().is_empty());
    let gave_up = AtomicBool::new(false);
    radio.connect(0, WAIT, &|| gave_up.load(Relaxed), &|code, moot| {
        assert_eq!(code, Code::new(12_345).unwrap());
        assert!(!moot());
        gave_up.store(!same, Relaxed);
        same
    })
}

fn echo(link: &RadioLink, n: u8) {
    link.write(&[n; 244]).unwrap();
    assert_eq!(link.read(WAIT).unwrap().unwrap(), [n; 244]);
}

// ------------------------------------------------------------- the tests

#[test]
fn paired_once_then_packets() {
    let w = world();
    let (radio, _client) = w.session();
    let link = connect(&radio, true).unwrap();
    // Neither what is no wallet nor one that is not nearby.
    assert_eq!(radio.found().len(), 1);
    for n in 0..100 {
        echo(&link, n);
    }
    assert_eq!(
        w.calls(),
        ["scan", "stop", "scan", "pair", "stop", "notify"]
    );
    lock(&w.state).connected = false;
    w.says(SAFE7, "org.bluez.Device1", "Connected", false);
    let why = link.read(WAIT).unwrap_err();
    assert!(why.starts_with("the connection was lost"), "{why}");
    drop(link);
    until("disconnected", || !lock(&w.state).connected);
    w.calls();
    // Paired, it is only connected.
    let link = connect(&radio, true).unwrap();
    echo(&link, 1);
    let calls = w.calls();
    assert_eq!(calls, ["scan", "stop", "scan", "connect", "stop", "notify"]);
    // The link holds.
    std::thread::sleep(Duration::from_millis(600));
    echo(&link, 2);
    drop(link);
    until("disconnected by us", || w.calls() == ["disconnect"]);
}

/// Heard after its name, and not taken from what BlueZ remembers of a
/// paired one.
#[test]
fn what_it_says_of_itself() {
    let w = world();
    let (radio, _client) = w.session();
    let all = Says {
        pairing: true,
        full: true,
    };
    radio.scan().unwrap();
    until("what it says", || {
        radio.found().first().is_some_and(|f| f.says == all)
    });
    lock(&w.state).paired = true;
    radio.scan().unwrap();
    until("a device", || !radio.found().is_empty());
    assert_eq!(radio.found()[0].says, Says::default());
}

#[test]
fn a_code_not_confirmed_pairs_nothing() {
    let w = world();
    let (radio, _client) = w.session();
    assert!(connect(&radio, false).is_err());
    // Its search ends before that or after, by when the link was seen.
    until("given up", || {
        let s = lock(&w.state);
        let calls = s.calls.iter().filter(|c| *c != "stop");
        !s.scanning && calls.eq(["scan", "scan", "pair", "cancel", "disconnect"])
    });
    assert!(!lock(&w.state).paired);
}

/// Only BlueZ is answered: another program on the bus gets nothing agreed
/// to, and the user is not asked.
#[test]
fn only_bluez_may_ask() {
    let w = world();
    let other = Builder::address(w.address.as_str())
        .and_then(|b| b.build())
        .unwrap();
    lock(&w.state).impostor = Some(other.inner().clone());
    let (radio, _client) = w.session();
    radio.scan().unwrap();
    until("a device", || !radio.found().is_empty());
    let e = radio.connect(0, WAIT, &|| false, &|_, _| panic!("asked"));
    assert!(e.err().unwrap().contains("30 seconds"));
}

/// The desktop's Bluetooth settings are open: said when the link breaks.
#[test]
fn another_program_searches() {
    let w = world();
    let (radio, _client) = w.session();
    let link = connect(&radio, true).unwrap();
    {
        let mut s = lock(&w.state);
        (s.others, s.connected) = (true, false);
    }
    w.says(SAFE7, "org.bluez.Device1", "Connected", false);
    let why = link.read(WAIT).unwrap_err();
    assert!(why.contains("Close the Bluetooth settings"), "{why}");
}

/// Only its name is heard: it is found by that, and paired.
#[test]
fn found_by_its_name() {
    let w = world();
    lock(&w.state).silent = true;
    let (radio, _client) = w.session();
    let link = connect(&radio, true).unwrap();
    assert_eq!(radio.found().len(), 1);
    echo(&link, 1);
}

/// The link fails twice, then holds: the user hears nothing of it.
#[test]
fn a_link_that_breaks_is_made_again() {
    let w = world();
    {
        let mut s = lock(&w.state);
        (s.paired, s.breaks) = (true, 2);
    }
    let (radio, _client) = w.session();
    let link = connect(&radio, true).unwrap();
    echo(&link, 1);
    let calls = w.calls();
    assert_eq!(calls.iter().filter(|c| *c == "connect").count(), 3);
}

#[test]
fn one_that_forgot_the_computer() {
    let w = world();
    {
        let mut s = lock(&w.state);
        (s.paired, s.forgot) = (true, true);
    }
    let (radio, _client) = w.session();
    let e = connect(&radio, true).err().unwrap();
    assert!(e.contains("remove it in this computer's Bluetooth"), "{e}");
}

#[test]
fn bluetooth_turned_off_and_gone() {
    let w = world();
    let (radio, _client) = w.session();
    radio.scan().unwrap();
    until("a device", || !radio.found().is_empty());
    assert_eq!(radio.problem(), None);
    w.says(ADAPTER, "org.bluez.Adapter1", "Powered", false);
    until("off", || radio.problem().is_some_and(|p| p.contains("off")));
    w.calls();
    // On again: it looks again by itself.
    w.says(ADAPTER, "org.bluez.Adapter1", "Powered", true);
    until("a new search", || w.calls() == ["scan"]);
    assert_eq!(radio.problem(), None);
    w.bluez.release_name("org.bluez").unwrap();
    until("gone", || radio.problem().is_some());
}
