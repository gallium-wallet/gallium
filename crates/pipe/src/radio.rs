//! Bluetooth, for hardware wallets: the messages between the signer and
//! `gallium-bluetooth`, the one program that uses the radio, and both ends
//! of their way through the app.
//!
//! The signer has no way to the radio and starts no programs, so the app has
//! `gallium-bluetooth` started and passes these messages on: the signer's
//! [`ToRadio`] arrive as [`crate::Reply::Radio`], the answers
//! ([`FromRadio`]) leave as [`crate::Request::Radio`]. The [`Relay`] does
//! that on the pipes' own threads, never on the app's window thread.
//!
//! Neither the app nor `gallium-bluetooth` is trusted with what the
//! packets say: only devices whose driver encrypts and authenticates
//! everything end to end belong on this way. They can read the timing and
//! the names of devices, and break the connection.
//!
//! Everything is bounded: a frame between the app and `gallium-bluetooth`
//! ([`MAX_RADIO_FRAME`]), a packet ([`Packet`]), a text ([`Text`]), the
//! devices listed and the packets waiting ([`Radio`]).

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::hex::{DisplayHex, FromHex};
use serde::{Deserialize, Serialize};

use crate::{Caller, Incoming, Outbox, Request, spawn_reader, spawn_writer};

/// Largest frame between the app and `gallium-bluetooth`.
pub const MAX_RADIO_FRAME: usize = 4096;
/// Longest packet: the most a Bluetooth characteristic holds.
pub const MAX_PACKET: usize = 512;
/// Longest [`Text`].
pub const MAX_TEXT: usize = 120;
/// Most devices listed in one scan.
pub const MAX_FOUND: usize = 32;
/// Most packets waiting for the driver.
const MAX_WAITING: usize = 1024;

/// One packet to or from a device: 1 to [`MAX_PACKET`] bytes, as hex.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(try_from = "String", into = "String")]
pub struct Packet(Vec<u8>);

impl Packet {
    /// `None` if it is empty or too long.
    pub fn new(data: &[u8]) -> Option<Packet> {
        (1..=MAX_PACKET)
            .contains(&data.len())
            .then(|| Packet(data.to_vec()))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Packet> for String {
    fn from(p: Packet) -> String {
        p.0.to_lower_hex_string()
    }
}

impl TryFrom<String> for Packet {
    type Error = &'static str;

    fn try_from(s: String) -> Result<Packet, &'static str> {
        if s.is_empty() || s.len() > 2 * MAX_PACKET {
            return Err("bad packet length");
        }
        Vec::from_hex(&s).map(Packet).map_err(|_| "packet not hex")
    }
}

/// A short text from the radio's side (a device's name, a reason):
/// printable ASCII, at most [`MAX_TEXT`] characters.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(try_from = "String", into = "String")]
pub struct Text(String);

fn printable(c: char) -> bool {
    c.is_ascii_graphic() || c == ' '
}

impl Text {
    /// `s` cut to length, anything else than printable ASCII as `?`.
    pub fn tame(s: &str) -> Text {
        Text(
            s.chars()
                .take(MAX_TEXT)
                .map(|c| if printable(c) { c } else { '?' })
                .collect(),
        )
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<Text> for String {
    fn from(t: Text) -> String {
        t.0
    }
}

impl TryFrom<String> for Text {
    type Error = &'static str;

    fn try_from(s: String) -> Result<Text, &'static str> {
        if s.len() > MAX_TEXT || !s.chars().all(printable) {
            return Err("bad text");
        }
        Ok(Text(s))
    }
}

/// The six digits both sides show when a device is paired with the
/// computer.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(try_from = "u32", into = "u32")]
pub struct Code(u32);

impl Code {
    /// `None` if it has more than six digits.
    pub fn new(code: u32) -> Option<Code> {
        (code <= 999_999).then_some(Code(code))
    }
}

/// As devices show it: "012 345".
impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

impl From<Code> for u32 {
    fn from(c: Code) -> u32 {
        c.0
    }
}

impl TryFrom<u32> for Code {
    type Error = &'static str;

    fn try_from(code: u32) -> Result<Code, &'static str> {
        Code::new(code).ok_or("bad pairing code")
    }
}

/// Whether `gallium-bluetooth` can use Bluetooth on this system.
pub const HERE: bool = cfg!(any(target_os = "macos", target_os = "linux", windows));

/// What a device broadcasts of itself. False is also "not heard": it says
/// so in a packet of its own, which may be missed, and not to every
/// computer.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Says {
    /// It waits for a computer to pair with.
    pub pairing: bool,
    /// Its list of paired computers has no place left.
    pub full: bool,
}

/// What the signer asks of `gallium-bluetooth`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ToRadio {
    /// Look for devices of the known types and report each as
    /// [`FromRadio::Found`] with this scan's number, until
    /// [`ToRadio::Connect`]. Forgets those found before.
    Scan { scan: u32 },
    /// Connect to a device found in scan `scan`, as connection `link` (a
    /// new number each time). One connection at a time: an earlier one
    /// ends.
    Connect { scan: u32, device: u32, link: u32 },
    /// A packet for the device, once linked.
    Send { link: u32, data: Packet },
    /// The user says the device shows this code too
    /// ([`FromRadio::Compare`]).
    Same { link: u32, code: Code },
    /// End connection `link`.
    Disconnect { link: u32 },
    /// Bluetooth is not needed any more: the app ends the program.
    Off,
    /// For the app: from its next start `gallium-bluetooth` shows its small
    /// window, in this skin of the signer's (by name), or none.
    Window { skin: Option<Text> },
}

/// Whether the radio can be used.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Not known yet (starting, or the OS is asking the user).
    #[default]
    Waiting,
    On,
    /// Bluetooth is off on this computer.
    Off,
    /// The OS does not let Gallium use Bluetooth.
    Denied,
    /// No Bluetooth here.
    Unavailable,
}

/// What `gallium-bluetooth` reports.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FromRadio {
    Status {
        status: Status,
    },
    /// A device nearby, `device` its number in this scan; again when its
    /// name changes or what it says of itself. `kind` is its type's id
    /// (`trezor`).
    Found {
        scan: u32,
        device: u32,
        kind: Text,
        name: Text,
        says: Says,
    },
    /// The device is being paired with the computer: the user is to say
    /// whether it shows this code too ([`ToRadio::Same`]). Not where the
    /// system asks that itself (macOS).
    Compare {
        link: u32,
        code: Code,
    },
    /// Connected and paired with the computer: packets flow.
    Linked {
        link: u32,
    },
    Packet {
        link: u32,
        data: Packet,
    },
    /// Connection `link` is over, or was never made.
    Ended {
        link: u32,
        why: Text,
    },
    /// The user closed everything in `gallium-bluetooth`'s window: it ends,
    /// and is not wanted again until they start something new.
    Closed,
    /// From the app: `gallium-bluetooth` could not be started, or ended.
    Gone {
        why: Text,
    },
}

/// `gallium-bluetooth`'s end: reads what the signer asks from `r`, hands it
/// to `on` (on the reader thread) and sends reports through the returned
/// sender.
pub fn serve<R, W, F>(r: R, w: W, mut on: F) -> Outbox<FromRadio>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
    F: FnMut(Incoming<ToRadio>) + Send + 'static,
{
    let tx = spawn_writer(w);
    spawn_reader(r, MAX_RADIO_FRAME, move |m| {
        let more = matches!(m, Incoming::Msg(_));
        on(m);
        more
    });
    tx
}

// ------------------------------------------------------------ app side

/// `gallium-bluetooth` as started ([`begin`]): its output, its input, and what ends it
/// when dropped.
pub type Started = (
    Box<dyn Read + Send>,
    Box<dyn Write + Send>,
    Box<dyn Send + 'static>,
);

/// The first byte `gallium-bluetooth` reads, before it locks itself down:
/// whether it is to show its window, as its sandbox differs. With a window,
/// a [`ToRadio::Window`] naming the skin follows.
pub const WITH_WINDOW: u8 = b'W';
pub const NO_WINDOW: u8 = b'N';

/// Tells a `gallium-bluetooth` just started whether to show its window, in
/// skin `window`. `guard` ends it when dropped.
pub fn begin(
    mut pipes: gallium_harden::spawn::Pipes,
    guard: Box<dyn Send>,
    window: Option<&str>,
) -> io::Result<Started> {
    match window {
        None => pipes.stdin.write_all(&[NO_WINDOW])?,
        Some(skin) => {
            pipes.stdin.write_all(&[WITH_WINDOW])?;
            let skin = Some(Text::tame(skin));
            super::frame::write_frame(&mut pipes.stdin, &ToRadio::Window { skin })?;
        }
    }
    Ok((Box::new(pipes.stdout), Box::new(pipes.stdin), guard))
}

/// `gallium-bluetooth`'s end of [`begin`]: whether it is to show a window.
/// `None` if nobody is there, or it is told anything else.
pub fn wants_window(r: &mut impl Read) -> Option<bool> {
    let mut b = [0];
    r.read_exact(&mut b).ok()?;
    match b[0] {
        WITH_WINDOW => Some(true),
        NO_WINDOW => Some(false),
        _ => None,
    }
}

/// The skin of the window it is to show, after [`WITH_WINDOW`].
pub fn window_skin(r: &mut impl Read) -> Option<Text> {
    match super::frame::read_frame_max(r, MAX_RADIO_FRAME) {
        Ok(Some(ToRadio::Window { skin })) => skin,
        _ => None,
    }
}

struct Running {
    /// `None` only while being dropped.
    out: Option<Outbox<ToRadio>>,
    guard: Option<Box<dyn Send>>,
}

impl Drop for Running {
    /// Closes its input, which ends it. Waiting for that must not hold up
    /// the pipe thread this runs on.
    fn drop(&mut self) {
        self.out = None;
        let guard = self.guard.take();
        let _ = thread::Builder::new()
            .name("radio-end".into())
            .spawn(move || drop(guard));
    }
}

/// The program now running, emptied when it ends or is not needed.
type Slot = Arc<Mutex<Option<Running>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Starts the program, with its window in a skin or without.
type Start = dyn FnMut(Option<&str>) -> io::Result<Started> + Send;

/// The app's part: starts `gallium-bluetooth` when the signer first scans,
/// passes messages both ways, ends it when the signer has no more use for
/// it. It looks into no packet.
pub struct Relay {
    start: Box<Start>,
    /// The skin of its window, if it shows one.
    window: Option<Text>,
    signer: Caller,
    slot: Slot,
}

impl Relay {
    pub(crate) fn new(
        signer: Caller,
        start: impl FnMut(Option<&str>) -> io::Result<Started> + Send + 'static,
    ) -> Relay {
        Relay {
            window: None,
            start: Box::new(start),
            signer,
            slot: Slot::default(),
        }
    }

    fn tell(&self, msg: FromRadio) {
        self.signer.send(Request::Radio { msg });
    }

    /// A message from the signer.
    pub(crate) fn handle(&mut self, msg: ToRadio) {
        if let ToRadio::Window { skin } = msg {
            self.window = skin;
            return;
        }
        if msg == ToRadio::Off {
            drop(lock(&self.slot).take());
            return;
        }
        if lock(&self.slot).is_none() {
            match msg {
                ToRadio::Scan { .. } => {}
                ToRadio::Connect { link, .. } => {
                    return self.tell(FromRadio::Ended {
                        link,
                        why: Text::tame("Bluetooth was restarted: search again"),
                    });
                }
                _ => return,
            }
            if let Err(e) = self.run() {
                eprintln!("gallium: Bluetooth: {e}");
                return self.tell(FromRadio::Gone {
                    why: Text::tame(&e.to_string()),
                });
            }
        }
        // If it is ending just now, its reader says so.
        if let Some(out) = lock(&self.slot).as_ref().and_then(|r| r.out.as_ref()) {
            out.send(msg);
        }
    }

    fn run(&mut self) -> io::Result<()> {
        let (r, w, guard) = (self.start)(self.window.as_ref().map(Text::as_str))?;
        // A slot of its own: what an earlier one still sends goes nowhere.
        let slot: Slot = Arc::new(Mutex::new(Some(Running {
            out: Some(spawn_writer(w)),
            guard: Some(guard),
        })));
        self.slot = slot.clone();
        let signer = self.signer.clone();
        spawn_reader(r, MAX_RADIO_FRAME, move |m| {
            let mut running = lock(&slot);
            if running.is_none() {
                return false;
            }
            match m {
                Incoming::Msg(msg) => signer.send(Request::Radio { msg }).is_some(),
                Incoming::End(why) => {
                    // Whatever the reason, it is not used any further.
                    drop(running.take());
                    let why = why.unwrap_or_else(|| "it stopped".into());
                    signer.send(Request::Radio {
                        msg: FromRadio::Gone {
                            why: Text::tame(&why),
                        },
                    });
                    false
                }
            }
        });
        Ok(())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        drop(lock(&self.slot).take());
    }
}

// ------------------------------------------------------------ signer side

/// A device found in the last scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub device: u32,
    /// Its type's id (`trezor`).
    pub kind: String,
    /// As it calls itself nearby: not proof of what it is.
    pub name: String,
    pub says: Says,
}

struct Connection {
    id: u32,
    linked: bool,
    ended: Option<String>,
    /// To be compared by the user, and not yet shown.
    code: Option<Code>,
    packets: VecDeque<Packet>,
}

#[derive(Default)]
struct Inner {
    /// Bluetooth is on in the signer's Settings.
    allowed: bool,
    /// Something was asked since the last [`ToRadio::Off`].
    used: bool,
    status: Status,
    gone: Option<String>,
    /// The user closed it in its window, in this scan.
    closed: bool,
    /// The skin of its window, if it is to show one, and as last told.
    window: Option<Text>,
    told: Option<Text>,
    scan: u32,
    found: Vec<Found>,
    link: Option<Connection>,
    /// The last connection's number.
    links: u32,
}

impl Inner {
    fn end(&mut self, why: &str) {
        if let Some(l) = &mut self.link {
            l.ended.get_or_insert_with(|| why.into());
        }
    }

    fn current(&mut self, id: u32) -> Option<&mut Connection> {
        self.link.as_mut().filter(|l| l.id == id)
    }
}

/// The signer's end: what was found, and one connection at a time. Shared
/// by the pipe's reader thread ([`Radio::deliver`], which never waits) and
/// the threads the drivers run on. Turned off until [`Radio::allow`].
pub struct Radio {
    send: Box<dyn Fn(ToRadio) -> bool + Send + Sync>,
    inner: Mutex<Inner>,
    changed: Condvar,
}

const CLOSED: &str = "Bluetooth was closed in its window";
const TURNED_OFF: &str = "Bluetooth is turned off in the signer's Settings (Devices)";

impl Radio {
    /// `send` queues a message for the app; false if the app is gone.
    pub fn new(send: impl Fn(ToRadio) -> bool + Send + Sync + 'static) -> Radio {
        Radio {
            send: Box::new(send),
            inner: Mutex::default(),
            changed: Condvar::new(),
        }
    }

    /// Turns Bluetooth on or off (the signer's Settings). Off ends the
    /// connection and the program that uses the radio; nothing is asked of
    /// it, or taken from it, until it is on again.
    pub fn allow(&self, on: bool) {
        if !on {
            self.off();
        }
        lock(&self.inner).allowed = on;
    }

    /// Whether `gallium-bluetooth` shows its window from its next start, in
    /// the signer's skin of this name.
    pub fn window(&self, skin: Option<&str>) {
        lock(&self.inner).window = skin.map(Text::tame);
    }

    /// Whether the user closed it in its window since the last
    /// [`Radio::scan`]: it is not to be started again on its own.
    pub fn closed(&self) -> bool {
        lock(&self.inner).closed
    }

    /// Bluetooth is not needed any more: ends the connection and the
    /// program that uses the radio.
    pub fn off(&self) {
        self.end_all(lock(&self.inner));
    }

    fn end_all(&self, mut i: MutexGuard<Inner>) {
        i.end("Bluetooth was turned off");
        i.found.clear();
        i.status = Status::Waiting;
        i.gone = None;
        if std::mem::take(&mut i.used) {
            (self.send)(ToRadio::Off);
        }
        self.changed.notify_all();
    }

    /// Whether Bluetooth is on in the signer's Settings.
    pub fn allowed(&self) -> bool {
        lock(&self.inner).allowed
    }

    /// [`Radio::off`], if nobody has scanned since scan `scan`.
    pub fn release(&self, scan: u32) {
        let i = lock(&self.inner);
        if i.scan == scan {
            self.end_all(i);
        }
    }

    /// Looks for devices, forgetting those found before; the scan's number.
    pub fn scan(&self) -> Result<u32, String> {
        let mut i = lock(&self.inner);
        if !i.allowed {
            return Err(TURNED_OFF.into());
        }
        i.scan = i.scan.wrapping_add(1);
        i.found.clear();
        i.gone = None;
        i.closed = false;
        i.used = true;
        let scan = i.scan;
        if i.told != i.window {
            i.told = i.window.clone();
            let skin = i.window.clone();
            (self.send)(ToRadio::Window { skin });
        }
        if !(self.send)(ToRadio::Scan { scan }) {
            return Err("Gallium is closed".into());
        }
        Ok(scan)
    }

    /// The devices found since the last [`Radio::scan`].
    pub fn found(&self) -> Vec<Found> {
        lock(&self.inner).found.clone()
    }

    /// Why nothing can be found, for the user.
    pub fn problem(&self) -> Option<String> {
        let i = lock(&self.inner);
        if !i.allowed {
            return Some(TURNED_OFF.into());
        }
        if i.closed {
            return Some(CLOSED.into());
        }
        if let Some(why) = &i.gone {
            return Some(format!("Bluetooth does not work: {why}"));
        }
        match i.status {
            Status::Waiting | Status::On => None,
            Status::Off => Some("Bluetooth is off on this computer".into()),
            Status::Denied => Some(
                "Gallium may not use Bluetooth: allow it in this computer's privacy settings"
                    .into(),
            ),
            Status::Unavailable => Some("this computer has no Bluetooth Gallium can use".into()),
        }
    }

    /// Connects to a device found in the last scan, waiting at most `limit`
    /// (the user may have to pair it with the computer first) or until
    /// `cancelled`. `same` shows a pairing code and waits until the user
    /// says that the device shows it too (true), gives up, or the question
    /// no longer stands (it is asked again and again).
    pub fn connect(
        self: &Arc<Self>,
        device: u32,
        limit: Duration,
        cancelled: &dyn Fn() -> bool,
        same: &dyn Fn(Code, &mut dyn FnMut() -> bool) -> bool,
    ) -> Result<RadioLink, String> {
        let until = Instant::now() + limit;
        let mut i = lock(&self.inner);
        if !i.allowed {
            return Err(TURNED_OFF.into());
        }
        if !i.found.iter().any(|f| f.device == device) {
            return Err("the device is not there any more: search again".into());
        }
        i.links = i.links.wrapping_add(1);
        let (scan, id) = (i.scan, i.links);
        i.link = Some(Connection {
            id,
            linked: false,
            ended: None,
            code: None,
            packets: VecDeque::new(),
        });
        // Whoever used the one before finds it over.
        self.changed.notify_all();
        let sent = (self.send)(ToRadio::Connect {
            scan,
            device,
            link: id,
        });
        drop(i);
        // Disconnects when dropped, on every way out below.
        let link = RadioLink {
            radio: self.clone(),
            id,
        };
        if !sent {
            return Err("Gallium is closed".into());
        }
        loop {
            // Asked without the lock, and first: ✕ need not wait.
            if cancelled() {
                return Err("cancelled".into());
            }
            let mut i = lock(&self.inner);
            let code = match i.current(id) {
                None => return Err(REPLACED.into()),
                Some(l) => match &l.ended {
                    Some(why) => return Err(why.clone()),
                    None if l.linked => return Ok(link),
                    None => l.code.take(),
                },
            };
            if let Some(code) = code {
                drop(i);
                let mut moot = || {
                    Instant::now() >= until
                        || lock(&self.inner)
                            .current(id)
                            .is_none_or(|l| l.linked || l.ended.is_some() || l.code.is_some())
                };
                if same(code, &mut moot) {
                    (self.send)(ToRadio::Same { link: id, code });
                }
                continue;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("the device did not answer over Bluetooth".into());
            }
            let wait = left.min(Duration::from_millis(100));
            drop(self.changed.wait_timeout(i, wait));
        }
    }

    /// A message from the app. What is not about the last scan or the
    /// current connection is dropped.
    pub fn deliver(&self, msg: FromRadio) {
        let mut i = lock(&self.inner);
        if !i.allowed || !i.used {
            return;
        }
        match msg {
            FromRadio::Status { status } => i.status = status,
            FromRadio::Found {
                scan,
                device,
                kind,
                name,
                says,
            } => {
                if scan != i.scan {
                    return;
                }
                let new = Found {
                    device,
                    kind: kind.into(),
                    name: name.into(),
                    says,
                };
                match i.found.iter().position(|f| f.device == device) {
                    Some(at) => i.found[at] = new,
                    None if i.found.len() < MAX_FOUND => i.found.push(new),
                    None => return,
                }
            }
            FromRadio::Compare { link, code } => {
                if let Some(l) = i.current(link) {
                    l.code = Some(code);
                }
            }
            FromRadio::Linked { link } => {
                if let Some(l) = i.current(link) {
                    l.linked = true;
                }
            }
            FromRadio::Packet { link, data } => {
                let Some(l) = i.current(link).filter(|l| l.linked && l.ended.is_none()) else {
                    return;
                };
                if l.packets.len() < MAX_WAITING {
                    l.packets.push_back(data);
                } else {
                    l.ended = Some("the device sent too much at once".into());
                    (self.send)(ToRadio::Disconnect { link });
                }
            }
            FromRadio::Ended { link, why } => {
                if i.current(link).is_some() {
                    i.end(why.as_str());
                }
            }
            FromRadio::Closed => {
                i.found.clear();
                i.end(CLOSED);
                i.closed = true;
            }
            FromRadio::Gone { why } => {
                i.found.clear();
                i.end("the Bluetooth connection was lost");
                i.gone = Some(why.into());
            }
        }
        self.changed.notify_all();
    }
}

const REPLACED: &str = "another Bluetooth connection was started";

/// A connection to a device, ended when dropped.
pub struct RadioLink {
    radio: Arc<Radio>,
    id: u32,
}

impl RadioLink {
    /// Sends one packet.
    pub fn write(&self, data: &[u8]) -> Result<(), String> {
        let data = Packet::new(data).ok_or("bad packet length")?;
        let mut i = lock(&self.radio.inner);
        let l = i.current(self.id).ok_or(REPLACED)?;
        if let Some(why) = &l.ended {
            return Err(why.clone());
        }
        // In order with a disconnect: still locked.
        if !(self.radio.send)(ToRadio::Send {
            link: self.id,
            data,
        }) {
            return Err("Gallium is closed".into());
        }
        Ok(())
    }

    /// The next packet, or `None` after `timeout`. What arrived before the
    /// connection ended is still read.
    pub fn read(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        let until = Instant::now() + timeout;
        let mut i = lock(&self.radio.inner);
        loop {
            let l = i.current(self.id).ok_or(REPLACED)?;
            if let Some(p) = l.packets.pop_front() {
                return Ok(Some(p.0));
            }
            if let Some(why) = &l.ended {
                return Err(why.clone());
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            i = self
                .radio
                .changed
                .wait_timeout(i, left)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

impl Drop for RadioLink {
    fn drop(&mut self) {
        let mut i = lock(&self.radio.inner);
        let Some(l) = i.current(self.id) else {
            return;
        };
        let over = l.ended.is_some();
        i.link = None;
        if !over {
            (self.radio.send)(ToRadio::Disconnect { link: self.id });
        }
    }
}

#[cfg(test)]
mod tests;
