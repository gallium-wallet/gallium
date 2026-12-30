//! NFC cards through a USB PC/SC reader (ACS ACR1252U and the like): find
//! a card held on a reader and exchange APDUs with it. The only crate that
//! talks to PC/SC.
//!
//! A call that needs a card polls the readers until one shows a card the
//! caller's `pick` takes as its own (it selects its applet; a YubiKey or
//! some other card on another reader is passed over), and keeps it for
//! that call only, in a PC/SC transaction so no other program talks to it
//! meanwhile.
//!
//! With `gallium-harden` and `gallium-camera`, a crate allowed `unsafe`
//! (here: the PC/SC calls, in `sys` and [`Context`] / [`Card`]).

use std::ffi::{CStr, CString, c_char};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

mod sys;

use sys::{DWORD, SCARD_IO_REQUEST, SCARD_READERSTATE, SCARDCONTEXT, SCARDHANDLE};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No PC/SC on this system (Linux: pcsc-lite or pcscd missing).
    #[error("{0}")]
    NoService(String),
    /// The card left the reader's field during the call.
    #[error("the card was taken off the reader")]
    Removed,
    #[error("cancelled")]
    Cancelled,
    #[error("NFC reader: {0}")]
    Reader(String),
}

/// A reply: its data and the status word (`0x9000` is success).
#[derive(Clone, PartialEq, Eq)]
pub struct Reply {
    pub data: Vec<u8>,
    pub sw: u16,
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The data may hold key material: only its size.
        write!(f, "Reply({} bytes, SW {:04X})", self.data.len(), self.sw)
    }
}

impl Reply {
    pub fn ok(&self) -> bool {
        self.sw == 0x9000
    }
}

/// Something that takes command APDUs and answers them: a card on a
/// reader ([`Card`]), or an emulator in tests.
pub trait Link: Send {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error>;

    /// Is it a card held on a contactless reader? A security key on USB
    /// (a YubiKey) is to the system a reader with a card always in it:
    /// nothing the user could take off, so nothing to tell them about.
    fn contactless(&self) -> bool {
        true
    }
}

impl<T: Link + ?Sized> Link for Box<T> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        (**self).transmit(apdu)
    }

    fn contactless(&self) -> bool {
        (**self).contactless()
    }
}

/// The longest reply data taken (an extended APDU's 65 536 bytes).
pub const MAX_REPLY: usize = 65_536;

/// A command APDU: short when the data fits in 255 bytes and `le` (bytes
/// expected back, 0 for "up to 256") in 256, extended otherwise. `None`
/// for `le` sends no Le field.
pub fn apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<usize>) -> Vec<u8> {
    assert!(data.len() <= 65_535, "APDU data too long");
    let mut a = vec![cla, ins, p1, p2];
    let short = data.len() <= 255 && le.is_none_or(|l| l <= 256);
    if short {
        if !data.is_empty() {
            a.push(data.len() as u8);
            a.extend_from_slice(data);
        }
        if let Some(l) = le {
            a.push((l % 256) as u8);
        }
    } else {
        a.push(0);
        if !data.is_empty() {
            a.extend_from_slice(&(data.len() as u16).to_be_bytes());
            a.extend_from_slice(data);
        }
        if let Some(l) = le {
            a.extend_from_slice(&((l % 65_536) as u16).to_be_bytes());
        }
    }
    a
}

/// What a search for a card is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// The system's smart card service is not running (Linux: pcscd);
    /// macOS and Windows start theirs when a reader is plugged in.
    NoService,
    /// No reader plugged in.
    NoReader,
    /// A reader, but no card of the kind wanted on it.
    NoCard,
}

fn check(rc: sys::LONG) -> Result<(), Error> {
    match rc {
        sys::SCARD_S_SUCCESS => Ok(()),
        sys::SCARD_W_REMOVED_CARD
        | sys::SCARD_E_NO_SMARTCARD
        | sys::SCARD_W_RESET_CARD
        | sys::SCARD_W_UNPOWERED_CARD
        | sys::SCARD_W_UNRESPONSIVE_CARD => Err(Error::Removed),
        sys::SCARD_E_CANCELLED => Err(Error::Cancelled),
        sys::SCARD_E_NO_SERVICE | sys::SCARD_E_SERVICE_STOPPED => {
            Err(Error::NoService("no smart card service".into()))
        }
        sys::SCARD_E_UNKNOWN_READER | sys::SCARD_E_READER_UNAVAILABLE => {
            Err(Error::Reader("the reader was unplugged".into()))
        }
        sys::SCARD_E_SHARING_VIOLATION => Err(Error::Reader(
            "the card is in use by another program".into(),
        )),
        e => Err(Error::Reader(format!("PC/SC error {:#010x}", e as u32))),
    }
}

/// A PC/SC context: the connection to the system's smart card service.
struct Context {
    api: &'static sys::Api,
    ctx: SCARDCONTEXT,
}

impl Context {
    fn new() -> Result<Context, Error> {
        let api = sys::api().map_err(Error::NoService)?;
        let mut ctx: SCARDCONTEXT = 0;
        // SAFETY: the reserved arguments are null as required; `ctx` is a
        // valid out-pointer.
        let rc = unsafe {
            (api.establish)(
                sys::SCARD_SCOPE_USER,
                std::ptr::null(),
                std::ptr::null(),
                &mut ctx,
            )
        };
        check(rc)?;
        Ok(Context { api, ctx })
    }

    /// The readers' names (empty when none is plugged in).
    fn readers(&self) -> Result<Vec<CString>, Error> {
        let mut len: DWORD = 0;
        // SAFETY: a null buffer asks for the length only.
        let rc = unsafe {
            (self.api.list_readers)(self.ctx, std::ptr::null(), std::ptr::null_mut(), &mut len)
        };
        if rc == sys::SCARD_E_NO_READERS_AVAILABLE {
            return Ok(Vec::new());
        }
        check(rc)?;
        // A reader plugged in between the two calls makes the list longer:
        // try again with the new length a few times.
        for _ in 0..4 {
            let n = (len as usize).clamp(1, 1 << 16);
            let mut buf = vec![0u8; n];
            let mut got = n as DWORD;
            // SAFETY: `buf` is writable for `got` bytes.
            let rc = unsafe {
                (self.api.list_readers)(
                    self.ctx,
                    std::ptr::null(),
                    buf.as_mut_ptr().cast::<c_char>(),
                    &mut got,
                )
            };
            match rc {
                sys::SCARD_E_NO_READERS_AVAILABLE => return Ok(Vec::new()),
                sys::SCARD_E_INSUFFICIENT_BUFFER => {
                    len = got.max(len.saturating_mul(2));
                    continue;
                }
                rc => check(rc)?,
            }
            buf.truncate((got as usize).min(n));
            return Ok(split_multi(&buf));
        }
        Err(Error::Reader("the reader list keeps changing".into()))
    }

    /// Each reader's state now: whether a card is there, and its ATR.
    fn states(&self, readers: &[CString]) -> Result<Vec<State>, Error> {
        if readers.is_empty() {
            return Ok(Vec::new());
        }
        let mut st: Vec<SCARD_READERSTATE> = readers
            .iter()
            .map(|r| SCARD_READERSTATE {
                szReader: r.as_ptr(),
                pvUserData: std::ptr::null_mut(),
                dwCurrentState: sys::SCARD_STATE_UNAWARE,
                dwEventState: 0,
                cbAtr: 0,
                rgbAtr: [0; sys::ATR_BUFFER_SIZE],
            })
            .collect();
        // SAFETY: `st` holds `st.len()` entries whose reader names
        // (`readers`) outlive the call; timeout 0 returns at once.
        let rc = unsafe {
            (self.api.get_status_change)(self.ctx, 0, st.as_mut_ptr(), st.len() as DWORD)
        };
        // Timeout here only means "nothing changed": the states are set.
        if rc != sys::SCARD_E_TIMEOUT {
            check(rc)?;
        }
        Ok(st
            .iter()
            .zip(readers)
            .map(|(s, r)| {
                let ev = s.dwEventState;
                let n = (s.cbAtr as usize).min(sys::ATR_BUFFER_SIZE);
                let atr = s.rgbAtr;
                State {
                    reader: r.clone(),
                    card: ev & sys::SCARD_STATE_PRESENT != 0 && ev & sys::SCARD_STATE_MUTE == 0,
                    atr: atr[..n].to_vec(),
                }
            })
            .collect())
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: a context from SCardEstablishContext, released once.
        unsafe { (self.api.release)(self.ctx) };
    }
}

/// The process's one PC/SC context, and when making one last failed.
///
/// One context for the whole run, not one per call: macOS's PCSC
/// framework crashes the process (in its own XPC callback) once a process
/// the smart card service turns away (sandboxed, without the
/// `com.apple.security.smartcard` entitlement) has made and released a
/// few contexts. A context is dropped only when the service is gone, and
/// a new one tried at most every [`RETRY`].
struct Shared {
    ctx: Option<Arc<Context>>,
    failed: Option<Instant>,
}

static SHARED: Mutex<Shared> = Mutex::new(Shared {
    ctx: None,
    failed: None,
});

/// Least time between attempts to reach the smart card service.
const RETRY: Duration = Duration::from_secs(2);

fn shared() -> MutexGuard<'static, Shared> {
    SHARED.lock().unwrap_or_else(|p| p.into_inner())
}

/// The shared context, made if there is none (unless the last attempt was
/// less than [`RETRY`] ago).
fn context() -> Result<Arc<Context>, Error> {
    let mut g = shared();
    if let Some(c) = &g.ctx {
        return Ok(c.clone());
    }
    if g.failed.is_some_and(|t| t.elapsed() < RETRY) {
        return Err(Error::NoService("no smart card service".into()));
    }
    match Context::new() {
        Ok(c) => {
            let c = Arc::new(c);
            g.ctx = Some(c.clone());
            g.failed = None;
            Ok(c)
        }
        Err(e) => {
            g.failed = Some(Instant::now());
            Err(e)
        }
    }
}

/// The service lost `c` (stopped, or its last reader unplugged): the next
/// call makes a new one, after [`RETRY`]. It is released once nothing
/// uses it any more.
fn lost(c: &Arc<Context>) {
    let mut g = shared();
    if g.ctx.as_ref().is_some_and(|s| Arc::ptr_eq(s, c)) {
        g.ctx = None;
        g.failed = Some(Instant::now());
    }
}

/// Lists the readers and their states on the shared context; a failure
/// that means the service is gone drops the context.
fn current() -> Result<(Arc<Context>, Vec<State>), Error> {
    let c = context()?;
    match c.readers().and_then(|r| c.states(&r)) {
        Ok(s) => Ok((c, s)),
        Err(e @ (Error::NoService(_) | Error::Reader(_))) => {
            lost(&c);
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// The names in a PC/SC multi-string (each NUL-terminated, an empty one
/// last).
fn split_multi(buf: &[u8]) -> Vec<CString> {
    buf.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| CString::new(s).ok())
        .collect()
}

struct State {
    reader: CString,
    card: bool,
    atr: Vec<u8>,
}

/// A reader's name as shown: printable, at most 64 characters.
fn shown(reader: &CStr) -> String {
    reader
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect()
}

/// A card on a reader, connected and inside a PC/SC transaction (other
/// programs wait until it is dropped).
pub struct Card {
    ctx: Arc<Context>,
    handle: SCARDHANDLE,
    protocol: DWORD,
    reader: String,
    atr: Vec<u8>,
    in_transaction: bool,
}

impl std::fmt::Debug for Card {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Card")
            .field("reader", &self.reader)
            .finish()
    }
}

impl Card {
    fn connect(ctx: &Arc<Context>, reader: &CStr, atr: Vec<u8>) -> Result<Card, Error> {
        let mut handle: SCARDHANDLE = 0;
        let mut protocol: DWORD = 0;
        // SAFETY: `reader` is NUL-terminated; the out-pointers are valid.
        let rc = unsafe {
            (ctx.api.connect)(
                ctx.ctx,
                reader.as_ptr(),
                sys::SCARD_SHARE_SHARED,
                sys::SCARD_PROTOCOL_T0 | sys::SCARD_PROTOCOL_T1,
                &mut handle,
                &mut protocol,
            )
        };
        check(rc)?;
        let mut card = Card {
            ctx: ctx.clone(),
            handle,
            protocol,
            reader: shown(reader),
            atr,
            in_transaction: false,
        };
        // SAFETY: a handle from SCardConnect.
        check(unsafe { (ctx.api.begin_transaction)(handle) })?;
        card.in_transaction = true;
        Ok(card)
    }

    /// The reader's name, as shown.
    pub fn reader(&self) -> &str {
        &self.reader
    }

    /// The card's answer to reset (contactless: made up by the reader from
    /// the card's ATS).
    pub fn atr(&self) -> &[u8] {
        &self.atr
    }

    fn transmit_once(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        let pci = SCARD_IO_REQUEST {
            dwProtocol: self.protocol,
            cbPciLength: std::mem::size_of::<SCARD_IO_REQUEST>() as DWORD,
        };
        // Data and the two status bytes.
        let mut buf = vec![0u8; MAX_REPLY + 2];
        let mut len = buf.len() as DWORD;
        // SAFETY: `apdu` is readable and `buf` writable for the lengths
        // passed; no receive header is asked for.
        let rc = unsafe {
            (self.ctx.api.transmit)(
                self.handle,
                &pci,
                apdu.as_ptr(),
                apdu.len() as DWORD,
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        check(rc)?;
        let len = len as usize;
        if !(2..=buf.len()).contains(&len) {
            return Err(Error::Reader("a reply without a status word".into()));
        }
        let sw = u16::from_be_bytes([buf[len - 2], buf[len - 1]]);
        buf.truncate(len - 2);
        Ok(Reply { data: buf, sw })
    }
}

impl Link for Card {
    /// Sends `apdu`; the rest of a long reply (status `61xx`) is fetched
    /// with GET RESPONSE.
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, Error> {
        let mut r = self.transmit_once(apdu)?;
        let mut data = std::mem::take(&mut r.data);
        while r.sw >> 8 == 0x61 {
            let more = (r.sw & 0xff) as u8;
            r = self.transmit_once(&[0x00, 0xC0, 0x00, 0x00, more])?;
            if data.len() + r.data.len() > MAX_REPLY {
                return Err(Error::Reader("the card's reply is too long".into()));
            }
            data.append(&mut r.data);
        }
        Ok(Reply { data, sw: r.sw })
    }

    fn contactless(&self) -> bool {
        contactless(&self.atr)
    }
}

/// Is this the ATR a contactless reader makes up for a card (PC/SC part 3,
/// 3.1.3.2.3)? `3B 8n 80 01`, then n bytes of the card's own.
fn contactless(atr: &[u8]) -> bool {
    matches!(atr, [0x3B, n, 0x80, 0x01, ..] if n >> 4 == 8)
}

impl Drop for Card {
    fn drop(&mut self) {
        // SAFETY: a handle from SCardConnect, ended and closed once.
        unsafe {
            if self.in_transaction {
                (self.ctx.api.end_transaction)(self.handle, sys::SCARD_LEAVE_CARD);
            }
            (self.ctx.api.disconnect)(self.handle, sys::SCARD_LEAVE_CARD);
        }
    }
}

/// A reader plugged in (for the signer's diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader {
    /// Its name, as shown.
    pub name: String,
    /// The ATR of the card on it, if there is one.
    pub card: Option<Vec<u8>>,
}

/// The readers plugged in.
pub fn readers() -> Result<Vec<Reader>, Error> {
    let states = match current() {
        // macOS and Windows run the service only while a reader is in.
        Err(Error::NoService(_))
            if cfg!(any(target_os = "macos", windows)) && sys::api().is_ok() =>
        {
            return Ok(Vec::new());
        }
        r => r?.1,
    };
    Ok(states
        .into_iter()
        .map(|s| Reader {
            name: shown(&s.reader),
            card: s.card.then_some(s.atr),
        })
        .collect())
}

/// Connects to each card on a reader now, once, and hands it to `f`
/// (diagnostics: what is on the readers). No waiting.
pub fn each_card(f: &mut dyn FnMut(Card)) -> Result<(), Error> {
    let (ctx, states) = current()?;
    for s in states.into_iter().filter(|s| s.card) {
        if let Ok(card) = Card::connect(&ctx, &s.reader, s.atr) {
            f(card);
        }
    }
    Ok(())
}

/// How often the readers are looked at while waiting.
const POLL: Duration = Duration::from_millis(200);

/// Waits for a card that `pick` takes: each card that comes onto a reader
/// is connected and handed to `pick`, which returns what it makes of it,
/// or `None` if it is not its kind (that card is then left alone until it
/// leaves the reader). `waiting` hears what the search waits for, each
/// time that changes and after a card passed over has left. Gives up when `cancelled` says so.
pub fn find<T>(
    cancelled: &dyn Fn() -> bool,
    waiting: &mut dyn FnMut(Waiting),
    pick: &mut dyn FnMut(Card) -> Result<Option<T>, Error>,
) -> Result<T, Error> {
    let mut last: Option<Waiting> = None;
    // Cards already handed to `pick` and passed over: (reader, ATR).
    let mut passed: Vec<(CString, Vec<u8>)> = Vec::new();
    let mut tell = |w: Waiting, last: &mut Option<Waiting>| {
        if *last != Some(w) {
            *last = Some(w);
            waiting(w);
        }
    };
    loop {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let (c, states) = match current() {
            Ok(r) => r,
            // pcsc-lite itself missing: nothing to wait for.
            Err(e @ Error::NoService(_)) if sys::api().is_err() => return Err(e),
            // No service (macOS and Windows: no reader yet), or it went
            // away: wait; `context` tries again every `RETRY`.
            Err(Error::NoService(_) | Error::Reader(_)) => {
                let w = if cfg!(any(target_os = "macos", windows)) {
                    Waiting::NoReader
                } else {
                    Waiting::NoService
                };
                tell(w, &mut last);
                std::thread::sleep(POLL);
                continue;
            }
            Err(e) => return Err(e),
        };
        // A card that left its reader is looked at again when it comes back,
        // and what the search waits for is said again: the user was told
        // about that card.
        let before = passed.len();
        passed.retain(|(r, a)| {
            states
                .iter()
                .any(|s| s.card && &s.reader == r && &s.atr == a)
        });
        if passed.len() < before {
            last = None;
        }
        if states.is_empty() {
            tell(Waiting::NoReader, &mut last);
        } else {
            tell(Waiting::NoCard, &mut last);
        }
        for s in states.iter().filter(|s| s.card) {
            if passed.iter().any(|(r, a)| *r == s.reader && *a == s.atr) {
                continue;
            }
            let card = match Card::connect(&c, &s.reader, s.atr.clone()) {
                Ok(card) => card,
                // Gone already, or held by another program: next time.
                Err(Error::Removed | Error::Reader(_)) => continue,
                Err(e) => return Err(e),
            };
            match pick(card) {
                Ok(Some(t)) => return Ok(t),
                Ok(None) => passed.push((s.reader.clone(), s.atr.clone())),
                // Taken off while `pick` looked at it: wait for it again.
                Err(Error::Removed) => {}
                Err(e) => return Err(e),
            }
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_and_extended_apdus() {
        assert_eq!(apdu(0, 0xA4, 4, 0, &[1, 2], None), [0, 0xA4, 4, 0, 2, 1, 2]);
        assert_eq!(apdu(0, 0xB0, 0, 0, &[], Some(256)), [0, 0xB0, 0, 0, 0]);
        assert_eq!(apdu(0, 0xCB, 0, 0, &[], None), [0, 0xCB, 0, 0]);
        let long = vec![7u8; 300];
        let a = apdu(0, 0xFB, 0, 0, &long, None);
        assert_eq!(&a[..7], &[0, 0xFB, 0, 0, 0, 0x01, 0x2C]);
        assert_eq!(a.len(), 7 + 300);
        let a = apdu(0, 0xFB, 0, 0, &long, Some(0));
        assert_eq!(&a[a.len() - 2..], &[0, 0]);
        // Le above 256 makes it extended even without data.
        assert_eq!(
            apdu(0, 0xF2, 0, 0, &[], Some(1000)),
            [0, 0xF2, 0, 0, 0, 0x03, 0xE8]
        );
    }

    #[test]
    fn reader_lists() {
        let names =
            split_multi(b"ACS ACR1252 1S CL Reader PICC 0\0ACS ACR1252 1S CL Reader SAM 0\0\0");
        assert_eq!(names.len(), 2);
        assert_eq!(names[1].to_str().unwrap(), "ACS ACR1252 1S CL Reader SAM 0");
        assert!(split_multi(b"\0\0").is_empty());
        assert!(split_multi(b"").is_empty());
        assert_eq!(shown(c"a\x1b[31mb"), "a[31mb");
    }

    #[test]
    fn security_keys_are_not_contactless() {
        // A YubiKey 5 on USB; a card on a contactless reader.
        let key = b"\x3b\xfd\x13\x00\x00\x81\x31\xfe\x15\x80\x73\xc0\x21\xc0\x57YubiKey\x40";
        assert!(!contactless(key));
        assert!(contactless(&[0x3B, 0x80, 0x80, 0x01, 0x01]));
        assert!(contactless(&[0x3B, 0x85, 0x80, 0x01, 1, 2, 3, 4, 5, 0]));
        assert!(!contactless(&[0x3B, 0x80]));
        assert!(!contactless(&[]));
    }

    #[test]
    fn replies_hide_their_data() {
        let r = Reply {
            data: vec![0x55; 32],
            sw: 0x9000,
        };
        assert_eq!(format!("{r:?}"), "Reply(32 bytes, SW 9000)");
        assert!(r.ok());
    }
}
