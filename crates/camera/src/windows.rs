//! Media Foundation, Windows' own camera interface: USB webcams and
//! built-in cameras. One thread opens the camera, asks for each picture,
//! takes the gray out of it and keeps the newest.
//!
//! Its libraries are loaded when a camera is first looked for, not with the
//! program: the "N" editions of Windows come without them, and with the
//! camera turned off they are not needed.

use std::ffi::c_void;
use std::marker::PhantomData;
use std::mem::transmute;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{E_ACCESSDENIED, E_FAIL, HMODULE};
use windows::Win32::Media::MediaFoundation::{
    IMFActivate, IMFAttributes, IMFMediaSource, IMFMediaType, IMFSample, IMFSourceReader,
    MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME, MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
    MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
    MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK, MF_E_HW_MFT_FAILED_START_STREAMING,
    MF_E_VIDEO_RECORDING_DEVICE_PREEMPTED, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE,
    MF_MT_FRAME_SIZE, MF_MT_SUBTYPE, MF_READWRITE_DISABLE_CONVERTERS, MF_SOURCE_READER_ALL_STREAMS,
    MF_SOURCE_READER_FIRST_VIDEO_STREAM, MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED,
    MF_SOURCE_READERF_ENDOFSTREAM, MF_SOURCE_READERF_ERROR, MF_VERSION, MFSTARTUP_LITE,
    MFVideoFormat_L8, MFVideoFormat_YUY2,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::core::{Error, GUID, HRESULT, Interface, PCSTR, PCWSTR, s, w};

use crate::pixels::{self, Format, MAX_SIDE, Mode};
use crate::{Access, Device, Frame, Latest};

/// Most cameras, and most picture modes of one, looked at.
const MAX_CAMERAS: usize = 64;
const MAX_MODES: u32 = 1024;
/// Longest name or id taken from the system, in UTF-16 units.
const MAX_TEXT: u32 = 1024;
/// Largest picture buffer copied.
const MAX_BUFFER: usize = 64 << 20;
/// How long opening waits for the first picture (or the reason there is
/// none), and closing for the camera to stop.
const START: Duration = Duration::from_secs(4);
const STOP: Duration = Duration::from_secs(3);

const VIDEO: u32 = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;

/// Windows refused the camera when it was last opened. It says so only then:
/// its privacy settings have no documented question for programs like this.
static REFUSED: AtomicBool = AtomicBool::new(false);

/// A function as the system hands it out, before its type is known.
type Raw = unsafe extern "system" fn() -> isize;
type Startup = unsafe extern "system" fn(u32, u32) -> HRESULT;
type Shutdown = unsafe extern "system" fn() -> HRESULT;
type CreateAttributes = unsafe extern "system" fn(*mut Option<IMFAttributes>, u32) -> HRESULT;
type EnumDeviceSources =
    unsafe extern "system" fn(*mut c_void, *mut *mut Option<IMFActivate>, *mut u32) -> HRESULT;
type CreateReader =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut Option<IMFSourceReader>) -> HRESULT;

/// COM on this thread. Not `Send`: it ends on the thread it began on.
struct Com(PhantomData<*const ()>);

impl Com {
    fn start() -> Result<Com, String> {
        // SAFETY: no pointers; each success is ended once, in `drop`.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .ok()
            .map_err(|e| e.to_string())?;
        Ok(Com(PhantomData))
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: started in `start`, on this thread.
        unsafe { CoUninitialize() };
    }
}

/// Media Foundation, started; stopped when dropped.
struct Running(Shutdown);

impl Drop for Running {
    fn drop(&mut self) {
        // SAFETY: `MFShutdown`, once for the start that made this.
        let _ = unsafe { (self.0)() };
    }
}

/// Media Foundation on this thread. Whatever is made with it is dropped
/// before it.
struct Media {
    create_attributes: CreateAttributes,
    enum_device_sources: EnumDeviceSources,
    create_reader: CreateReader,
    // Dropped in this order.
    _running: Running,
    _com: Com,
}

fn library(name: PCWSTR) -> Result<HMODULE, String> {
    // SAFETY: a constant name, looked for in the system's folder only.
    // Never unloaded, so its functions stay valid.
    unsafe { LoadLibraryExW(name, None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.map_err(|_| {
        "Windows' Media Foundation is missing (“N” editions need the Media Feature Pack)".into()
    })
}

fn function(from: HMODULE, name: PCSTR) -> Result<Raw, String> {
    // SAFETY: a loaded library and a constant name.
    unsafe { GetProcAddress(from, name) }
        .ok_or_else(|| "Windows' Media Foundation is incomplete".into())
}

impl Media {
    fn start() -> Result<Media, String> {
        let com = Com::start()?;
        let platform = library(w!("mfplat.dll"))?;
        let startup = function(platform, s!("MFStartup"))?;
        let shutdown = function(platform, s!("MFShutdown"))?;
        let attributes = function(platform, s!("MFCreateAttributes"))?;
        let sources = function(library(w!("mf.dll"))?, s!("MFEnumDeviceSources"))?;
        let reader = function(
            library(w!("mfreadwrite.dll"))?,
            s!("MFCreateSourceReaderFromMediaSource"),
        )?;
        // SAFETY: the function of that name, with its documented signature.
        let startup = unsafe { transmute::<Raw, Startup>(startup) };
        // SAFETY: as above.
        let shutdown = unsafe { transmute::<Raw, Shutdown>(shutdown) };
        // SAFETY: as above; an `Option` of an interface is a pointer that
        // may be null.
        let create_attributes = unsafe { transmute::<Raw, CreateAttributes>(attributes) };
        // SAFETY: as above.
        let enum_device_sources = unsafe { transmute::<Raw, EnumDeviceSources>(sources) };
        // SAFETY: as above.
        let create_reader = unsafe { transmute::<Raw, CreateReader>(reader) };
        // SAFETY: the version these bindings are of; LITE: without its
        // network part.
        unsafe { startup(MF_VERSION, MFSTARTUP_LITE) }
            .ok()
            .map_err(|e| e.to_string())?;
        Ok(Media {
            create_attributes,
            enum_device_sources,
            create_reader,
            _running: Running(shutdown),
            _com: com,
        })
    }

    fn attributes(&self) -> Result<IMFAttributes, Error> {
        let mut made = None;
        // SAFETY: a valid place for the new object.
        unsafe { (self.create_attributes)(&mut made, 1) }.ok()?;
        made.ok_or_else(Error::empty)
    }

    /// The cameras, in the system's order. None is opened by this.
    fn cameras(&self) -> Result<Vec<Found>, Error> {
        let wanted = self.attributes()?;
        // SAFETY: two constant ids.
        unsafe {
            wanted.SetGUID(
                &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
                &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
            )
        }?;
        let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: a live object and valid places for the list and its length.
        unsafe { (self.enum_device_sources)(wanted.as_raw(), &mut list, &mut count) }.ok()?;
        if list.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: on success `list` holds `count` objects, now ours: each is
        // moved out once (those not wanted are dropped with it) and the
        // list, which then owns nothing, is freed once.
        let all: Vec<IMFActivate> = unsafe {
            let all = (0..count as usize)
                .filter_map(|i| list.add(i).read())
                .collect();
            CoTaskMemFree(Some(list.cast::<c_void>()));
            all
        };
        let mut found: Vec<Found> = Vec::new();
        for camera in all.into_iter().take(MAX_CAMERAS) {
            let Some(id) = text(
                &camera,
                &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK,
            ) else {
                continue;
            };
            let id = id.chars().filter(|c| !c.is_control()).collect();
            let plain = pixels::name(
                &text(&camera, &MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME).unwrap_or_default(),
            );
            // Two of the same name are told apart.
            let before = found.iter().filter(|f| f.plain == plain).count();
            let name = if before > 0 {
                format!("{plain} ({})", before + 1)
            } else {
                plain.clone()
            };
            found.push(Found {
                camera,
                plain,
                device: Device { id, name },
            });
        }
        Ok(found)
    }
}

/// A camera the system listed.
struct Found {
    camera: IMFActivate,
    /// Its name, without the number that tells it from another.
    plain: String,
    device: Device,
}

fn text(from: &IMFAttributes, key: &GUID) -> Option<String> {
    // SAFETY: a live object and a constant id.
    let len = unsafe { from.GetStringLength(key) }.ok()?;
    if len > MAX_TEXT {
        return None;
    }
    let mut wide = vec![0u16; len as usize + 1];
    // SAFETY: as above; the binding passes the room there is along.
    unsafe { from.GetString(key, &mut wide, None) }.ok()?;
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    Some(String::from_utf16_lossy(&wide[..end]))
}

/// Runs `f` on a thread of its own: the caller's may have COM set up in
/// another way (a window's has).
fn apart<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    std::thread::Builder::new()
        .name("cameras".into())
        .spawn(f)
        .ok()?
        .join()
        .ok()
}

pub fn devices() -> Vec<Device> {
    let list = || -> Result<Vec<Device>, String> {
        let media = Media::start()?;
        let found = media.cameras().map_err(|e| e.to_string())?;
        Ok(found.into_iter().map(|f| f.device).collect())
    };
    match apart(list) {
        Some(Ok(found)) => found,
        Some(Err(e)) => {
            eprintln!("gallium-signer: cameras: {e}");
            Vec::new()
        }
        None => Vec::new(),
    }
}

pub fn access() -> Access {
    if REFUSED.load(Ordering::Relaxed) {
        Access::Denied
    } else {
        Access::Allowed
    }
}

/// How the current pictures are laid out.
#[derive(Clone, Copy)]
struct Layout {
    format: Format,
    width: u32,
    height: u32,
    stride: u32,
}

/// The format's code as [`pixels`] knows it.
fn code(subtype: &GUID) -> u32 {
    // Four-letter codes share the rest of the id; anything else is none.
    if *subtype == MFVideoFormat_L8 {
        u32::from_le_bytes(*b"GREY")
    } else if (GUID {
        data1: subtype.data1,
        ..MFVideoFormat_YUY2
    }) == *subtype
    {
        subtype.data1
    } else {
        0
    }
}

/// Two numbers the system keeps in one: the first in the high half.
fn pair(from: &IMFMediaType, key: &GUID) -> Option<(u32, u32)> {
    // SAFETY: a live object and a constant id.
    let both = unsafe { from.GetUINT64(key) }.ok()?;
    Some(((both >> 32) as u32, both as u32))
}

fn mode(kind: &IMFMediaType) -> Option<Mode> {
    // SAFETY: a live object and a constant id.
    let subtype = unsafe { kind.GetGUID(&MF_MT_SUBTYPE) }.ok()?;
    let (width, height) = pair(kind, &MF_MT_FRAME_SIZE)?;
    let fps = pair(kind, &MF_MT_FRAME_RATE)
        // Rounded: 29.97 is 30.
        .and_then(|(n, d)| n.saturating_add(d / 2).checked_div(d))
        .unwrap_or(0);
    Some(Mode {
        code: code(&subtype),
        width,
        height,
        fps,
    })
}

/// A camera delivering pictures, on the thread that reads them.
struct Stream {
    reader: IMFSourceReader,
    source: IMFMediaSource,
    layout: Layout,
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: a live object; what is left of it answers with errors.
        let _ = unsafe { self.source.Shutdown() };
    }
}

impl Stream {
    fn start(media: &Media, found: &Found) -> Result<Stream, String> {
        let name = &found.device.name;
        let failed = |e: Error| reason(name, &e);
        // SAFETY: a live object, asked for the interface the type names.
        let source: IMFMediaSource = unsafe { found.camera.ActivateObject() }.map_err(failed)?;
        let reader = open(media, &source).map_err(|e| {
            // SAFETY: a live object, not used after this.
            let _ = unsafe { source.Shutdown() };
            reason(name, &e)
        })?;
        // From here on dropping it stops the camera.
        let mut stream = Stream {
            reader,
            source,
            layout: Layout {
                format: Format::Plane,
                width: 0,
                height: 0,
                stride: 0,
            },
        };
        let mut kinds = Vec::new();
        for i in 0..MAX_MODES {
            // SAFETY: a live object; past the last mode it is an error.
            let Ok(kind) = (unsafe { stream.reader.GetNativeMediaType(VIDEO, i) }) else {
                break;
            };
            if let Some(mode) = mode(&kind) {
                kinds.push((mode, kind));
            }
        }
        let mut modes: Vec<Mode> = kinds.iter().map(|(m, _)| *m).collect();
        pixels::by_speed(&mut modes);
        let none = || format!("{name} gives no picture that can be read here");
        let picked = pixels::pick(&modes).ok_or_else(none)?;
        let (_, kind) = kinds.iter().find(|(m, _)| *m == picked).ok_or_else(none)?;
        // SAFETY: live objects; the mode is one of the camera's own.
        unsafe {
            stream
                .reader
                .SetCurrentMediaType(VIDEO, None, kind)
                .map_err(failed)?;
            // A camera may have streams for photos besides.
            stream
                .reader
                .SetStreamSelection(MF_SOURCE_READER_ALL_STREAMS.0 as u32, false)
                .map_err(failed)?;
            stream
                .reader
                .SetStreamSelection(VIDEO, true)
                .map_err(failed)?;
        }
        stream.layout = stream.layout().ok_or_else(none)?;
        Ok(stream)
    }

    /// The layout of the pictures that come now.
    fn layout(&self) -> Option<Layout> {
        // SAFETY: a live object.
        let kind = unsafe { self.reader.GetCurrentMediaType(VIDEO) }.ok()?;
        let mode = mode(&kind)?;
        let sides = 1..=MAX_SIDE;
        if !sides.contains(&mode.width) || !sides.contains(&mode.height) {
            return None;
        }
        // SAFETY: a live object and a constant id.
        let stride = unsafe { kind.GetUINT32(&MF_MT_DEFAULT_STRIDE) }.unwrap_or(0);
        Some(Layout {
            format: Format::from_code(mode.code)?,
            width: mode.width,
            height: mode.height,
            // Signed: below zero for rows from the bottom up, which these
            // formats do not have. None said: rows without padding.
            stride: i32::try_from(stride).map_or(0, |s| s as u32),
        })
    }

    /// Waits for the next picture; None if this one is missing or broken.
    /// An error: the camera is gone.
    fn next(&mut self) -> Result<Option<Frame>, Error> {
        let mut flags = 0u32;
        let mut sample: Option<IMFSample> = None;
        // SAFETY: a live object and valid places for the two answers.
        unsafe {
            self.reader
                .ReadSample(VIDEO, 0, None, Some(&mut flags), None, Some(&mut sample))
        }?;
        let says = |f: i32| flags & f as u32 != 0;
        if says(MF_SOURCE_READERF_ERROR.0) || says(MF_SOURCE_READERF_ENDOFSTREAM.0) {
            return Err(Error::new(E_FAIL, "no more pictures"));
        }
        if says(MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED.0) {
            self.layout = self
                .layout()
                .ok_or_else(|| Error::new(E_FAIL, "its pictures can no longer be read"))?;
        }
        let Some(sample) = sample else {
            // A gap: not asked again at once.
            std::thread::sleep(Duration::from_millis(5));
            return Ok(None);
        };
        let l = self.layout;
        Ok(bytes(&sample)
            .and_then(|d| pixels::luma(l.format, l.width, l.height, l.stride, &d))
            .map(|(width, height, luma)| Frame {
                width,
                height,
                luma,
                seq: 0,
            }))
    }
}

fn open(media: &Media, source: &IMFMediaSource) -> Result<IMFSourceReader, Error> {
    let how = media.attributes()?;
    // Pictures as the camera sends them: no decoder of the system's is
    // loaded into this process.
    // SAFETY: a live object and a constant id.
    unsafe { how.SetUINT32(&MF_READWRITE_DISABLE_CONVERTERS, 1) }?;
    let mut reader = None;
    // SAFETY: live objects and a valid place for the new one.
    unsafe { (media.create_reader)(source.as_raw(), how.as_raw(), &mut reader) }.ok()?;
    reader.ok_or_else(Error::empty)
}

/// A picture's bytes, copied.
fn bytes(sample: &IMFSample) -> Option<Vec<u8>> {
    // SAFETY: a live object.
    let buffer = unsafe { sample.ConvertToContiguousBuffer() }.ok()?;
    let mut at: *mut u8 = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: a live object and valid places for the address and length.
    unsafe { buffer.Lock(&mut at, None, Some(&mut len)) }.ok()?;
    let len = len as usize;
    let out = (!at.is_null() && len <= MAX_BUFFER).then(|| {
        // SAFETY: while locked, `len` bytes from `at` are the picture's.
        unsafe { std::slice::from_raw_parts(at, len) }.to_vec()
    });
    // SAFETY: locked above, unlocked once; `at` is not used after it.
    let _ = unsafe { buffer.Unlock() };
    out
}

/// Why a camera does not work, for the screen.
fn reason(name: &str, e: &Error) -> String {
    let code = e.code();
    REFUSED.store(code == E_ACCESSDENIED, Ordering::Relaxed);
    if code == E_ACCESSDENIED {
        "camera access is off in Windows' Settings (Privacy → Camera; desktop apps too)".into()
    } else if code == MF_E_HW_MFT_FAILED_START_STREAMING
        || code == MF_E_VIDEO_RECORDING_DEVICE_PREEMPTED
    {
        format!("{name} does not start: another program may be using it")
    } else {
        format!("{name}: {e}")
    }
}

/// What the camera's thread tells while it opens.
enum Step {
    Named(String),
    /// The first picture came, or the reason there is none.
    Started(Result<(), String>),
}

/// The camera's thread, from opening to the end.
fn run(
    id: Option<&str>,
    latest: &Latest,
    stop: &AtomicBool,
    tell: &Sender<Step>,
) -> Result<(), String> {
    let media = Media::start()?;
    let mut all = media.cameras().map_err(|e| e.to_string())?;
    if all.is_empty() {
        return Err("no camera found".into());
    }
    let i = id
        .and_then(|id| all.iter().position(|f| f.device.id == id))
        .unwrap_or(0);
    let found = all.swap_remove(i);
    drop(all);
    let name = &found.device.name;
    let _ = tell.send(Step::Named(name.clone()));
    let mut stream = Stream::start(&media, &found)?;
    let mut started = false;
    while !stop.load(Ordering::Relaxed) {
        let frame = stream.next().map_err(|e| reason(name, &e))?;
        if !started {
            started = true;
            REFUSED.store(false, Ordering::Relaxed);
            let _ = tell.send(Step::Started(Ok(())));
        }
        let Some(frame) = frame else { continue };
        let seq = latest.seq.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut slot) = latest.frame.lock() {
            *slot = Some(Frame { seq, ..frame });
        }
    }
    Ok(())
}

/// A running camera; stopped when dropped.
pub struct Session {
    stop: Arc<AtomicBool>,
    /// Closed when the thread has ended.
    ended: Receiver<()>,
}

impl Session {
    pub fn start(id: Option<&str>, latest: Arc<Latest>) -> Result<(Session, String), String> {
        let id = id.map(str::to_string);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let (tell, told) = channel();
        let (end, ended) = channel::<()>();
        std::thread::Builder::new()
            .name("camera".into())
            .spawn(move || {
                let _end = end;
                if let Err(e) = run(id.as_deref(), &latest, &stopped, &tell) {
                    eprintln!("gallium-signer: the camera stopped: {e}");
                    let _ = tell.send(Step::Started(Err(e)));
                }
            })
            .map_err(|e| e.to_string())?;
        // Dropped on every way out: that stops the thread.
        let session = Session { stop, ended };
        let until = Instant::now() + START;
        let mut name = None;
        loop {
            match told.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(Step::Named(n)) => name = Some(n),
                Ok(Step::Started(Err(e))) => return Err(e),
                Ok(Step::Started(Ok(()))) | Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return Err("the camera stopped".into()),
            }
        }
        // Slow to start: its pictures may still come.
        let name = name.ok_or("Windows does not answer about its cameras")?;
        Ok((session, name))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // The thread ends after the picture it waits for. A camera that
        // sends none any more (unplugged) may keep it waiting: it is then
        // left behind rather than the window kept from answering.
        let _ = self.ended.recv_timeout(STOP);
    }
}
