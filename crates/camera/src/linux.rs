//! Video4Linux2, the kernel's own camera interface: USB webcams and the
//! built-in cameras that are such inside. Pictures land in buffers shared
//! with the kernel; a thread takes the gray out of each and keeps the
//! newest.
//!
//! Cameras that need their picture made by the processor's image unit
//! (`V4L2_CAP_IO_MC`: many newer laptops) are not listed: they work only
//! through libcamera.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::pixels::{self, Format, MAX_SIDE, Mode};
use crate::{Access, Device, Frame, Latest};

const CLASS: &str = "/sys/class/video4linux";
/// Most entries looked at in each list a device gives.
const MAX_LISTED: u32 = 64;
const BUFFERS: u32 = 4;
/// Largest picture buffer mapped.
const MAX_BUFFER: usize = 64 << 20;

// From <linux/videodev2.h>, as 64-bit systems lay it out.
const CAPTURE: u32 = 1; // V4L2_BUF_TYPE_VIDEO_CAPTURE
const MEMORY_MMAP: u32 = 1;
const FIELD_NONE: u32 = 1;
const CAP_VIDEO_CAPTURE: u32 = 0x1;
const CAP_IO_MC: u32 = 0x2000_0000;
const CAP_STREAMING: u32 = 0x0400_0000;
const CAP_DEVICE_CAPS: u32 = 0x8000_0000;
const CAP_TIMEPERFRAME: u32 = 0x1000;
const BUF_FLAG_ERROR: u32 = 0x40;
const DISCRETE: u32 = 1;

#[repr(C)]
struct Capability {
    driver: [u8; 16],
    card: [u8; 32],
    bus_info: [u8; 32],
    version: u32,
    capabilities: u32,
    device_caps: u32,
    reserved: [u32; 3],
}

#[repr(C)]
struct FmtDesc {
    index: u32,
    kind: u32,
    flags: u32,
    description: [u8; 32],
    code: u32,
    mbus_code: u32,
    reserved: [u32; 3],
}

/// `v4l2_format` with its `v4l2_pix_format`.
#[repr(C, align(8))]
struct PixFormat {
    kind: u32,
    pad: u32,
    width: u32,
    height: u32,
    code: u32,
    field: u32,
    stride: u32,
    size: u32,
    rest: [u32; 44],
}

#[repr(C)]
struct RequestBuffers {
    count: u32,
    kind: u32,
    memory: u32,
    capabilities: u32,
    flags: u8,
    reserved: [u8; 3],
}

#[repr(C)]
struct Buffer {
    index: u32,
    kind: u32,
    used: u32,
    flags: u32,
    field: u32,
    timestamp: [i64; 2],
    timecode: [u32; 4],
    sequence: u32,
    memory: u32,
    /// The union `m`: for mapped buffers its low half is the offset.
    offset: u32,
    offset_high: u32,
    length: u32,
    reserved: [u32; 2],
}

#[repr(C)]
struct StreamParm {
    kind: u32,
    capability: u32,
    mode: u32,
    seconds: u32,
    pictures: u32,
    rest: [u32; 46],
}

#[repr(C)]
struct FrameSizes {
    index: u32,
    code: u32,
    kind: u32,
    /// Discrete: width, height. Else: least, most and step of each.
    size: [u32; 6],
    reserved: [u32; 2],
}

#[repr(C)]
struct FrameIntervals {
    index: u32,
    code: u32,
    width: u32,
    height: u32,
    kind: u32,
    /// Seconds as a fraction: the one, or the shortest.
    interval: [u32; 6],
    reserved: [u32; 2],
}

/// The request number `_IOC(dir, 'V', nr, size)`: 1 writes, 2 reads.
const fn request(dir: u32, nr: u32, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((b'V' as u32) << 8) | nr
}
const QUERYCAP: u32 = request(2, 0, size_of::<Capability>());
const ENUM_FMT: u32 = request(3, 2, size_of::<FmtDesc>());
const S_FMT: u32 = request(3, 5, size_of::<PixFormat>());
const REQBUFS: u32 = request(3, 8, size_of::<RequestBuffers>());
const QUERYBUF: u32 = request(3, 9, size_of::<Buffer>());
const QBUF: u32 = request(3, 15, size_of::<Buffer>());
const DQBUF: u32 = request(3, 17, size_of::<Buffer>());
const STREAMON: u32 = request(1, 18, size_of::<u32>());
const STREAMOFF: u32 = request(1, 19, size_of::<u32>());
const G_PARM: u32 = request(3, 21, size_of::<StreamParm>());
const S_PARM: u32 = request(3, 22, size_of::<StreamParm>());
const ENUM_FRAMESIZES: u32 = request(3, 74, size_of::<FrameSizes>());
const ENUM_FRAMEINTERVALS: u32 = request(3, 75, size_of::<FrameIntervals>());

// As the kernel's own headers give them (x86-64; the same on aarch64).
const _: () = {
    assert!(QUERYCAP == 0x8068_5600 && ENUM_FMT == 0xc040_5602);
    assert!(S_FMT == 0xc0d0_5605 && REQBUFS == 0xc014_5608);
    assert!(QUERYBUF == 0xc058_5609 && QBUF == 0xc058_560f && DQBUF == 0xc058_5611);
    assert!(STREAMON == 0x4004_5612 && STREAMOFF == 0x4004_5613);
    assert!(S_PARM == 0xc0cc_5616);
    assert!(ENUM_FRAMESIZES == 0xc02c_564a && ENUM_FRAMEINTERVALS == 0xc034_564b);
    assert!(std::mem::offset_of!(PixFormat, width) == 8);
    assert!(std::mem::offset_of!(Buffer, memory) == 60);
    assert!(std::mem::offset_of!(Buffer, offset) == 64);
    assert!(std::mem::offset_of!(Buffer, length) == 72);
    assert!(std::mem::offset_of!(StreamParm, capability) == 4);
};

/// The structures above: plain numbers, for which all zeros is a value and
/// so is anything the kernel writes.
///
/// # Safety
/// Only for `repr(C)` structures of integers and arrays of them.
unsafe trait Plain: Sized {
    fn zeroed() -> Self {
        // SAFETY: integers only, as the implementer promises.
        unsafe { std::mem::zeroed() }
    }
}
// SAFETY: each is a `repr(C)` structure of integers and arrays of them.
unsafe impl Plain for Capability {}
// SAFETY: as above.
unsafe impl Plain for FmtDesc {}
// SAFETY: as above.
unsafe impl Plain for PixFormat {}
// SAFETY: as above.
unsafe impl Plain for RequestBuffers {}
// SAFETY: as above.
unsafe impl Plain for Buffer {}
// SAFETY: as above.
unsafe impl Plain for StreamParm {}
// SAFETY: as above.
unsafe impl Plain for FrameSizes {}
// SAFETY: as above.
unsafe impl Plain for FrameIntervals {}
// SAFETY: an integer (STREAMON and STREAMOFF).
unsafe impl Plain for u32 {}

/// Asks the driver; again if a signal came in between.
fn ask_driver<T: Plain>(f: &File, request: u32, arg: &mut T) -> std::io::Result<()> {
    // The size the request number carries is what the kernel copies.
    assert_eq!(((request >> 16) & 0x3fff) as usize, size_of::<T>());
    loop {
        // SAFETY: an open file; `arg` is a valid structure of the size the
        // request names (checked above), and any bytes the kernel writes
        // to it are a value of it (`Plain`).
        let r = unsafe { libc::ioctl(f.as_raw_fd(), request as _, arg as *mut T) };
        if r != -1 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINTR) {
            return Err(e);
        }
    }
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// The device files of cameras and the like, in the kernel's order.
fn nodes() -> Vec<PathBuf> {
    let mut found: Vec<u32> = std::fs::read_dir(CLASS)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_prefix("video")?.parse().ok())
        .collect();
    found.sort_unstable();
    found.truncate(MAX_LISTED as usize);
    found
        .into_iter()
        .map(|n| PathBuf::from(format!("/dev/video{n}")))
        .collect()
}

fn open(node: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(node)
}

/// A camera's file, open, with what it says of itself.
struct Found {
    file: File,
    device: Device,
    modes: Vec<Mode>,
}

/// The camera at `node`, if it is one that can be read here.
fn camera(node: &Path) -> Option<Found> {
    let file = open(node).ok()?;
    let mut cap = Capability::zeroed();
    ask_driver(&file, QUERYCAP, &mut cap).ok()?;
    let caps = if cap.capabilities & CAP_DEVICE_CAPS != 0 {
        cap.device_caps
    } else {
        cap.capabilities
    };
    let wanted = CAP_VIDEO_CAPTURE | CAP_STREAMING;
    if caps & wanted != wanted || caps & CAP_IO_MC != 0 {
        return None;
    }
    let modes = modes(&file);
    pixels::pick(&modes)?;
    let name = pixels::name(&text(&cap.card));
    // Where it is plugged in and which of that device's it is: the file's
    // number changes from one start to the next.
    let index = std::fs::read_to_string(Path::new(CLASS).join(node.file_name()?).join("index"))
        .unwrap_or_default();
    let clean = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>();
    let id = format!("{}/{}/{name}", clean(&text(&cap.bus_info)), clean(&index));
    Some(Found {
        file,
        device: Device { id, name },
        modes,
    })
}

fn modes(f: &File) -> Vec<Mode> {
    let mut out = Vec::new();
    for index in 0..MAX_LISTED {
        let mut desc = FmtDesc {
            index,
            kind: CAPTURE,
            ..FmtDesc::zeroed()
        };
        if ask_driver(f, ENUM_FMT, &mut desc).is_err() {
            break;
        }
        if Format::from_code(desc.code).is_none() {
            continue;
        }
        for index in 0..MAX_LISTED {
            let mut s = FrameSizes {
                index,
                code: desc.code,
                ..FrameSizes::zeroed()
            };
            if ask_driver(f, ENUM_FRAMESIZES, &mut s).is_err() {
                // No list of sizes: the driver changes what it is asked
                // for to what it can.
                if index == 0 {
                    out.push(Mode {
                        code: desc.code,
                        width: 1280,
                        height: 720,
                        fps: 0,
                    });
                }
                break;
            }
            let (width, height) = if s.kind == DISCRETE {
                (s.size[0], s.size[1])
            } else {
                let [w0, w1, _, h0, h1, _] = s.size;
                (1280.min(w1).max(w0), 720.min(h1).max(h0))
            };
            out.push(Mode {
                code: desc.code,
                width,
                height,
                fps: fps(f, desc.code, width, height),
            });
            if s.kind != DISCRETE {
                break;
            }
        }
    }
    out
}

/// The most pictures per second of a mode (0: not said).
fn fps(f: &File, code: u32, width: u32, height: u32) -> u32 {
    let mut best = 0;
    for index in 0..MAX_LISTED {
        let mut i = FrameIntervals {
            index,
            code,
            width,
            height,
            ..FrameIntervals::zeroed()
        };
        if ask_driver(f, ENUM_FRAMEINTERVALS, &mut i).is_err() {
            break;
        }
        best = best.max(i.interval[1].checked_div(i.interval[0]).unwrap_or(0));
        if i.kind != DISCRETE {
            break;
        }
    }
    best
}

fn all() -> Vec<Found> {
    let mut found: Vec<Found> = nodes().iter().filter_map(|n| camera(n)).collect();
    // Two of the same name are told apart.
    for i in 1..found.len() {
        let name = found[i].device.name.clone();
        let same = |f: &&Found| f.device.id.ends_with(&format!("/{name}"));
        let before = found[..i].iter().filter(same).count();
        if before > 0 {
            found[i].device.name = format!("{name} ({})", before + 1);
        }
    }
    found
}

pub fn devices() -> Vec<Device> {
    all().into_iter().map(|f| f.device).collect()
}

/// Linux asks nobody: the user at the screen may use the cameras, unless
/// the system is set up otherwise.
pub fn access() -> Access {
    let nodes = nodes();
    let may = |n: &PathBuf| {
        let Ok(path) = std::ffi::CString::new(n.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: a path ending in a zero byte, only read.
        unsafe { libc::access(path.as_ptr(), libc::R_OK | libc::W_OK) == 0 }
    };
    if nodes.is_empty() || nodes.iter().any(may) {
        Access::Allowed
    } else {
        Access::Denied
    }
}

/// A picture buffer shared with the kernel; unmapped when dropped.
struct Mapped {
    at: *mut c_void,
    len: usize,
}
// SAFETY: a mapping belongs to the process, not to a thread, and only its
// owner reads it.
unsafe impl Send for Mapped {}

impl Mapped {
    fn new(fd: RawFd, len: usize, offset: u32) -> Result<Mapped, String> {
        if len == 0 || len > MAX_BUFFER {
            return Err("the camera's pictures are too large".into());
        }
        // SAFETY: a new shared mapping where the system chooses, of a
        // buffer the driver just described; checked below.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                offset.into(),
            )
        };
        if at == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(Mapped { at, len })
    }

    /// The first `used` bytes, copied: the kernel's memory is not read
    /// twice, and is not ours to keep.
    fn copy(&self, used: usize) -> Vec<u8> {
        let used = used.min(self.len);
        let mut out = Vec::<u8>::with_capacity(used);
        // SAFETY: `used` bytes lie within the mapping (kept until drop) and
        // within the new vector's room; the two do not overlap. The buffer
        // was handed back by the driver, so nothing writes to it now, and
        // the bytes are only copied, by address.
        unsafe {
            std::ptr::copy_nonoverlapping(self.at.cast::<u8>(), out.as_mut_ptr(), used);
            out.set_len(used);
        }
        out
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: mapped in `new` with this length, unmapped once.
        unsafe { libc::munmap(self.at, self.len) };
    }
}

/// A camera delivering pictures, on the thread that reads them.
struct Stream {
    // Unmapped before the file closes.
    buffers: Vec<Mapped>,
    file: File,
    format: Format,
    width: u32,
    height: u32,
    stride: u32,
}

fn buffer(index: u32) -> Buffer {
    Buffer {
        index,
        kind: CAPTURE,
        memory: MEMORY_MMAP,
        ..Buffer::zeroed()
    }
}

impl Stream {
    fn start(found: Found) -> Result<Stream, String> {
        let name = found.device.name;
        let file = found.file;
        let failed = |e: std::io::Error| match e.raw_os_error() {
            Some(libc::EBUSY) => format!("{name} is in use by another program"),
            _ => format!("{name}: {e}"),
        };
        let mode = pixels::pick(&found.modes).ok_or("no picture mode")?;
        let mut fmt = PixFormat {
            kind: CAPTURE,
            width: mode.width,
            height: mode.height,
            code: mode.code,
            field: FIELD_NONE,
            ..PixFormat::zeroed()
        };
        ask_driver(&file, S_FMT, &mut fmt).map_err(failed)?;
        // The driver may have changed any of it.
        let format = Format::from_code(fmt.code)
            .filter(|_| (1..=MAX_SIDE).contains(&fmt.width) && (1..=MAX_SIDE).contains(&fmt.height))
            .ok_or_else(|| format!("{name} gives no picture that can be read here"))?;
        // As fast as it goes; a camera without the setting is left as is.
        let mut parm = StreamParm {
            kind: CAPTURE,
            ..StreamParm::zeroed()
        };
        if mode.fps > 0
            && ask_driver(&file, G_PARM, &mut parm).is_ok()
            && parm.capability & CAP_TIMEPERFRAME != 0
        {
            (parm.seconds, parm.pictures) = (1, mode.fps.min(30));
            let _ = ask_driver(&file, S_PARM, &mut parm);
        }
        let mut req = RequestBuffers {
            count: BUFFERS,
            kind: CAPTURE,
            memory: MEMORY_MMAP,
            ..RequestBuffers::zeroed()
        };
        ask_driver(&file, REQBUFS, &mut req).map_err(failed)?;
        let mut buffers = Vec::new();
        for i in 0..req.count.min(MAX_LISTED) {
            let mut b = buffer(i);
            ask_driver(&file, QUERYBUF, &mut b).map_err(failed)?;
            buffers.push(Mapped::new(file.as_raw_fd(), b.length as usize, b.offset)?);
            ask_driver(&file, QBUF, &mut buffer(i)).map_err(failed)?;
        }
        if buffers.is_empty() {
            return Err(format!("{name} gives no room for pictures"));
        }
        ask_driver(&file, STREAMON, &mut { CAPTURE }).map_err(failed)?;
        Ok(Stream {
            buffers,
            file,
            format,
            width: fmt.width,
            height: fmt.height,
            stride: fmt.stride,
        })
    }

    /// The next picture; None when there is none yet or it is broken. An
    /// error: the camera is gone.
    fn next(&self) -> std::io::Result<Option<Frame>> {
        let mut p = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd; waits at most 200 ms.
        let n = unsafe { libc::poll(&mut p, 1, 200) };
        if n <= 0 {
            return Ok(None);
        }
        let mut b = buffer(0);
        if let Err(e) = ask_driver(&self.file, DQBUF, &mut b) {
            return match e.raw_os_error() {
                Some(libc::ENODEV) => Err(e),
                // Nothing there after all, or a picture lost on the way.
                _ => {
                    std::thread::sleep(Duration::from_millis(20));
                    Ok(None)
                }
            };
        }
        let data = self
            .buffers
            .get(b.index as usize)
            .filter(|_| b.flags & BUF_FLAG_ERROR == 0)
            .map(|m| m.copy(b.used as usize));
        // The kernel may fill it again.
        ask_driver(&self.file, QBUF, &mut buffer(b.index))?;
        Ok(data
            .and_then(|d| pixels::luma(self.format, self.width, self.height, self.stride, &d))
            .map(|(width, height, luma)| Frame {
                width,
                height,
                luma,
                seq: 0,
            }))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = ask_driver(&self.file, STREAMOFF, &mut { CAPTURE });
    }
}

/// A running camera; stopped, and its thread ended, when dropped.
pub struct Session {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Session {
    pub fn start(id: Option<&str>, latest: Arc<Latest>) -> Result<(Session, String), String> {
        let mut all = all();
        if all.is_empty() {
            return Err(match access() {
                Access::Denied => "this user may not use the camera (group “video”)".into(),
                _ => "no camera found".into(),
            });
        }
        let i = id
            .and_then(|id| all.iter().position(|f| f.device.id == id))
            .unwrap_or(0);
        let found = all.swap_remove(i);
        // The others are closed before this one starts.
        drop(all);
        let name = found.device.name.clone();
        let stream = Stream::start(found)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new()
            .name("camera".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    let frame = match stream.next() {
                        Ok(Some(f)) => f,
                        Ok(None) => continue,
                        Err(e) => {
                            eprintln!("gallium-signer: the camera stopped: {e}");
                            break;
                        }
                    };
                    let seq = latest.seq.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Ok(mut slot) = latest.frame.lock() {
                        *slot = Some(Frame { seq, ..frame });
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        let session = Session {
            stop,
            thread: Some(thread),
        };
        Ok((session, name))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
