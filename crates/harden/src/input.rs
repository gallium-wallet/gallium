//! Input on macOS: secure keyboard entry, the programs that listen to the
//! keyboard and the mouse, and the end of a process that floods the system
//! with messages.

use std::ffi::{c_int, c_void};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::Listeners;
use crate::listen::{Flood, Program, named, shown, sorted};

/// `CGEventTapInformation` (CoreGraphics, `CGEventTypes.h`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Tap {
    id: u32,
    point: u32,
    options: u32,
    events: u64,
    process: libc::pid_t,
    only: libc::pid_t,
    enabled: bool,
    min_latency: f32,
    average_latency: f32,
    max_latency: f32,
}

/// `struct proc_bsdshortinfo` (`sys/proc_info.h`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ShortInfo {
    ids: [u32; 4],
    name: [u8; 16],
    rest: [u32; 8],
}

const PROC_PIDT_SHORTBSDINFO: c_int = 13;

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGGetEventTapList(max: u32, taps: *mut Tap, count: *mut u32) -> i32;
}

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn EnableSecureEventInput() -> i32;
    fn DisableSecureEventInput() -> i32;
}

/// See [`crate::secure_typing`].
pub fn secure_typing(on: bool) {
    // The system counts the calls: each "on" needs its "off".
    static ON: Mutex<bool> = Mutex::new(false);
    let mut now = ON.lock().unwrap_or_else(|e| e.into_inner());
    if *now == on {
        return;
    }
    // SAFETY: neither takes anything; called in turn, as they must be.
    let done = unsafe {
        if on {
            EnableSecureEventInput()
        } else {
            DisableSecureEventInput()
        }
    };
    if done == 0 {
        *now = on;
    }
}

/// See [`crate::listeners`].
pub fn listeners() -> Option<Listeners> {
    const MAX: usize = 256;
    let mut taps = [Tap::default(); MAX];
    let mut count = 0u32;
    // SAFETY: `taps` has room for the `MAX` entries allowed.
    if unsafe { CGGetEventTapList(MAX as u32, taps.as_mut_ptr(), &mut count) } != 0 {
        return None;
    }
    let me = std::process::id() as libc::pid_t;
    let found = taps[..(count as usize).min(MAX)]
        .iter()
        .filter(|t| t.process != me)
        .map(|t| (t.process, program(t.process), t.events));
    Some(sorted(found))
}

/// What a process is called: its app, or its file.
fn program(pid: libc::pid_t) -> Option<Program> {
    let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: writes at most the length passed into `path`.
    let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    if let Ok(n) = usize::try_from(n)
        && n > 0
        && let Some(p) = named(&String::from_utf8_lossy(&path[..n.min(path.len())]))
    {
        return Some(p);
    }
    // Without its path (another user's program): its short name.
    let mut info = ShortInfo::default();
    let size = size_of::<ShortInfo>() as c_int;
    // SAFETY: `info` has the layout and the size asked for.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDT_SHORTBSDINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            size,
        )
    };
    if n != size {
        return None;
    }
    let end = info.name.iter().position(|b| *b == 0).unwrap_or(16);
    let name = shown(&String::from_utf8_lossy(&info.name[..end]))?;
    Some(Program {
        name,
        system: false,
    })
}

/// The messages this process has sent.
fn sent() -> Option<i32> {
    // SAFETY: a plain struct of numbers, all zero is one of its values.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_taskinfo>() as c_int;
    // SAFETY: `info` has the layout and the size asked for.
    let n = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            size,
        )
    };
    (n == size).then_some(info.pti_messages_sent)
}

/// See [`crate::on_flood`].
pub fn on_flood(stop: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        let mut flood = Flood::default();
        let mut at = Instant::now();
        while let Some(n) = sent() {
            let after = at.elapsed().as_secs_f64();
            at = Instant::now();
            if flood.is(n, after) {
                return stop();
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asked_of_this_mac() {
        assert!(sent().is_some());
        assert!(listeners().is_some());
    }
}
