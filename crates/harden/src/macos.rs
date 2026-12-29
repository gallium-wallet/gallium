//! macOS: Seatbelt profiles for the signer and for `gallium-bluetooth`,
//! `PT_DENY_ATTACH`, and the
//! code signature's flags (hardened runtime) for the self-check.

use std::ffi::{CStr, CString, c_char, c_int, c_void};

use crate::{Check, State, was_applied};

/// Everything a GUI process needs stays allowed; the network and starting
/// other programs do not. The window server is reached over Mach ports,
/// not sockets, so `deny network*` leaves the window alone. Having macOS
/// open a program is denied like starting one ([`OPENING`]).
const SIGNER_PROFILE: &str = "\
(version 1)
(allow default)
(deny network*)
(deny process-exec*)
(deny process-fork)
(deny lsopen)
(deny mach-lookup (global-name \"com.apple.runningboard\"))
(deny appleevent-send)
";

/// The ways to have a program opened outside the sandbox, by operation and
/// Mach service: LaunchServices, which itself checks `lsopen` in the
/// process that asks, so that RunningBoard, which does the launching, must
/// be out of reach too; and asking another program (Finder, Terminal) with
/// an Apple Event.
const OPENING: [(&CStr, Option<&CStr>); 3] = [
    (c"lsopen", None),
    (c"mach-lookup", Some(c"com.apple.runningboard")),
    (c"appleevent-send", None),
];

/// `gallium-bluetooth`: everything is denied but what CoreBluetooth needs
/// (its daemon, and the one that asks the user) and what every process does
/// (`system.sb`). No files of the user's, no network, no programs: not
/// through RunningBoard either, which `system.sb` allows and which opens an
/// application for whoever asks.
const BLUETOOTH_PROFILE: &str = r#"
(version 1)
(deny default)
(import "system.sb")
(allow user-preference-read (preference-domain "com.apple.Bluetooth"))
(allow file-read* (literal "/Library/Preferences/com.apple.Bluetooth.plist"))
(allow mach-lookup (global-name
  "com.apple.bluetoothd"
  "com.apple.server.bluetooth.le.att.xpc"
  "com.apple.tccd"
  "com.apple.tccd.system"))
(deny network*)
(deny process-exec*)
(deny process-fork)
(deny lsopen)
(deny mach-lookup (global-name "com.apple.runningboard"))
(deny appleevent-send)
"#;

/// What it needs besides to show a window: the window server, the graphics
/// hardware, and to be an application at all.
const WINDOW_RULES: &str = r#"
(system-graphics)
(allow mach-lookup (global-name
  "com.apple.windowserver.active"
  "com.apple.windowmanager.server"
  "com.apple.coreservices.launchservicesd"))
"#;

unsafe extern "C" {
    // libsystem_sandbox (part of libSystem). Deprecated as API, still what
    // browsers use to sandbox their own processes.
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
    // Whether a process's sandbox denies an operation (nonzero: it does);
    // a string follows for a filter by name.
    fn sandbox_check(pid: libc::pid_t, operation: *const c_char, filter: c_int, ...) -> c_int;
    // libsystem_kernel: the code-signing status of a process.
    fn csops(pid: libc::pid_t, ops: u32, useraddr: *mut c_void, usersize: usize) -> c_int;
}

/// Applies `SIGNER_PROFILE` to this process (and anything it would start),
/// with the one loopback port of [`crate::allow_loopback_port`] if set
/// (the last matching rule wins, so it goes after the deny).
pub fn sandbox() -> Result<(), String> {
    let mut text = SIGNER_PROFILE.to_string();
    if let Some(port) = crate::loopback_port() {
        text += &format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n");
    }
    apply(text)
}

/// Applies [`BLUETOOTH_PROFILE`] to this process, for one with a `window`
/// [`WINDOW_RULES`] too.
pub fn bluetooth_sandbox(window: bool) -> Result<(), String> {
    if !window {
        return apply(BLUETOOTH_PROFILE.into());
    }
    let own = own_files()?;
    apply(format!(
        "{BLUETOOTH_PROFILE}{WINDOW_RULES}(allow file-read* (subpath \"{own}\"))\n"
    ))
}

/// The app bundle this program is in, else the program itself, as text for
/// a profile: AppKit reads its own.
fn own_files() -> Result<String, String> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| e.to_string())?;
    let own = exe
        .ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app"))
        .unwrap_or(&exe);
    let own = own.to_str().ok_or("the program's path is not text")?;
    quoted(own)
}

/// `path` for between quotes in a profile, where it could not end them.
fn quoted(path: &str) -> Result<String, String> {
    if path.chars().any(char::is_control) {
        return Err("the program's path has control characters".into());
    }
    Ok(path.replace('\\', "\\\\").replace('"', "\\\""))
}

const SANDBOX_FILTER_NONE: c_int = 0;
const SANDBOX_FILTER_GLOBAL_NAME: c_int = 2;
/// Asking is not to be logged as an attempt.
const SANDBOX_CHECK_NO_REPORT: c_int = 0x4000_0000;

/// Whether this process's sandbox denies every way of [`OPENING`] programs,
/// as macOS answers it (nothing is opened to find out).
pub fn opening_denied() -> bool {
    OPENING.iter().all(|(operation, service)| {
        // SAFETY: NUL-terminated strings that outlive the call; the name
        // filter takes one string, no filter takes none.
        let denied = unsafe {
            match service {
                None => sandbox_check(
                    libc::getpid(),
                    operation.as_ptr(),
                    SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT,
                ),
                Some(name) => sandbox_check(
                    libc::getpid(),
                    operation.as_ptr(),
                    SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT,
                    name.as_ptr(),
                ),
            }
        };
        denied != 0
    })
}

fn apply(profile: String) -> Result<(), String> {
    let profile = CString::new(profile).map_err(|e| e.to_string())?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: `profile` is NUL-terminated and outlives the call; flags 0
    // means it is profile source; `err` is a valid out-pointer.
    let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut err) };
    if rc == 0 {
        return Ok(());
    }
    let why = if err.is_null() {
        format!("sandbox_init returned {rc}")
    } else {
        // SAFETY: on failure `err` is a NUL-terminated string from the
        // sandbox library, freed right after copying it.
        let s = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { sandbox_free_error(err) };
        s
    };
    Err(why)
}

/// Debuggers can no longer attach with ptrace (an attached one makes this
/// fail and the process exit).
pub fn deny_attach() -> Result<(), String> {
    // SAFETY: PT_DENY_ATTACH takes no address or data.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

const CS_OPS_STATUS: u32 = 0;
const CS_VALID: u32 = 0x1;
const CS_ADHOC: u32 = 0x2;
const CS_GET_TASK_ALLOW: u32 = 0x4;
const CS_RUNTIME: u32 = 0x1_0000;
const CS_DEBUGGED: u32 = 0x1000_0000;

fn code_signing_flags() -> Option<u32> {
    let mut flags: u32 = 0;
    // SAFETY: `flags` is a writable u32 and its size is passed along.
    let rc = unsafe {
        csops(
            libc::getpid(),
            CS_OPS_STATUS,
            (&mut flags as *mut u32).cast(),
            std::mem::size_of::<u32>(),
        )
    };
    (rc == 0).then_some(flags)
}

const CS_OPS_TEAMID: u32 = 14;

/// The signing team, if any (none: ad hoc). The kernel does not keep the
/// ad hoc flag in the process's status, so the team id tells them apart.
fn team_id() -> Option<String> {
    // A blob: 4-byte type, 4-byte big-endian length (header included),
    // then the NUL-terminated id.
    let mut buf = [0u8; 128];
    // SAFETY: `buf` is writable for its whole length, which is passed.
    let rc = unsafe {
        csops(
            libc::getpid(),
            CS_OPS_TEAMID,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if rc != 0 {
        return None;
    }
    let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let id = buf.get(8..len.min(buf.len()))?;
    let id = id.split(|b| *b == 0).next()?;
    let id = std::str::from_utf8(id).ok()?;
    (!id.is_empty()).then(|| id.to_string())
}

pub fn debug_check(name: &'static str) -> Check {
    let Some(f) = code_signing_flags() else {
        return Check::new(name, State::Off, "Could not read the code signature.");
    };
    let signed = match team_id() {
        Some(team) if f & CS_ADHOC == 0 => format!("Developer ID, team {team}"),
        _ => "signed for this Mac only".to_string(),
    };
    let attach = match was_applied("deny-attach") {
        Some(Ok(())) => "; debuggers refused",
        _ => "",
    };
    if f & CS_VALID == 0 {
        Check::new(name, State::Off, "The code signature is not valid.")
    } else if f & CS_DEBUGGED != 0 {
        Check::new(name, State::Off, "A debugger has been attached.")
    } else if f & CS_RUNTIME != 0 && f & CS_GET_TASK_ALLOW == 0 {
        Check::new(
            name,
            State::On,
            format!(
                "Hardened runtime ({signed}){attach}: other programs cannot read or change this process's memory or inject code."
            ),
        )
    } else if f & CS_GET_TASK_ALLOW != 0 {
        Check::new(
            name,
            State::Off,
            format!("Debuggable build ({signed}): other programs may read its memory."),
        )
    } else {
        Check::new(
            name,
            State::Partial,
            format!(
                "No hardened runtime ({signed}){attach}: tools with debugging rights may read its memory."
            ),
        )
    }
}
