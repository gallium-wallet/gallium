//! macOS and Linux alike: core dumps, the account's home folder.

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use crate::{Check, State, was_applied};

/// No core files: a crash must not write keys in memory to disk.
pub fn no_core_dumps() -> Result<(), String> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `zero` is a valid rlimit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn core_dump_check() -> Check {
    const NAME: &str = "Crash dumps";
    let mut now = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: `now` is a valid, writable rlimit.
    let ok = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut now) } == 0;
    match (ok, now.rlim_cur, was_applied("no-core-dumps")) {
        (true, 0, _) => Check::new(NAME, State::On, "Off: a crash writes no memory to disk."),
        (_, _, Some(Err(e))) => Check::new(NAME, State::Off, format!("Could not turn off: {e}")),
        _ => Check::new(NAME, State::Off, "A crash may write memory to disk."),
    }
}

/// The home folder of the account this process runs as (`getpwuid_r`),
/// not `$HOME`.
pub fn account_home() -> Option<PathBuf> {
    let mut buf = vec![0u8; 4096];
    loop {
        // SAFETY: zeroed passwd is a valid out-parameter (null pointers).
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; `buf` is writable
        // for `buf.len()` bytes and outlives every use of `pwd`.
        let rc = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        // SAFETY: on success `pw_dir` points to a NUL-terminated string
        // inside `buf`.
        let dir = unsafe { CStr::from_ptr(pwd.pw_dir) };
        let dir = PathBuf::from(OsStr::from_bytes(dir.to_bytes()));
        return dir.is_absolute().then_some(dir);
    }
}
