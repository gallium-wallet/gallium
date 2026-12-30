//! macOS and Linux alike: core dumps, the account's home folder, typing
//! unseen on a terminal.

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

/// The terminal `fd` shows nothing typed until this is dropped.
pub struct Unseen {
    fd: std::os::fd::RawFd,
    before: libc::termios,
}

impl Unseen {
    pub fn new(fd: std::os::fd::RawFd) -> std::io::Result<Self> {
        // SAFETY: termios is plain integers, for which zero is a value.
        let mut before: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `before` is a valid, writable termios.
        if unsafe { libc::tcgetattr(fd, &mut before) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut now = before;
        now.c_lflag &= !libc::ECHO;
        // SAFETY: `now` is a valid termios that outlives the call.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &now) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd, before })
    }
}

impl std::fmt::Debug for Unseen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unseen")
            .field("fd", &self.fd)
            .finish_non_exhaustive()
    }
}

impl Drop for Unseen {
    fn drop(&mut self) {
        // SAFETY: `before` came from `tcgetattr` for the same terminal.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.before) };
    }
}

/// The home folder of the account this process runs as (`getpwuid_r`),
/// not `$HOME`. Asked once, before the lock-down: some systems ask a local
/// service for it, which the signer may not reach afterwards.
pub fn account_home() -> Option<PathBuf> {
    static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    if let Some(home) = HOME.get() {
        return Some(home.clone());
    }
    let home = ask_home()?;
    Some(HOME.get_or_init(|| home).clone())
}

fn ask_home() -> Option<PathBuf> {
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

/// The computer's name (`gethostname`), as the system gives it.
pub fn computer_name() -> Option<String> {
    // Longer than any system's limit (255), and a NUL after it.
    let mut buf = [0u8; 257];
    // SAFETY: `buf` is writable for the length given, one less than it has.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) } != 0 {
        return None;
    }
    let name = CStr::from_bytes_until_nul(&buf).ok()?;
    name.to_str().ok().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::*;

    #[test]
    fn typing_is_unseen_until_dropped() {
        let (mut a, mut b) = (-1, -1);
        let none = std::ptr::null_mut();
        // SAFETY: `a` and `b` are writable; the rest may be null.
        let r = unsafe { libc::openpty(&mut a, &mut b, none, none.cast(), none.cast()) };
        assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: openpty just opened both, nothing else owns them.
        let (_a, b) = unsafe { (OwnedFd::from_raw_fd(a), OwnedFd::from_raw_fd(b)) };
        let shown = || {
            // SAFETY: as in `Unseen::new`.
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: `t` is a valid, writable termios.
            assert_eq!(unsafe { libc::tcgetattr(b.as_raw_fd(), &mut t) }, 0);
            t.c_lflag & libc::ECHO != 0
        };
        assert!(shown());
        let unseen = Unseen::new(b.as_raw_fd()).unwrap();
        assert!(!shown());
        drop(unseen);
        assert!(shown());
        // Not a terminal: an error, so that the caller can say so.
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(Unseen::new(file.as_raw_fd()).is_err());
    }
}
