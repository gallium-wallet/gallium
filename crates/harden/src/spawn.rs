//! Starting the signer as a process of its own standing.
//!
//! On macOS a child process normally counts as part of the app that
//! started it: privacy prompts (camera) are asked, and checked against the
//! entitlements of, that app. The signer is started with responsibility
//! disclaimed instead, so it is not counted as part of the main app (the
//! one with the network). macOS still files camera permission under the
//! outermost bundle (Gallium.app), which therefore carries the camera
//! entitlement too; only the signer opens the camera. Elsewhere it is an
//! ordinary child process.
//!
//! Either way the child gets two pipes (its stdin and stdout) and our
//! stderr, and nothing else of ours.

use std::fs::File;
use std::io;
use std::path::Path;

/// A started child process, killed when dropped if still running.
#[derive(Debug)]
pub struct Process {
    inner: Inner,
}

#[derive(Debug)]
enum Inner {
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Std(std::process::Child),
    #[cfg(target_os = "macos")]
    Raw { pid: libc::pid_t, done: bool },
}

/// The parent's ends of the child's stdin and stdout.
#[derive(Debug)]
pub struct Pipes {
    pub stdin: File,
    pub stdout: File,
}

impl Process {
    /// Starts `exe` with `args`, as a process responsible for itself
    /// (see the module docs).
    pub fn spawn_own(exe: &Path, args: &[&str]) -> io::Result<(Process, Pipes)> {
        #[cfg(target_os = "macos")]
        {
            macos::spawn(exe, args)
        }
        #[cfg(not(target_os = "macos"))]
        {
            use std::process::{Command, Stdio};
            let mut child = Command::new(exe)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()?;
            let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
                let _ = child.kill();
                return Err(io::Error::other("no pipes to the child"));
            };
            let pipes = Pipes {
                stdin: owned_file(stdin.into()),
                stdout: owned_file(stdout.into()),
            };
            Ok((
                Process {
                    inner: Inner::Std(child),
                },
                pipes,
            ))
        }
    }

    pub fn id(&self) -> u32 {
        match &self.inner {
            Inner::Std(c) => c.id(),
            #[cfg(target_os = "macos")]
            Inner::Raw { pid, .. } => *pid as u32,
        }
    }

    /// Whether it has exited (reaping it if so).
    pub fn exited(&mut self) -> bool {
        match &mut self.inner {
            Inner::Std(c) => !matches!(c.try_wait(), Ok(None)),
            #[cfg(target_os = "macos")]
            Inner::Raw { pid, done } => {
                if !*done {
                    let mut status = 0;
                    // SAFETY: waitpid on our own child, WNOHANG: never blocks.
                    let r = unsafe { libc::waitpid(*pid, &mut status, libc::WNOHANG) };
                    // ECHILD: no such child any more. Any other error says
                    // nothing about it.
                    *done = r == *pid
                        || (r < 0
                            && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD));
                }
                *done
            }
        }
    }

    /// Kills it and waits for it to end.
    pub fn kill(&mut self) {
        match &mut self.inner {
            Inner::Std(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            #[cfg(target_os = "macos")]
            Inner::Raw { pid, done } => {
                if !*done {
                    let mut status = 0;
                    // SAFETY: signals and reaps our own child, still unreaped
                    // (so the pid cannot have been reused).
                    unsafe {
                        libc::kill(*pid, libc::SIGKILL);
                        libc::waitpid(*pid, &mut status, 0);
                    }
                    *done = true;
                }
            }
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn owned_file(fd: std::os::fd::OwnedFd) -> File {
    File::from(fd)
}

#[cfg(windows)]
fn owned_file(h: std::os::windows::io::OwnedHandle) -> File {
    File::from(h)
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::fs::File;
    use std::io;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{Inner, Pipes, Process};

    unsafe extern "C" {
        fn _NSGetEnviron() -> *mut *const *const c_char;
        fn posix_spawn_file_actions_addinherit_np(
            actions: *mut libc::posix_spawn_file_actions_t,
            fd: c_int,
        ) -> c_int;
    }

    /// `POSIX_SPAWN_CLOEXEC_DEFAULT`: only the descriptors named in the file
    /// actions reach the child.
    const CLOEXEC_DEFAULT: libc::c_short = 0x4000;

    type Disclaim = unsafe extern "C" fn(*mut libc::posix_spawnattr_t, c_int) -> c_int;

    /// `responsibility_spawnattrs_setdisclaim` (libquarantine, part of
    /// libSystem): looked up at run time, as it is not in the SDK headers.
    fn disclaim() -> Option<Disclaim> {
        // SAFETY: dlsym with RTLD_DEFAULT only looks the name up; the
        // function has this signature since macOS 10.14.
        unsafe {
            let p = libc::dlsym(
                libc::RTLD_DEFAULT,
                c"responsibility_spawnattrs_setdisclaim".as_ptr(),
            );
            (!p.is_null()).then(|| std::mem::transmute::<*mut c_void, Disclaim>(p))
        }
    }

    fn check(rc: c_int) -> io::Result<()> {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(rc))
        }
    }

    fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as c_int; 2];
        // SAFETY: `fds` has room for the two descriptors pipe() writes.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both were just opened by pipe() and are owned by nobody
        // else.
        let ends = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // Close-on-exec: other children must not inherit them.
        for fd in fds {
            // SAFETY: a descriptor open in `ends`; F_SETFD takes an int.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(ends)
    }

    pub fn spawn(exe: &Path, args: &[&str]) -> io::Result<(Process, Pipes)> {
        use std::os::fd::AsRawFd;
        let path = CString::new(exe.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("NUL in the program path"))?;
        let mut argv_owned = vec![path.clone()];
        for a in args {
            argv_owned.push(CString::new(*a).map_err(|_| io::Error::other("NUL in an argument"))?);
        }
        let mut argv: Vec<*mut c_char> = argv_owned
            .iter()
            .map(|a| a.as_ptr() as *mut c_char)
            .collect();
        argv.push(std::ptr::null_mut());

        let (in_read, in_write) = pipe()?;
        let (out_read, out_write) = pipe()?;
        let mut pid: libc::pid_t = 0;
        // SAFETY: the attribute and file-action objects are initialized
        // before use and destroyed after; every pointer passed (path, argv,
        // environment) stays valid for the posix_spawn call.
        unsafe {
            let mut actions: libc::posix_spawn_file_actions_t = std::ptr::null_mut();
            let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
            check(libc::posix_spawn_file_actions_init(&mut actions))?;
            if let Err(e) = check(libc::posix_spawnattr_init(&mut attr)) {
                libc::posix_spawn_file_actions_destroy(&mut actions);
                return Err(e);
            }
            let r = (|| {
                check(libc::posix_spawn_file_actions_adddup2(
                    &mut actions,
                    in_read.as_raw_fd(),
                    0,
                ))?;
                check(libc::posix_spawn_file_actions_adddup2(
                    &mut actions,
                    out_write.as_raw_fd(),
                    1,
                ))?;
                check(posix_spawn_file_actions_addinherit_np(&mut actions, 2))?;
                check(libc::posix_spawnattr_setflags(&mut attr, CLOEXEC_DEFAULT))?;
                if let Some(f) = disclaim() {
                    check(f(&mut attr, 1))?;
                }
                check(libc::posix_spawn(
                    &mut pid,
                    path.as_ptr(),
                    &actions,
                    &attr,
                    argv.as_mut_ptr(),
                    *_NSGetEnviron() as *const *mut c_char,
                ))
            })();
            libc::posix_spawnattr_destroy(&mut attr);
            libc::posix_spawn_file_actions_destroy(&mut actions);
            r?;
        }
        // The child's ends close here; ours stay.
        drop((in_read, out_write));
        Ok((
            Process {
                inner: Inner::Raw { pid, done: false },
            },
            Pipes {
                stdin: File::from(in_write),
                stdout: File::from(out_read),
            },
        ))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Whether this process still has the child `pid` (running or not yet
    /// reaped).
    fn is_child(pid: u32) -> bool {
        let mut status = 0;
        // SAFETY: WNOHANG: never blocks; `status` is a valid out-pointer.
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) >= 0 }
    }

    #[test]
    fn a_child_ends_with_its_input_or_when_dropped() {
        let cat = Path::new("/bin/cat");
        // Its input closed, it ends by itself and is reaped once.
        let (mut p, pipes) = Process::spawn_own(cat, &[]).unwrap();
        assert!(!p.exited());
        drop(pipes);
        let until = Instant::now() + Duration::from_secs(10);
        while !p.exited() {
            assert!(Instant::now() < until, "still running");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(p.exited() && !is_child(p.id()));
        p.kill();
        // Dropped while running: killed and reaped.
        let (mut p, _pipes) = Process::spawn_own(cat, &[]).unwrap();
        let pid = p.id();
        assert!(!p.exited() && is_child(pid));
        drop(p);
        assert!(!is_child(pid));
    }
}
