//! Starting Gallium's programs, for `gallium-launcher`, which starts them
//! all.
//!
//! On macOS a child process normally counts as part of the app that
//! started it: privacy prompts (camera) are asked, and checked against the
//! entitlements of, that app. Ours are started with responsibility
//! disclaimed instead, so none counts as part of another. macOS still files
//! camera permission under the outermost bundle (Gallium.app), which
//! therefore carries the camera entitlement too; only the signer opens the
//! camera. Elsewhere they are ordinary child processes.
//!
//! A new program gets its stdin and stdout and our stderr, and nothing else
//! of ours: on macOS and Windows only these are passed on, on Linux
//! everything else is closed as it starts ([`close_inherited`]).

use std::fs::File;
use std::io;
use std::path::Path;

#[cfg(unix)]
pub(crate) type Owned = std::os::fd::OwnedFd;
#[cfg(windows)]
pub(crate) type Owned = std::os::windows::io::OwnedHandle;

/// A started child process, killed when dropped if still running.
#[derive(Debug)]
pub struct Process {
    inner: Inner,
}

#[derive(Debug)]
enum Inner {
    #[cfg(all(unix, not(target_os = "macos")))]
    Std(std::process::Child),
    #[cfg(target_os = "macos")]
    Raw {
        pid: libc::pid_t,
        ended: Option<i32>,
    },
    #[cfg(windows)]
    Raw { pid: u32, handle: Owned },
}

/// The parent's ends of the child's stdin and stdout.
#[derive(Debug)]
pub struct Pipes {
    pub stdin: File,
    pub stdout: File,
}

/// What we were started with but for stdin, stdout and stderr is closed in
/// every program we start. To call first, before anything is opened.
pub fn close_inherited() {
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Ok(open) = std::fs::read_dir("/proc/self/fd") {
        let open: Vec<i32> = open
            .flatten()
            .filter_map(|f| f.file_name().to_str()?.parse().ok())
            .collect();
        for fd in open.into_iter().filter(|fd| *fd > 2) {
            // SAFETY: only sets a flag; fails on one closed meanwhile.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
}

impl Process {
    /// Starts `exe` with `args`, as a process responsible for itself (see
    /// the module docs), and two pipes to it.
    pub fn spawn_own(exe: &Path, args: &[&str]) -> io::Result<(Process, Pipes)> {
        let (in_read, in_write) = io::pipe()?;
        let (out_read, out_write) = io::pipe()?;
        let process = Process::start(exe, args, &in_read.into(), Some(&out_write.into()))?;
        // The child's ends close here; ours stay.
        Ok((
            process,
            Pipes {
                stdin: File::from(Owned::from(in_write)),
                stdout: File::from(Owned::from(out_read)),
            },
        ))
    }

    /// Starts `exe` with these as its stdin and stdout (none: ours).
    pub(crate) fn start(
        exe: &Path,
        args: &[&str],
        stdin: &Owned,
        stdout: Option<&Owned>,
    ) -> io::Result<Process> {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let mut c = std::process::Command::new(exe);
            c.args(args).stdin(stdin.try_clone()?);
            if let Some(o) = stdout {
                c.stdout(o.try_clone()?);
                // The desktop's leave to come to the front, given with the
                // click that started us: for the app.
                c.env_remove("XDG_ACTIVATION_TOKEN");
                c.env_remove("DESKTOP_STARTUP_ID");
            }
            Ok(Process {
                inner: Inner::Std(c.spawn()?),
            })
        }
        #[cfg(target_os = "macos")]
        {
            macos::start(exe, args, stdin, stdout)
        }
        #[cfg(windows)]
        {
            windows::start(exe, args, stdin, stdout)
        }
    }

    pub fn id(&self) -> u32 {
        match &self.inner {
            #[cfg(all(unix, not(target_os = "macos")))]
            Inner::Std(c) => c.id(),
            #[cfg(target_os = "macos")]
            Inner::Raw { pid, .. } => *pid as u32,
            #[cfg(windows)]
            Inner::Raw { pid, .. } => *pid,
        }
    }

    #[cfg(windows)]
    pub(crate) fn handle(&self) -> &Owned {
        let Inner::Raw { handle, .. } = &self.inner;
        handle
    }

    /// Whether it has exited (reaping it if so).
    pub fn exited(&mut self) -> bool {
        match &mut self.inner {
            #[cfg(all(unix, not(target_os = "macos")))]
            Inner::Std(c) => !matches!(c.try_wait(), Ok(None)),
            #[cfg(target_os = "macos")]
            Inner::Raw { pid, ended } => {
                macos::reap(*pid, ended, libc::WNOHANG);
                ended.is_some()
            }
            #[cfg(windows)]
            Inner::Raw { handle, .. } => windows::wait(handle, 0),
        }
    }

    /// Waits for it to end; its exit code, 1 if it has none (killed).
    pub fn wait(&mut self) -> i32 {
        match &mut self.inner {
            #[cfg(all(unix, not(target_os = "macos")))]
            Inner::Std(c) => c.wait().ok().and_then(|s| s.code()).unwrap_or(1),
            #[cfg(target_os = "macos")]
            Inner::Raw { pid, ended } => {
                macos::reap(*pid, ended, 0);
                ended.unwrap_or(1)
            }
            #[cfg(windows)]
            Inner::Raw { handle, .. } => {
                windows::wait(handle, u32::MAX);
                windows::exit_code(handle)
            }
        }
    }

    /// Kills it and waits for it to end.
    pub fn kill(&mut self) {
        if self.exited() {
            return;
        }
        match &mut self.inner {
            #[cfg(all(unix, not(target_os = "macos")))]
            Inner::Std(c) => {
                let _ = c.kill();
            }
            #[cfg(target_os = "macos")]
            // SAFETY: signals our own child, still unreaped (so the pid
            // cannot have been reused).
            Inner::Raw { pid, .. } => unsafe {
                libc::kill(*pid, libc::SIGKILL);
            },
            #[cfg(windows)]
            Inner::Raw { handle, .. } => windows::kill(handle),
        }
        self.wait();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{Inner, Process};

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

    /// Waits for `pid` as `how` says and notes in `ended` how it ended.
    pub fn reap(pid: libc::pid_t, ended: &mut Option<i32>, how: c_int) {
        while ended.is_none() {
            let mut status = 0;
            // SAFETY: waitpid on our own child, not reaped yet.
            let r = unsafe { libc::waitpid(pid, &mut status, how) };
            if r == pid {
                *ended = Some(if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    1
                });
            } else if r == 0 {
                return;
            } else if io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
                // No such child any more. Any other error says nothing
                // about it.
                *ended = Some(1);
            } else if how != 0 {
                return;
            }
        }
    }

    pub fn start(
        exe: &Path,
        args: &[&str],
        stdin: &OwnedFd,
        stdout: Option<&OwnedFd>,
    ) -> io::Result<Process> {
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
                    stdin.as_raw_fd(),
                    0,
                ))?;
                check(match stdout {
                    Some(o) => {
                        libc::posix_spawn_file_actions_adddup2(&mut actions, o.as_raw_fd(), 1)
                    }
                    None => posix_spawn_file_actions_addinherit_np(&mut actions, 1),
                })?;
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
        Ok(Process {
            inner: Inner::Raw { pid, ended: None },
        })
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::{OsStr, c_void};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
        STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    };

    use super::{Inner, Process};

    fn ok(yes: i32) -> io::Result<()> {
        if yes != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Whether it ends within `ms`.
    pub fn wait(process: &OwnedHandle, ms: u32) -> bool {
        // SAFETY: an open process handle.
        unsafe { WaitForSingleObject(process.as_raw_handle(), ms) == WAIT_OBJECT_0 }
    }

    pub fn exit_code(process: &OwnedHandle) -> i32 {
        let mut code = 1;
        // SAFETY: an open process handle and a valid out-pointer.
        unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) };
        code as i32
    }

    pub fn kill(process: &OwnedHandle) {
        // SAFETY: an open process handle of our own child.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
    }

    /// Our own stdout or stderr; null if there is none.
    fn ours(which: u32) -> HANDLE {
        // SAFETY: takes no pointers.
        let h = unsafe { GetStdHandle(which) };
        if h == INVALID_HANDLE_VALUE {
            null_mut()
        } else {
            h
        }
    }

    /// The command line. Our arguments are plain words; anything else is
    /// refused rather than quoted.
    pub(super) fn command_line(exe: &Path, args: &[&str]) -> io::Result<Vec<u16>> {
        let plain = |a: &&str| {
            !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if !args.iter().all(plain) || exe.as_os_str().encode_wide().any(|c| c == 0 || c == 34) {
            return Err(io::Error::other("an argument that is not a plain word"));
        }
        let mut line = vec![34];
        line.extend(exe.as_os_str().encode_wide());
        line.push(34);
        for a in args {
            line.extend(OsStr::new(" ").encode_wide());
            line.extend(OsStr::new(a).encode_wide());
        }
        line.push(0);
        Ok(line)
    }

    pub fn start(
        exe: &Path,
        args: &[&str],
        stdin: &OwnedHandle,
        stdout: Option<&OwnedHandle>,
    ) -> io::Result<Process> {
        let mut line = command_line(exe, args)?;
        let path: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
        let stdin = stdin.as_raw_handle();
        let stdout = stdout.map_or_else(|| ours(STD_OUTPUT_HANDLE), |o| o.as_raw_handle());
        let stderr = ours(STD_ERROR_HANDLE);
        // Each once: Windows refuses a list with one twice.
        let mut list: Vec<HANDLE> = Vec::new();
        for h in [stdin, stdout, stderr] {
            if !h.is_null() && !list.contains(&h) {
                list.push(h);
            }
        }
        let inherit = |flag: u32| {
            list.iter()
                // SAFETY: open handles of this process.
                .try_for_each(|h| {
                    ok(unsafe { SetHandleInformation(*h, HANDLE_FLAG_INHERIT, flag) })
                })
        };
        // SAFETY: the buffers (attribute list, handle list, command line,
        // path) outlive CreateProcessW; sizes are those of what is passed;
        // the new process's handles are ours to close.
        unsafe {
            let mut size = 0;
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
            let mut buffer = vec![0u64; size / 8 + 1];
            let attributes: LPPROC_THREAD_ATTRIBUTE_LIST = buffer.as_mut_ptr().cast();
            ok(InitializeProcThreadAttributeList(
                attributes, 1, 0, &mut size,
            ))?;
            let mut new: PROCESS_INFORMATION = std::mem::zeroed();
            let r = (|| {
                ok(UpdateProcThreadAttribute(
                    attributes,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    list.as_ptr().cast::<c_void>(),
                    size_of_val(&list[..]),
                    null_mut(),
                    null(),
                ))?;
                let mut info: STARTUPINFOEXW = std::mem::zeroed();
                info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
                info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                info.StartupInfo.hStdInput = stdin;
                info.StartupInfo.hStdOutput = stdout;
                info.StartupInfo.hStdError = stderr;
                info.lpAttributeList = attributes;
                inherit(HANDLE_FLAG_INHERIT)?;
                ok(CreateProcessW(
                    path.as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    null(),
                    &info.StartupInfo,
                    &mut new,
                ))
            })();
            DeleteProcThreadAttributeList(attributes);
            let _ = inherit(0);
            r?;
            drop(OwnedHandle::from_raw_handle(new.hThread));
            Ok(Process {
                inner: Inner::Raw {
                    pid: new.dwProcessId,
                    handle: OwnedHandle::from_raw_handle(new.hProcess),
                },
            })
        }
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
