//! `gallium-launcher` and the app: the launcher starts the app, and the
//! signer and `gallium-bluetooth` when the app asks for them.
//!
//! The app asks with one letter, [`Program::letter`]; anything else is
//! ignored. The launcher answers with a message of fixed size and gives
//! the app its ends of the new program's pipes, keeping none: what the
//! programs say to each other never passes through the launcher.
//!
//! With the pipes comes a [`Lifeline`], over which nothing is ever sent.
//! The app keeps it for as long as it wants the program; once it is closed,
//! as it is too when the app ends in whatever way, the program has
//! [`QUIT_GRACE`] to end and is then killed. So none outlives the app.
//!
//! On macOS and Linux both directions are one socket, the app's stdin, and
//! the pipe ends are passed over it (`SCM_RIGHTS`). On Windows they are
//! two pipes, the app's stdin and one it is told of first, and the
//! launcher puts the pipe ends into the app's process itself.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::spawn::{Owned, Pipes, Process};

/// How long a program may take to quit once the app has let go of it.
pub const QUIT_GRACE: Duration = Duration::from_secs(3);
/// How long the app waits for an answer: the launcher may be waiting for
/// an earlier program to quit.
const ANSWER: Duration = Duration::from_secs(15);
/// More starts of one program than this within [`STARTS_IN`] are refused.
const MAX_STARTS: usize = 30;
const STARTS_IN: Duration = Duration::from_secs(60);

/// What the app may ask the launcher to start.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Program {
    Signer,
    Bluetooth,
}

impl Program {
    pub fn letter(self) -> u8 {
        match self {
            Program::Signer => b'S',
            Program::Bluetooth => b'B',
        }
    }

    pub fn of(letter: u8) -> Option<Program> {
        [Program::Signer, Program::Bluetooth]
            .into_iter()
            .find(|p| p.letter() == letter)
    }
}

/// Kept for as long as a program is wanted (see the module docs).
#[derive(Debug)]
pub struct Lifeline(#[allow(dead_code)] File);

/// A program the launcher started for the app.
#[derive(Debug)]
pub struct Started {
    pub pid: u32,
    pub pipes: Pipes,
    pub lifeline: Lifeline,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[cfg(unix)]
impl Started {
    /// A program the launcher did not start, with no process of its own:
    /// the stand-in signer of the app's tests.
    pub fn stand_in(pipes: Pipes, lifeline: io::PipeWriter) -> Started {
        Started {
            pid: 0,
            pipes,
            lifeline: Lifeline(File::from(Owned::from(lifeline))),
        }
    }
}

// ------------------------------------------------------------ the messages

/// The size of every message to the app.
const SIZE: usize = 2048;
/// Where its text begins.
const TEXT: usize = 40;
/// Gallium was opened again: the app comes to the front. The text is the
/// desktop's token for it, if any.
const FRONT: u8 = b'F';
/// Windows, first of all: the app's end for asking.
#[cfg(windows)]
const HELLO: u8 = b'H';

/// From the launcher to the app.
#[derive(Debug, PartialEq, Eq)]
struct Message {
    /// The program's letter, or [`FRONT`] or [`HELLO`].
    what: u8,
    ok: bool,
    pid: u32,
    /// Windows: handles, as they are named in the app's process.
    handles: [u64; 4],
    /// Why it was not started; the token.
    text: String,
}

impl Message {
    fn new(what: u8) -> Message {
        Message {
            what,
            ok: true,
            pid: 0,
            handles: [0; 4],
            text: String::new(),
        }
    }

    /// A text too long is cut.
    fn bytes(&self) -> [u8; SIZE] {
        let mut b = [0; SIZE];
        b[0] = self.what;
        b[1] = self.ok.into();
        b[2..6].copy_from_slice(&self.pid.to_le_bytes());
        for (i, h) in self.handles.iter().enumerate() {
            b[6 + 8 * i..14 + 8 * i].copy_from_slice(&h.to_le_bytes());
        }
        let n = self.text.floor_char_boundary(SIZE - TEXT);
        b[38..TEXT].copy_from_slice(&(n as u16).to_le_bytes());
        b[TEXT..TEXT + n].copy_from_slice(&self.text.as_bytes()[..n]);
        b
    }

    fn read(b: &[u8; SIZE]) -> Message {
        let u64_at = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| b[at + i]));
        let n = usize::from(u16::from_le_bytes([b[38], b[39]])).min(SIZE - TEXT);
        Message {
            what: b[0],
            ok: b[1] == 1,
            pid: u32::from_le_bytes([b[2], b[3], b[4], b[5]]),
            handles: std::array::from_fn(|i| u64_at(6 + 8 * i)),
            text: String::from_utf8_lossy(&b[TEXT..TEXT + n]).into_owned(),
        }
    }
}

// ------------------------------------------------------------ the app's end

/// The app's link to the launcher.
#[derive(Debug)]
pub struct Link(Mutex<Asking>);

#[derive(Debug)]
struct Asking {
    to: File,
    answers: Receiver<(Message, Vec<Owned>)>,
    /// An answer did not come: a later one would be taken for another's.
    broken: bool,
}

impl Link {
    /// The link of a program the launcher started: on its stdin, which is
    /// empty after this. `front`: Gallium was opened again (with the
    /// desktop's token, if any); called on a thread of its own.
    pub fn from_stdin(front: impl Fn(Option<String>) + Send + 'static) -> io::Result<Link> {
        let (from, to) = system::from_stdin()?;
        Ok(Link::over(from, to, front))
    }

    fn over(mut from: File, to: File, front: impl Fn(Option<String>) + Send + 'static) -> Link {
        let (tx, answers) = channel();
        thread::spawn(move || {
            while let Ok((m, ends)) = system::receive(&mut from) {
                if m.what == FRONT {
                    front((!m.text.is_empty()).then_some(m.text));
                } else if tx.send((m, ends)).is_err() {
                    return;
                }
            }
        });
        Link(Mutex::new(Asking {
            to,
            answers,
            broken: false,
        }))
    }

    /// Has the launcher start a program. One of its kind that still runs
    /// has to have been let go of: it is waited for.
    pub fn ask(&self, p: Program) -> io::Result<Started> {
        let gone = || io::Error::other("the launcher is gone: close Gallium and open it again");
        let mut a = lock(&self.0);
        if a.broken {
            return Err(gone());
        }
        a.to.write_all(&[p.letter()]).map_err(|_| gone())?;
        let (m, ends) = match a.answers.recv_timeout(ANSWER) {
            Ok((m, ends)) if m.what == p.letter() => (m, ends),
            Err(RecvTimeoutError::Disconnected) => return Err(gone()),
            Ok(_) | Err(RecvTimeoutError::Timeout) => {
                a.broken = true;
                return Err(gone());
            }
        };
        if !m.ok {
            return Err(io::Error::other(m.text));
        }
        let mut ends = ends.into_iter().map(File::from);
        match (ends.next(), ends.next(), ends.next()) {
            (Some(stdout), Some(stdin), Some(line)) => Ok(Started {
                pid: m.pid,
                pipes: Pipes { stdin, stdout },
                lifeline: Lifeline(line),
            }),
            _ => Err(io::Error::other("the launcher gave no pipes")),
        }
    }
}

// ------------------------------------------------------------ the launcher's end

/// The app, as the launcher started it.
#[derive(Debug)]
pub struct App {
    process: Arc<Process>,
    from: File,
    to: Arc<Mutex<File>>,
}

/// Tells the app that Gallium was opened again.
#[derive(Clone, Debug)]
pub struct Front(Arc<Mutex<File>>);

impl Front {
    pub fn come(&self, token: &str) -> io::Result<()> {
        let mut m = Message::new(FRONT);
        m.text = token.into();
        lock(&self.0).write_all(&m.bytes())
    }
}

impl App {
    pub fn start(exe: &Path, args: &[&str]) -> io::Result<App> {
        let (process, from, to) = system::start_app(exe, args)?;
        Ok(App {
            process: Arc::new(process),
            from,
            to: Arc::new(Mutex::new(to)),
        })
    }

    pub fn pid(&self) -> u32 {
        self.process.id()
    }

    pub fn front(&self) -> Front {
        Front(self.to.clone())
    }

    /// What the app asks for next, waiting for it; `None` when it has
    /// ended.
    pub fn asked(&mut self) -> Option<Program> {
        let mut letter = [0];
        loop {
            match self.from.read(&mut letter) {
                Ok(1) => {
                    if let Some(p) = Program::of(letter[0]) {
                        return Some(p);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(_) | Err(_) => return None,
            }
        }
    }

    /// Answers the app: the program it asked for, or why it has none.
    pub fn give(&self, p: Program, started: io::Result<Started>) -> io::Result<()> {
        let mut m = Message::new(p.letter());
        let ends: Vec<Owned> = match started {
            Ok(s) => {
                m.pid = s.pid;
                vec![
                    s.pipes.stdout.into(),
                    s.pipes.stdin.into(),
                    s.lifeline.0.into(),
                ]
            }
            Err(e) => {
                m.ok = false;
                m.text = e.to_string();
                Vec::new()
            }
        };
        system::send(&mut lock(&self.to), &self.process, m, &ends)
    }

    /// Waits for the app to end; its exit code.
    pub fn wait(self) -> i32 {
        drop((self.from, self.to));
        match Arc::try_unwrap(self.process) {
            Ok(mut p) => p.wait(),
            Err(_) => 1,
        }
    }
}

/// The signer or `gallium-bluetooth`, of which one runs at a time.
#[derive(Debug, Default)]
pub struct Slot {
    running: Option<JoinHandle<()>>,
    starts: Vec<Instant>,
}

impl Slot {
    /// Starts it, once the one before has ended.
    pub fn start(&mut self, exe: &Path, args: &[&str]) -> io::Result<Started> {
        if !self.ended_within(QUIT_GRACE + Duration::from_secs(1)) {
            return Err(io::Error::other("it is still running"));
        }
        self.starts.retain(|t| t.elapsed() < STARTS_IN);
        if self.starts.len() >= MAX_STARTS {
            return Err(io::Error::other(
                "it was started too often: try again in a minute",
            ));
        }
        self.starts.push(Instant::now());
        let (mut process, pipes) = Process::spawn_own(exe, args)?;
        let (mut watched, line) = io::pipe()?;
        let pid = process.id();
        self.running = Some(thread::spawn(move || {
            // Nothing comes: this ends when the app has let go.
            let mut b = [0; 64];
            while matches!(watched.read(&mut b), Ok(n) if n > 0) {}
            let until = Instant::now() + QUIT_GRACE;
            while !process.exited() {
                if Instant::now() >= until {
                    return process.kill();
                }
                thread::sleep(Duration::from_millis(20));
            }
        }));
        Ok(Started {
            pid,
            pipes,
            lifeline: Lifeline(File::from(Owned::from(line))),
        })
    }

    fn ended_within(&mut self, limit: Duration) -> bool {
        let until = Instant::now() + limit;
        while self.running.as_ref().is_some_and(|r| !r.is_finished()) {
            if Instant::now() >= until {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.running = None;
        true
    }

    /// Waits for it to end, once the app has.
    pub fn finish(mut self) {
        if let Some(r) = self.running.take() {
            let _ = r.join();
        }
    }
}

#[cfg(unix)]
mod system {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use super::{Message, SIZE};
    use crate::spawn::Process;

    /// The ends passed with a message, at most.
    const ENDS: usize = 3;

    pub fn start_app(exe: &Path, args: &[&str]) -> io::Result<(Process, File, File)> {
        let (ours, app) = UnixStream::pair()?;
        let process = Process::start(exe, args, &app.into(), None)?;
        let from = File::from(OwnedFd::from(ours));
        let to = from.try_clone()?;
        Ok((process, from, to))
    }

    pub fn from_stdin() -> io::Result<(File, File)> {
        let link = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
        // Fails if it is no socket.
        link.peer_addr()?;
        // Nothing the app starts gets it.
        let nothing = File::open("/dev/null")?;
        // SAFETY: two open descriptors; the first now names what the second
        // does.
        if unsafe { libc::dup2(nothing.as_raw_fd(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let from = File::from(OwnedFd::from(link));
        let to = from.try_clone()?;
        Ok((from, to))
    }

    /// Sends a message, and `ends` with its first bytes.
    pub fn send(to: &mut File, _: &Process, m: Message, ends: &[OwnedFd]) -> io::Result<()> {
        let bytes = m.bytes();
        if ends.is_empty() {
            return to.write_all(&bytes);
        }
        let fds: Vec<i32> = ends.iter().map(AsRawFd::as_raw_fd).collect();
        if fds.len() > ENDS {
            return Err(io::Error::other("too many ends"));
        }
        let size = size_of_val(&fds[..]);
        let mut control = [0u64; 8];
        // SAFETY: `control` is aligned and larger than CMSG_SPACE of ENDS
        // descriptors; every pointer outlives sendmsg.
        let sent = unsafe {
            let mut iov = libc::iovec {
                iov_base: bytes.as_ptr() as *mut _,
                iov_len: bytes.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(size as u32) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(size as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), size);
            libc::sendmsg(to.as_raw_fd(), &msg, 0)
        };
        match usize::try_from(sent) {
            Ok(n) => to.write_all(&bytes[n..]),
            Err(_) => Err(io::Error::last_os_error()),
        }
    }

    /// One whole message, waiting for it.
    pub fn receive(from: &mut File) -> io::Result<(Message, Vec<OwnedFd>)> {
        let mut bytes = [0; SIZE];
        let mut ends = Vec::new();
        // The ends come with the first bytes.
        let n = loop {
            match first(from, &mut bytes, &mut ends) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => break r?,
            }
        };
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        from.read_exact(&mut bytes[n..])?;
        Ok((Message::read(&bytes), ends))
    }

    fn first(from: &File, bytes: &mut [u8], ends: &mut Vec<OwnedFd>) -> io::Result<usize> {
        let mut control = [0u64; 8];
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;
        // SAFETY: the buffers are writable for the lengths given and outlive
        // the call; the control messages are read as the system wrote them,
        // within the length it gives; each descriptor received is new and
        // ours alone.
        unsafe {
            let mut iov = libc::iovec {
                iov_base: bytes.as_mut_ptr().cast(),
                iov_len: bytes.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = size_of_val(&control) as _;
            let n = libc::recvmsg(from.as_raw_fd(), &mut msg, flags);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let len = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    for i in 0..len / size_of::<i32>() {
                        let fd = libc::CMSG_DATA(c).cast::<i32>().add(i).read_unaligned();
                        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                        ends.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            Ok(n as usize)
        }
    }
}

#[cfg(windows)]
mod system {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::{HELLO, Message, SIZE};
    use crate::spawn::Process;

    pub fn start_app(exe: &Path, args: &[&str]) -> io::Result<(Process, File, File)> {
        let (app, to) = io::pipe()?;
        let (from, asking) = io::pipe()?;
        let process = Process::start(exe, args, &app.into(), None)?;
        let mut to = File::from(OwnedHandle::from(to));
        send(&mut to, &process, Message::new(HELLO), &[asking.into()])?;
        Ok((process, File::from(OwnedHandle::from(from)), to))
    }

    pub fn from_stdin() -> io::Result<(File, File)> {
        let mut from = File::from(io::stdin().as_handle().try_clone_to_owned()?);
        let (m, ends) = receive(&mut from)?;
        match ends.into_iter().next() {
            Some(to) if m.what == HELLO => Ok((from, File::from(to))),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Sends a message with `ends`, put into the app's process first.
    pub fn send(
        to: &mut File,
        app: &Process,
        mut m: Message,
        ends: &[OwnedHandle],
    ) -> io::Result<()> {
        for (end, slot) in ends.iter().zip(&mut m.handles) {
            let mut there: HANDLE = null_mut();
            // SAFETY: open handles of ours; `there` is a valid out-pointer
            // and afterwards a number in the app's process.
            let ok = unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    end.as_raw_handle(),
                    app.handle().as_raw_handle(),
                    &mut there,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            *slot = there as usize as u64;
        }
        to.write_all(&m.bytes())
    }

    pub fn receive(from: &mut File) -> io::Result<(Message, Vec<OwnedHandle>)> {
        let mut bytes = [0; SIZE];
        from.read_exact(&mut bytes)?;
        let m = Message::read(&bytes);
        let ends = m
            .handles
            .iter()
            .filter(|h| **h != 0)
            // SAFETY: the launcher, the only one at the other end, put these
            // into this process for us alone.
            .map(|h| unsafe { OwnedHandle::from_raw_handle(*h as usize as HANDLE) })
            .collect();
        Ok((m, ends))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_there_and_back() {
        let mut m = Message::new(b'S');
        m.pid = u32::MAX - 1;
        m.handles = [1, 0, u64::MAX, 7];
        m.text = "why é".into();
        assert_eq!(Message::read(&m.bytes()), m);
        // Too long: cut, never inside a character.
        m.text = format!("{}é", "x".repeat(SIZE - TEXT - 1));
        assert_eq!(Message::read(&m.bytes()).text.len(), SIZE - TEXT - 1);
        // Whatever comes is read as something.
        assert!(Message::read(&[0xff; SIZE]).text.len() <= 3 * SIZE);
        for b in 0..=u8::MAX {
            assert_eq!(Program::of(b).is_some(), b == b'S' || b == b'B');
        }
    }

    /// The launcher's end and the app's in one process, over the real
    /// socket, with `cat` for the signer.
    #[cfg(unix)]
    mod with_programs {
        use std::os::unix::net::UnixStream;

        use super::*;

        const CAT: &str = "/bin/cat";

        /// Answers like the launcher; ends when the link does. How many it
        /// was asked for.
        fn launcher(
            ours: UnixStream,
            exe: &'static str,
            args: &'static [&str],
        ) -> JoinHandle<usize> {
            let (mut process, _pipes) = Process::spawn_own(Path::new(CAT), &[]).unwrap();
            process.kill();
            let from = File::from(Owned::from(ours));
            let to = Arc::new(Mutex::new(from.try_clone().unwrap()));
            let mut app = App {
                process: Arc::new(process),
                from,
                to,
            };
            thread::spawn(move || {
                let (mut slot, mut n) = (Slot::default(), 0);
                app.front().come("token").unwrap();
                while let Some(p) = app.asked() {
                    n += 1;
                    let _ = app.give(p, slot.start(Path::new(exe), args));
                }
                slot.finish();
                n
            })
        }

        /// The app ending: its end closes, whoever still has it.
        struct End(UnixStream);

        impl Drop for End {
            fn drop(&mut self) {
                let _ = self.0.shutdown(std::net::Shutdown::Both);
            }
        }

        fn link(app: UnixStream) -> (Link, Receiver<Option<String>>, End) {
            let (tx, rx) = channel();
            let end = End(app.try_clone().unwrap());
            let to = File::from(Owned::from(app));
            let link = Link::over(to.try_clone().unwrap(), to, move |t| drop(tx.send(t)));
            (link, rx, end)
        }

        fn runs(pid: u32) -> bool {
            // SAFETY: signal 0 only asks whether there is such a process.
            unsafe { libc::kill(pid as i32, 0) == 0 }
        }

        #[test]
        fn started_when_asked_and_ended_when_let_go() {
            let (ours, app) = UnixStream::pair().unwrap();
            let served = launcher(ours, CAT, &[]);
            let (link, front, end) = link(app);
            assert_eq!(
                front.recv_timeout(Duration::from_secs(5)).unwrap(),
                Some("token".into())
            );
            // Anything but a program's letter is ignored.
            lock(&link.0).to.write_all(b"s\0x\xff").unwrap();
            for p in [Program::Signer, Program::Bluetooth, Program::Signer] {
                let mut s = link.ask(p).unwrap();
                s.pipes.stdin.write_all(b"through").unwrap();
                let mut b = [0; 7];
                s.pipes.stdout.read_exact(&mut b).unwrap();
                assert_eq!(&b, b"through");
                assert!(runs(s.pid));
            }
            drop(end);
            assert_eq!(served.join().unwrap(), 3);
        }

        #[test]
        fn one_that_does_not_quit_is_killed() {
            let (ours, app) = UnixStream::pair().unwrap();
            let served = launcher(ours, "/bin/sleep", &["1000"]);
            let (link, _front, end) = link(app);
            let s = link.ask(Program::Signer).unwrap();
            let pid = s.pid;
            // Not let go of: there is no second one.
            let e = link.ask(Program::Signer).unwrap_err().to_string();
            assert_eq!(e, "it is still running");
            assert!(runs(pid));
            let t = Instant::now();
            drop((s, end));
            assert_eq!(served.join().unwrap(), 2);
            assert!(!runs(pid) && t.elapsed() >= QUIT_GRACE);
        }

        #[test]
        fn one_that_cannot_start_and_a_launcher_that_is_gone() {
            let (ours, app) = UnixStream::pair().unwrap();
            let served = launcher(ours, "/no/such/program", &[]);
            let (link, _front, end) = link(app);
            for _ in 0..MAX_STARTS {
                assert!(link.ask(Program::Signer).is_err());
            }
            let e = link.ask(Program::Signer).unwrap_err().to_string();
            assert!(e.starts_with("it was started too often"), "{e}");
            drop(end);
            served.join().unwrap();

            let (ours, app) = UnixStream::pair().unwrap();
            let (link, _front, _end) = self::link(app);
            drop(ours);
            let e = link.ask(Program::Signer).unwrap_err().to_string();
            assert!(e.starts_with("the launcher is gone"), "{e}");
        }
    }
}
