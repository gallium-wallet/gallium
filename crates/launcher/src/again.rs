//! Linux: Gallium opened again. The first launcher listens on a socket in
//! the user's runtime folder (`$XDG_RUNTIME_DIR`, which only they can
//! open); one started later passes on the desktop's token for coming to
//! the front and ends. Without that folder each opens a Gallium of its own.
//!
//! What comes over the socket is a program's of the same user: at most
//! [`MAX`] bytes, plain printable text or nothing, and all it does is bring
//! the app's window to the front.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use gallium_harden::launch::Front;

/// The longest token taken (`gallium_pipe::MAX_TOKEN`).
const MAX: usize = 1024;
/// How long either side waits for the other.
const WAIT: Duration = Duration::from_secs(2);
const DONE: &[u8] = b"1";

pub struct Listener(UnixListener);

pub enum Place {
    /// Another launcher runs and was told.
    Taken,
    /// This is the first; without a listener if there can be none.
    Ours(Option<Listener>),
}

pub fn first(name: &str) -> Place {
    let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) else {
        return Place::Ours(None);
    };
    let token = ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"]
        .into_iter()
        .find_map(|v| std::env::var(v).ok())
        .unwrap_or_default();
    at(&dir.join(name), &token)
}

fn at(path: &Path, token: &str) -> Place {
    if tell(path, token).is_ok() {
        return Place::Taken;
    }
    // Left from one that ended.
    let _ = std::fs::remove_file(path);
    match UnixListener::bind(path) {
        Ok(l) => Place::Ours(Some(Listener(l))),
        Err(e) => {
            eprintln!("gallium-launcher: {}: {e}", path.display());
            Place::Ours(None)
        }
    }
}

fn tell(path: &Path, token: &str) -> io::Result<()> {
    let mut s = UnixStream::connect(path)?;
    s.set_read_timeout(Some(WAIT))?;
    s.set_write_timeout(Some(WAIT))?;
    s.write_all(token.as_bytes())?;
    s.shutdown(Shutdown::Write)?;
    s.read_exact(&mut [0; DONE.len()])
}

/// The token in what came: "" if there is none, `None` if it is anything
/// else.
fn token(b: &[u8]) -> Option<&str> {
    let plain = |b: &u8| *b == b' ' || b.is_ascii_graphic();
    (b.len() <= MAX && b.iter().all(plain))
        .then(|| std::str::from_utf8(b).ok())
        .flatten()
}

impl Listener {
    /// Brings the app to the front each time Gallium is opened again.
    pub fn serve(self, app: Front) {
        std::thread::spawn(move || self.answer(|t| app.come(t).is_ok()));
    }

    /// One after the other, each with little time.
    fn answer(self, come: impl Fn(&str) -> bool) {
        for s in self.0.incoming() {
            let Ok(mut s) = s else { continue };
            let limits = [
                s.set_read_timeout(Some(WAIT)),
                s.set_write_timeout(Some(WAIT)),
            ];
            let mut b = Vec::new();
            let read = (&mut s).take(MAX as u64 + 1).read_to_end(&mut b);
            if limits.iter().all(Result::is_ok) && read.is_ok() && token(&b).is_some_and(&come) {
                let _ = s.write_all(DONE);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use super::*;

    #[test]
    fn a_second_one_tells_the_first() {
        let dir = std::env::temp_dir().join(format!("gallium-launcher-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("socket");
        // One that ended left its socket.
        drop(UnixListener::bind(&path).unwrap());
        let Place::Ours(Some(first)) = at(&path, "") else {
            panic!("not the first")
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || first.answer(|t| tx.send(t.to_string()).is_ok()));
        for t in ["", "gnome-shell/Gallium/1-2-host_TIME3"] {
            assert!(matches!(at(&path, t), Place::Taken));
            assert_eq!(rx.recv_timeout(WAIT).unwrap(), t);
        }
        // Anything else is not passed on, nor answered.
        for bad in ["a\nb".to_string(), "é".into(), "x".repeat(MAX + 1)] {
            assert!(tell(&path, &bad).is_err());
            assert!(rx.try_recv().is_err());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tokens() {
        assert_eq!(token(b""), Some(""));
        assert_eq!(token(&[b'a'; MAX]).map(str::len), Some(MAX));
        for b in 0..=u8::MAX {
            assert_eq!(token(&[b]).is_some(), (b' '..=b'~').contains(&b));
        }
    }
}
