//! Coldcard's own firmware in Coinkite's simulator, behind the Unix socket
//! that stands in for its USB (`make coldcard-sim`), and a user who reads
//! its screen and presses its keys. Tests only (feature `emulator`); the
//! signer never has it.

use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use gallium_hw::{Error, Ui};

use crate::Port;
use crate::link::{Link, REPORT, Reply, Wire};

#[derive(Debug, Clone)]
pub struct Emulator(pub PathBuf);

struct Socket(UnixDatagram, PathBuf);

fn io(e: std::io::Error) -> Error {
    Error::Device(format!("simulator: {e}"))
}

impl Emulator {
    fn connect(&self) -> Result<Socket, Error> {
        // The simulator answers whoever sent the last report, by name.
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let me = self.0.with_file_name(format!("gallium-{n}"));
        let _ = std::fs::remove_file(&me);
        let s = UnixDatagram::bind(&me).map_err(io)?;
        let s = Socket(s, me);
        s.0.connect(&self.0).map_err(io)?;
        Ok(s)
    }

    /// One of the simulator's own commands, which a real Coldcard lacks.
    fn inside(&self, ui: &dyn Ui, command: &[u8; 4], arg: &str) -> String {
        let wire = self.connect().expect("the simulator");
        match Link::new(Box::new(wire), ui).call(command, &[arg.as_bytes()]) {
            Ok(Reply::Okay) => String::new(),
            Ok(Reply::Bytes(b)) => String::from_utf8_lossy(&b).into_owned(),
            r => panic!("the simulator: {r:?}"),
        }
    }

    pub fn press(&self, ui: &dyn Ui, key: &str) {
        self.inside(ui, b"XKEY", key);
    }

    /// The text its screen asks about.
    pub fn story(&self, ui: &dyn Ui) -> String {
        self.inside(ui, b"EXEC", "RV.write(repr(sim_display.story).encode())")
    }

    /// Runs Python in it.
    pub fn run(&self, ui: &dyn Ui, python: &str) -> String {
        self.inside(ui, b"EXEC", python)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.1);
    }
}

impl Wire for Socket {
    fn send(&mut self, report: &[u8; REPORT]) -> Result<(), Error> {
        self.0.send(report).map(|_| ()).map_err(io)
    }

    fn receive(&mut self, wait: Duration) -> Result<Vec<u8>, Error> {
        self.0.set_read_timeout(Some(wait)).map_err(io)?;
        let mut b = [0u8; REPORT];
        match self.0.recv(&mut b) {
            Ok(n) => Ok(b[..n].to_vec()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(Vec::new()),
            Err(e) => Err(io(e)),
        }
    }
}

impl Port for Emulator {
    fn present(&self) -> bool {
        self.connect().is_ok()
    }

    fn open(&self) -> Result<Option<Box<dyn Wire>>, Error> {
        Ok(Some(Box::new(self.connect()?)))
    }
}
