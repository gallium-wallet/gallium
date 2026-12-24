//! Bluetooth as a driver sees it: devices of its kind nearby, and packets
//! to and from one. What is below (another program, reached through the
//! app: `gallium_pipe::radio`) can read and change the packets, so a driver
//! uses it only for a device it shares an encrypted, authenticated channel
//! with.

use std::time::Duration;

/// The error once the user closed Bluetooth in its window.
pub const CLOSED: &str = "Bluetooth was closed in its window";

/// A device nearby.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nearby {
    /// Its number in this search.
    pub device: u32,
    /// As it calls itself: not proof of what it is.
    pub name: String,
}

pub trait Radio: Send + Sync {
    /// Whether Bluetooth may be used (the signer's Settings).
    fn on(&self) -> bool;
    /// Looks for devices of driver `kind` until the search is dropped or
    /// connects.
    fn look(&self, kind: &'static str) -> Result<Box<dyn Search>, String>;
}

pub trait Search: Send {
    /// Those found so far, in the order found.
    fn found(&self) -> Vec<Nearby>;
    /// Why none can be found, for the user.
    fn problem(&self) -> Option<String>;
    /// The user closed Bluetooth: not to be started again for this call.
    /// Every error is [`CLOSED`] then.
    fn closed(&self) -> bool {
        false
    }
    /// Connects to one, waiting while the user pairs it with the computer.
    fn connect(
        self: Box<Self>,
        device: u32,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn RadioLink>, String>;
}

/// A connection; dropping it disconnects.
pub trait RadioLink: Send {
    fn write(&mut self, packet: &[u8]) -> Result<(), String>;
    /// The next packet, waiting at most `timeout`; `None` if none came.
    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String>;
}
