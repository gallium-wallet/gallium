//! The types of device this program connects to; nothing else is reported
//! or connected to. Another one is an entry here and a link in its driver.
//! Only devices whose driver encrypts and authenticates everything end to
//! end belong here: the app and this program could change the packets.

use uuid::{Uuid, uuid};

/// How packets go to and from a type of device.
pub struct Kind {
    /// Its driver's device id.
    pub id: &'static str,
    /// Found by this service in what it broadcasts.
    pub service: Uuid,
    /// The characteristic that takes our packets.
    pub write: Uuid,
    /// The one that notifies us of its packets.
    pub notify: Uuid,
    /// A write is a multiple of this many bytes,
    pub packet: usize,
    /// and at most this many.
    pub most: usize,
    /// Each write waits until the device has it.
    pub acknowledged: bool,
}

pub const KINDS: [Kind; 1] = [
    // Trezor Safe 7 (trezor-firmware, nordic/trezor/trezor-ble: the
    // service; core/embed/io/ble: the packet size). Written as trezorlib
    // does on macOS, which loses unacknowledged writes sent quickly.
    Kind {
        id: "trezor",
        service: uuid!("8c000001-a59b-4d58-a9ad-073df69fa1b1"),
        write: uuid!("8c000002-a59b-4d58-a9ad-073df69fa1b1"),
        notify: uuid!("8c000003-a59b-4d58-a9ad-073df69fa1b1"),
        packet: 244,
        most: 244,
        acknowledged: true,
    },
];

impl Kind {
    /// Whether the device takes a write of `len` bytes.
    pub fn takes(&self, len: usize) -> bool {
        len > 0 && len <= self.most && len.is_multiple_of(self.packet)
    }
}
