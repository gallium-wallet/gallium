//! The types of device this program connects to; nothing else is reported
//! or connected to. Another one is an entry here and a link in its driver.
//! Only devices whose driver encrypts and authenticates everything end to
//! end belong here: the app and this program could change the packets.

use gallium_pipe::radio::Says;
use uuid::{Uuid, uuid};

/// How packets go to and from a type of device.
pub struct Kind {
    /// Its driver's device id.
    pub id: &'static str,
    /// How its name begins, unless the user changed it. On Linux it is also
    /// known by this: its service may not be heard before it is connected.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub name: &'static str,
    /// Found by this service in what it broadcasts.
    pub service: Uuid,
    /// Its maker's number, under which it broadcasts what `says` reads.
    pub company: u16,
    /// What it says of itself in that.
    pub says: fn(&[u8]) -> Says,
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
        name: "Trezor ",
        service: uuid!("8c000001-a59b-4d58-a9ad-073df69fa1b1"),
        company: 0x0f29,
        says: trezor,
        write: uuid!("8c000002-a59b-4d58-a9ad-073df69fa1b1"),
        notify: uuid!("8c000003-a59b-4d58-a9ad-073df69fa1b1"),
        packet: 244,
        most: 244,
        acknowledged: true,
    },
];

/// `manufacturer_data` in trezor-ble's `advertising.c`, after the company:
/// flags, the case's color, the model.
fn trezor(data: &[u8]) -> Says {
    let flags = data.first().copied().unwrap_or(0);
    Says {
        pairing: flags & 0x01 != 0,
        full: flags & 0x02 != 0,
    }
}

impl Kind {
    /// Whether the device takes a write of `len` bytes.
    pub fn takes(&self, len: usize) -> bool {
        len > 0 && len <= self.most && len.is_multiple_of(self.packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever is broadcast: only the two flags count.
    #[test]
    fn what_a_trezor_says() {
        assert_eq!(trezor(&[]), Says::default());
        for flags in 0..=u8::MAX {
            for data in [&[flags][..], &[flags, 1, 6, 0, 0, 0], &[flags; 300]] {
                let says = trezor(data);
                assert_eq!(says.pairing, flags % 2 == 1);
                assert_eq!(says.full, flags % 4 >= 2);
            }
        }
    }
}
