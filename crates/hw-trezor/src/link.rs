//! Packets to and from a Trezor: raw USB (current firmware), HID (Trezor
//! One with old firmware), Bluetooth ([`crate::air`]) or UDP (the emulator's
//! USB port, tests only).

use std::time::Duration;

use gallium_hw::Error;

/// Packets over USB go out and come in 64 bytes at a time.
pub const PACKET: usize = 64;
/// Over Bluetooth, 244 at a time.
pub const BLE_PACKET: usize = 244;

/// What a link runs over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Usb,
    /// Only models that speak THP have it.
    Bluetooth,
}

impl Kind {
    /// The length of every packet, each way.
    pub fn packet_len(self) -> usize {
        match self {
            Kind::Usb => PACKET,
            Kind::Bluetooth => BLE_PACKET,
        }
    }
}

/// SatoshiLabs' vendor id, the Trezor product (firmware) and its bootloader.
pub const VENDOR: u16 = 0x1209;
pub const PRODUCT: u16 = 0x53c1;
pub const BOOTLOADER: u16 = 0x53c0;
/// Trezor One with firmware before 1.7: HID, under SatoshiLabs' old ids.
pub const OLD_VENDOR: u16 = 0x534c;
pub const OLD_PRODUCT: u16 = 0x0001;

/// A packet link to a device.
pub trait Link: Send {
    fn write(&mut self, packet: &[u8]) -> Result<(), Error>;
    /// The next packet, waiting at most `timeout`; `None` if none came.
    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error>;
    fn kind(&self) -> Kind {
        Kind::Usb
    }
    /// The name the device was found under, over Bluetooth.
    fn name(&self) -> Option<&str> {
        None
    }
}

/// In place of a link that was closed, until the next one.
pub struct Closed(pub Kind);

impl Link for Closed {
    fn write(&mut self, _: &[u8]) -> Result<(), Error> {
        Err(Error::Device("the Trezor is not connected".into()))
    }

    fn read(&mut self, _: Duration) -> Result<Option<Vec<u8>>, Error> {
        Err(Error::Device("the Trezor is not connected".into()))
    }

    fn kind(&self) -> Kind {
        self.0
    }
}

fn gone(e: gallium_usb::Error) -> Error {
    match e {
        gallium_usb::Error::Gone => Error::Device("the Trezor was unplugged".into()),
        e => Error::Device(e.to_string()),
    }
}

/// What is plugged in.
pub enum Found {
    Usb(gallium_usb::RawInfo),
    Hid(gallium_usb::Info),
    Bootloader,
}

/// The first Trezor plugged in, if any.
pub fn find() -> Result<Option<Found>, Error> {
    let raw = gallium_usb::list_raw(VENDOR, PRODUCT).map_err(gone)?;
    if let Some(d) = raw.into_iter().next() {
        return Ok(Some(Found::Usb(d)));
    }
    let hid = gallium_usb::list(OLD_VENDOR, OLD_PRODUCT).map_err(gone)?;
    // The wallet interface (the other one is U2F).
    if let Some(d) = hid
        .into_iter()
        .find(|d| d.interface == 0 || d.usage_page == 0xff00)
    {
        return Ok(Some(Found::Hid(d)));
    }
    if !gallium_usb::list_raw(VENDOR, BOOTLOADER)
        .map_err(gone)?
        .is_empty()
    {
        return Ok(Some(Found::Bootloader));
    }
    Ok(None)
}

/// Opens what [`find`] found.
pub fn open(found: &Found) -> Result<Box<dyn Link>, Error> {
    match found {
        // Interface 0, endpoints 1 out and 1 in (the debug link, on
        // debug firmware only, is interface 1).
        Found::Usb(d) => Ok(Box::new(Usb(gallium_usb::Raw::open(d, 0, 0x01, 0x81)
            .map_err(|e| match e {
                gallium_usb::Error::Gone => Error::Device(
                    "the Trezor is in use by another program (close Trezor Suite)".into(),
                ),
                e => gone(e),
            })?))),
        Found::Hid(d) => Ok(Box::new(Hid(gallium_usb::Hid::open(d).map_err(gone)?))),
        Found::Bootloader => Err(Error::Device(
            "the Trezor is in bootloader mode: unplug it and plug it in again".into(),
        )),
    }
}

struct Usb(gallium_usb::Raw);

impl Link for Usb {
    fn write(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.0.write(packet).map_err(gone)
    }

    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        let p = self.0.read(timeout).map_err(gone)?;
        Ok((!p.is_empty()).then_some(p))
    }
}

struct Hid(gallium_usb::Hid);

impl Link for Hid {
    fn write(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.0.write(packet).map(|_| ()).map_err(gone)
    }

    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        let p = self.0.read(timeout).map_err(gone)?;
        Ok((!p.is_empty()).then_some(p))
    }
}

/// The emulator's UDP port (tests only).
#[cfg(feature = "emulator")]
pub struct Udp(std::net::UdpSocket);

#[cfg(feature = "emulator")]
impl Udp {
    pub fn connect(addr: &str) -> Result<Udp, Error> {
        let io = |e: std::io::Error| Error::Device(format!("emulator: {e}"));
        let s = std::net::UdpSocket::bind("127.0.0.1:0").map_err(io)?;
        s.connect(addr).map_err(io)?;
        Ok(Udp(s))
    }
}

#[cfg(feature = "emulator")]
impl Link for Udp {
    fn write(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.0
            .send(packet)
            .map(|_| ())
            .map_err(|e| Error::Device(format!("emulator: {e}")))
    }

    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        use std::io::ErrorKind;
        let _ = self
            .0
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))));
        let mut buf = [0u8; BLE_PACKET]; // the most any of its ports sends
        match self.0.recv(&mut buf) {
            Ok(n) => Ok(Some(buf[..n].to_vec())),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(None),
            Err(e) => Err(Error::Device(format!("emulator: {e}"))),
        }
    }
}
