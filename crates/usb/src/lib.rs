//! USB for hardware wallet drivers: list the devices with a vendor and
//! product id, open one, write and read 64-byte reports or packets.
//!
//! Two kinds: HID ([`Hid`], BitBox02 and old Trezor One firmware), through
//! the system's HID library, which may only be open once per process, so
//! it is kept here, opened on first use, on a thread of its own ([`on_hid`]);
//! and raw USB ([`Raw`], current
//! Trezors' vendor interface), through `nusb` (pure Rust: IOKit on macOS,
//! usbfs on Linux, WinUSB on Windows).
//!
//! The only crate that talks to USB.

use std::ffi::CString;
use std::sync::OnceLock;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("USB: {0}")]
    Hid(String),
    #[error("the device was unplugged or is in use by another program")]
    Gone,
}

fn hid(e: hidapi::HidError) -> Error {
    Error::Hid(e.to_string())
}

type Job = Box<dyn FnOnce(&mut hidapi::HidApi) + Send>;

/// The HID library's thread, started on first use; it never ends.
fn hid_thread() -> Result<&'static Sender<Job>, Error> {
    static THREAD: OnceLock<Result<Sender<Job>, Error>> = OnceLock::new();
    let start = || {
        let (jobs, todo) = channel::<Job>();
        let (tx, opened) = channel();
        std::thread::Builder::new()
            .name("hid".into())
            .spawn(move || {
                // Devices are listed per vendor and product when asked, not
                // all at once on opening.
                hidapi::HidApi::disable_device_discovery();
                match hidapi::HidApi::new() {
                    Ok(mut api) => {
                        let _ = tx.send(Ok(()));
                        for job in todo {
                            job(&mut api);
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(hid(e)));
                    }
                }
            })
            .map_err(|e| Error::Hid(e.to_string()))?;
        opened.recv().map_err(|_| stopped())??;
        Ok(jobs)
    };
    THREAD.get_or_init(start).as_ref().map_err(Clone::clone)
}

fn stopped() -> Error {
    Error::Hid("the HID library's thread stopped".into())
}

/// Runs `f` with the HID library on its own thread. On macOS the library
/// ties its device manager to the run loop of the thread that opens it, and
/// uses that run loop again at every listing: it must outlive them all.
/// Opened from the thread of one device call, it was freed when that call
/// was over, and a later listing crashed.
fn on_hid<T: Send + 'static>(
    f: impl FnOnce(&mut hidapi::HidApi) -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let (tx, done) = channel();
    hid_thread()?
        .send(Box::new(move |api| {
            let _ = tx.send(f(api));
        }))
        .map_err(|_| stopped())?;
    done.recv().map_err(|_| stopped())?
}

/// A HID interface of a plugged-in device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// The system's path for opening it.
    pub path: CString,
    pub vendor: u16,
    pub product: u16,
    pub product_name: Option<String>,
    pub serial: Option<String>,
    pub usage_page: u16,
    pub interface: i32,
}

/// The HID interfaces of the devices with this vendor and product id.
pub fn list(vendor: u16, product: u16) -> Result<Vec<Info>, Error> {
    on_hid(move |api| list_on(api, vendor, product))
}

fn list_on(api: &mut hidapi::HidApi, vendor: u16, product: u16) -> Result<Vec<Info>, Error> {
    api.reset_devices().map_err(hid)?;
    api.add_devices(vendor, product).map_err(hid)?;
    Ok(api
        .device_list()
        .map(|d| Info {
            path: d.path().to_owned(),
            vendor: d.vendor_id(),
            product: d.product_id(),
            product_name: d.product_string().map(str::to_string),
            serial: d.serial_number().map(str::to_string),
            usage_page: d.usage_page(),
            interface: d.interface_number(),
        })
        .collect())
}

/// An open HID interface.
pub struct Hid {
    device: hidapi::HidDevice,
}

impl std::fmt::Debug for Hid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hid")
    }
}

impl Hid {
    pub fn open(info: &Info) -> Result<Hid, Error> {
        let path = info.path.clone();
        let device = on_hid(move |api| api.open_path(&path).map_err(|_| Error::Gone))?;
        Ok(Hid { device })
    }

    /// Writes one report (without report id: report 0 is added).
    pub fn write(&self, report: &[u8]) -> Result<usize, Error> {
        let mut v = Vec::with_capacity(report.len() + 1);
        v.push(0);
        v.extend_from_slice(report);
        let n = self.device.write(&v).map_err(|_| Error::Gone)?;
        Ok(n.saturating_sub(1))
    }

    /// Reads one report, waiting at most `timeout`; empty if none came.
    pub fn read(&self, timeout: Duration) -> Result<Vec<u8>, Error> {
        let mut buf = [0u8; 64];
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let n = self
            .device
            .read_timeout(&mut buf, ms)
            .map_err(|_| Error::Gone)?;
        Ok(buf[..n].to_vec())
    }
}

/// A USB device with a vendor interface (no class driver): what Trezor's
/// firmware offers ("WebUSB"), with an interrupt endpoint each way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawInfo {
    pub vendor: u16,
    pub product: u16,
    pub product_name: Option<String>,
    pub serial: Option<String>,
    /// The interface numbers it has.
    pub interfaces: Vec<u8>,
    id: nusb::DeviceId,
}

fn usb(e: impl std::fmt::Display) -> Error {
    Error::Hid(e.to_string())
}

/// The devices with this vendor and product id, for raw USB access.
pub fn list_raw(vendor: u16, product: u16) -> Result<Vec<RawInfo>, Error> {
    use nusb::MaybeFuture;
    Ok(nusb::list_devices()
        .wait()
        .map_err(usb)?
        .filter(|d| d.vendor_id() == vendor && d.product_id() == product)
        .map(|d| RawInfo {
            vendor,
            product,
            product_name: d.product_string().map(str::to_string),
            serial: d.serial_number().map(str::to_string),
            interfaces: d.interfaces().map(|i| i.interface_number()).collect(),
            id: d.id(),
        })
        .collect())
}

/// One claimed interface of a raw USB device: 64-byte packets out and in
/// on its interrupt endpoints.
pub struct Raw {
    out: nusb::Endpoint<nusb::transfer::Interrupt, nusb::transfer::Out>,
    inn: nusb::Endpoint<nusb::transfer::Interrupt, nusb::transfer::In>,
}

impl std::fmt::Debug for Raw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Raw")
    }
}

/// How long a packet may take to go out before the device counts as gone.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

impl Raw {
    /// Claims `interface` of the device and its endpoints `out` and `inn`
    /// (addresses, e.g. 0x01 and 0x81). Fails with [`Error::Gone`] if
    /// another program has it.
    pub fn open(info: &RawInfo, interface: u8, out: u8, inn: u8) -> Result<Raw, Error> {
        use nusb::MaybeFuture;
        let dev = nusb::list_devices()
            .wait()
            .map_err(usb)?
            .find(|d| d.id() == info.id)
            .ok_or(Error::Gone)?;
        let dev = dev.open().wait().map_err(|_| Error::Gone)?;
        let intf = dev
            .claim_interface(interface)
            .wait()
            .map_err(|_| Error::Gone)?;
        Ok(Raw {
            out: intf.endpoint(out).map_err(usb)?,
            inn: intf.endpoint(inn).map_err(usb)?,
        })
    }

    /// Sends one packet.
    pub fn write(&mut self, packet: &[u8]) -> Result<(), Error> {
        let c = self
            .out
            .transfer_blocking(nusb::transfer::Buffer::from(packet), WRITE_TIMEOUT);
        c.status.map_err(|_| Error::Gone)
    }

    /// Receives one packet, waiting at most `timeout`; empty if none came.
    pub fn read(&mut self, timeout: Duration) -> Result<Vec<u8>, Error> {
        use nusb::transfer::TransferError;
        let len = self.inn.max_packet_size().max(1);
        let c = self
            .inn
            .transfer_blocking(nusb::transfer::Buffer::new(len), timeout);
        match c.status {
            Ok(()) => Ok(c.buffer.into_vec()),
            Err(TransferError::Cancelled) => Ok(Vec::new()),
            Err(_) => Err(Error::Gone),
        }
    }
}
