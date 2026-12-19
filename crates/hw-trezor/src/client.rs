//! One connection to a Trezor, over either wire (v1 or THP), and the call
//! loop every request goes through: it confirms the device's button
//! requests, asks the signer for the Model One's PIN positions and
//! passphrase, and turns failures into errors.

use std::time::{Duration, Instant};

use gallium_hw::{Ask, Error, Prompt, Ui};
use prost::Message;

use crate::link::Link;
use crate::proto::{self, ty};
use crate::{thp, v1};

/// Longest wait for a packet before checking for ✕.
pub const SLICE: Duration = Duration::from_millis(200);
/// How long to wait for the device to answer a Cancel.
const CANCEL_WAIT: Duration = Duration::from_secs(3);

/// The wire under a connection.
pub enum Wire {
    V1 {
        link: Box<dyn Link>,
        reader: v1::Reader,
    },
    Thp(Box<thp::Channel>),
}

impl Wire {
    pub fn send(&mut self, t: u16, data: &[u8]) -> Result<(), Error> {
        match self {
            Wire::V1 { link, .. } => v1::write(link.as_mut(), t, data),
            Wire::Thp(c) => c.send(t, data),
        }
    }

    /// The next message, waiting at most `wait`.
    fn poll(&mut self, wait: Duration) -> Result<Option<(u16, Vec<u8>)>, Error> {
        match self {
            Wire::V1 { link, reader } => v1::read(link.as_mut(), reader, wait),
            Wire::Thp(c) => c.poll(),
        }
    }

    /// The next message; ✕ sends Cancel and gives up.
    pub fn recv(&mut self, ui: &dyn Ui) -> Result<(u16, Vec<u8>), Error> {
        loop {
            if ui.cancelled() {
                self.cancel();
                return Err(Error::Cancelled);
            }
            if let Some(m) = self.poll(SLICE)? {
                return Ok(m);
            }
        }
    }

    /// Tells the device to stop what it waits for and reads its answer.
    pub fn cancel(&mut self) {
        if self.send(ty::CANCEL, &[]).is_err() {
            return;
        }
        let until = Instant::now() + CANCEL_WAIT;
        while Instant::now() < until {
            match self.poll(SLICE) {
                Ok(Some((ty::FAILURE, _))) | Err(_) => return,
                _ => {}
            }
        }
    }
}

/// What is kept of a connection between calls, so the device's wallet
/// stays open (its passphrase is not asked again): the v1 session id, or
/// the whole THP channel (its session lives in it). Only in memory; the
/// device forgets its sessions when unplugged.
pub enum Kept {
    V1 {
        session_id: Vec<u8>,
    },
    Thp {
        channel: Box<thp::Channel>,
        device: Device,
    },
}

/// What the connection found out about the device.
#[derive(Debug, Clone, Default)]
pub struct Device {
    pub features: proto::Features,
    /// The Trezor One: its PIN goes through the signer's grid and its
    /// passphrase is typed on the signer.
    pub model_one: bool,
    /// Its passphrase is typed on the device.
    pub passphrase_on_device: bool,
}

impl Device {
    pub fn from_features(features: proto::Features) -> Device {
        let model_one = features.model.as_deref() == Some("1")
            || features.internal_model.as_deref() == Some("T1B1");
        let passphrase_on_device = features
            .capabilities
            .contains(&proto::CAPABILITY_PASSPHRASE_ENTRY);
        Device {
            features,
            model_one,
            passphrase_on_device,
        }
    }

    /// "Trezor Safe 5", "Trezor Model One", … (for messages).
    pub fn name(&self) -> String {
        let m = match self.features.internal_model.as_deref() {
            Some("T1B1") => "Model One",
            Some("T2T1") => "Model T",
            Some("T2B1" | "T3B1") => "Safe 3",
            Some("T3T1") => "Safe 5",
            Some("T3W1") => "Safe 7",
            _ if self.model_one => "Model One",
            _ => return "Trezor".into(),
        };
        format!("Trezor {m}")
    }
}

/// A connection, ready for requests.
pub struct Client<'a> {
    pub wire: Wire,
    pub ui: &'a dyn Ui,
    pub device: Device,
    /// What the signer shows when the device asks for a button press
    /// (other than PIN and passphrase entry).
    pub button: Prompt,
    /// The screen shows something other than "working" (a prompt).
    prompted: bool,
}

impl<'a> Client<'a> {
    pub fn new(wire: Wire, ui: &'a dyn Ui) -> Client<'a> {
        Client {
            wire,
            ui,
            device: Device::default(),
            button: Prompt::Confirm,
            prompted: false,
        }
    }

    /// What to keep for the next call.
    pub fn into_kept(self) -> Option<Kept> {
        match self.wire {
            Wire::V1 { .. } => self
                .device
                .features
                .session_id
                .map(|session_id| Kept::V1 { session_id }),
            Wire::Thp(channel) => Some(Kept::Thp {
                channel,
                device: self.device,
            }),
        }
    }

    pub fn prompt(&mut self, p: Prompt) {
        self.prompted = p != Prompt::Working;
        self.ui.prompt(p);
    }

    /// Sends `msg` and returns the answer, which must be `expect`.
    pub fn call<R: Message + Default>(
        &mut self,
        t: u16,
        msg: &impl Message,
        expect: u16,
    ) -> Result<R, Error> {
        let (got, data) = self.call_raw(t, &msg.encode_to_vec())?;
        if got != expect {
            return Err(Error::Device(format!(
                "Trezor: unexpected answer {got} (wanted {expect})"
            )));
        }
        decode(&data)
    }

    /// Sends a message and returns the first answer that is not a request
    /// for the user (button, PIN, passphrase).
    pub fn call_raw(&mut self, t: u16, data: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        self.wire.send(t, data)?;
        loop {
            let (got, data) = self.wire.recv(self.ui)?;
            match got {
                ty::BUTTON_REQUEST => {
                    let b: proto::ButtonRequest = decode(&data)?;
                    self.prompt(match b.code {
                        Some(proto::button::PIN_ENTRY) => Prompt::Unlock,
                        Some(proto::button::PASSPHRASE_ENTRY) => Prompt::Passphrase,
                        _ => self.button.clone(),
                    });
                    self.wire.send(ty::BUTTON_ACK, &[])?;
                }
                ty::PIN_MATRIX_REQUEST => {
                    let pin = self.ask(Ask::PinGrid)?;
                    if pin.is_empty() || !pin.chars().all(|c| ('1'..='9').contains(&c)) {
                        self.wire.cancel();
                        return Err(Error::Device("no PIN was entered".into()));
                    }
                    let ack = proto::PinMatrixAck {
                        pin: pin.to_string(),
                    };
                    self.wire.send(
                        ty::PIN_MATRIX_ACK,
                        &zeroize::Zeroizing::new(ack.encode_to_vec()),
                    )?;
                    self.prompt(Prompt::Working);
                }
                ty::PASSPHRASE_REQUEST => {
                    let ack = if self.device.passphrase_on_device {
                        self.prompt(Prompt::Passphrase);
                        proto::PassphraseAck {
                            passphrase: None,
                            on_device: Some(true),
                        }
                    } else {
                        let p = self.ask(Ask::Passphrase)?;
                        self.prompt(Prompt::Working);
                        proto::PassphraseAck {
                            passphrase: Some(p.to_string()),
                            on_device: None,
                        }
                    };
                    self.wire.send(
                        ty::PASSPHRASE_ACK,
                        &zeroize::Zeroizing::new(ack.encode_to_vec()),
                    )?;
                }
                ty::FAILURE => return Err(failure(&decode(&data)?)),
                _ => {
                    if self.prompted {
                        self.prompt(Prompt::Working);
                    }
                    return Ok((got, data));
                }
            }
        }
    }

    /// Asks the signer; ✕ there cancels on the device too.
    fn ask(&mut self, what: Ask) -> Result<zeroize::Zeroizing<String>, Error> {
        match self.ui.ask(what) {
            Ok(a) => Ok(a),
            Err(e) => {
                self.wire.cancel();
                Err(e)
            }
        }
    }
}

pub fn decode<R: Message + Default>(data: &[u8]) -> Result<R, Error> {
    R::decode(data).map_err(|e| Error::Device(format!("Trezor: bad message: {e}")))
}

/// A `Failure` from the device as an error.
pub fn failure(f: &proto::Failure) -> Error {
    use proto::failure::*;
    let msg = f.message.clone().unwrap_or_default();
    match f.code {
        Some(ACTION_CANCELLED | PIN_CANCELLED) => Error::Declined,
        Some(PIN_INVALID | PIN_MISMATCH) => Error::Device("wrong PIN".into()),
        Some(NOT_INITIALIZED) => {
            Error::Device("the Trezor has no wallet yet: set it up with Trezor Suite".into())
        }
        Some(BUSY) => Error::Device("the Trezor is busy: finish what it shows first".into()),
        Some(DATA_ERROR) => Error::Device(format!("Trezor refused it: {msg}")),
        _ if msg.is_empty() => Error::Device("Trezor: it failed".into()),
        _ => Error::Device(format!("Trezor: {msg}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_kinds() {
        let one = Device::from_features(proto::Features {
            model: Some("1".into()),
            ..Default::default()
        });
        assert!(one.model_one && !one.passphrase_on_device);
        assert_eq!(one.name(), "Trezor Model One");
        let five = Device::from_features(proto::Features {
            model: Some("Safe 5".into()),
            internal_model: Some("T3T1".into()),
            capabilities: vec![1, 17],
            ..Default::default()
        });
        assert!(!five.model_one && five.passphrase_on_device);
        assert_eq!(five.name(), "Trezor Safe 5");
    }

    #[test]
    fn failures() {
        let f = |code| proto::Failure {
            code: Some(code),
            message: Some("x".into()),
        };
        assert_eq!(failure(&f(4)), Error::Declined);
        assert_eq!(failure(&f(7)), Error::Device("wrong PIN".into()));
    }
}
