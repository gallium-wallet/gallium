//! Pairing a device with the computer where this program is the one asked
//! about the code (not on macOS, which shows it itself): the signer shows
//! it, and the answer is the user's, who compares it with the device's.

use std::pin::pin;

use gallium_pipe::radio::{Code, FromRadio};
use tokio::sync::{mpsc, oneshot};

use crate::ble::{Say, To};

/// A code for the user to compare, and the way back for their yes. Without
/// one it is dropped, which is a no.
pub struct Ask {
    pub code: Code,
    pub yes: oneshot::Sender<()>,
}

/// Runs `pair` to its end; meanwhile the signer gets the codes from `asks`,
/// and its yes goes back if it is to the code last asked about.
pub async fn compared<T>(
    pair: impl Future<Output = T>,
    mut asks: mpsc::UnboundedReceiver<Ask>,
    to: &To,
    to_device: &mut mpsc::UnboundedReceiver<Say>,
) -> Result<T, String> {
    let mut pair = pin!(pair);
    let mut open: Option<Ask> = None;
    loop {
        tokio::select! {
            r = &mut pair => return Ok(r),
            Some(ask) = asks.recv() => {
                to.out.send(FromRadio::Compare { link: to.id, code: ask.code });
                open = Some(ask);
            }
            say = to_device.recv() => match say {
                Some(Say::Same(code)) => {
                    if let Some(ask) = open.take_if(|a| a.code == code) {
                        let _ = ask.yes.send(());
                    }
                }
                // Nothing goes to it yet.
                Some(Say::Packet(_)) => {}
                None => return Err("disconnected".into()),
            },
        }
    }
}
