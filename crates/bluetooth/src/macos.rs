//! Bluetooth on macOS, with btleplug (CoreBluetooth).

use btleplug::api::{
    Central, CentralEvent, CentralState, Characteristic, Manager as _, Peripheral as _, ScanFilter,
    WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral, PeripheralId};
use futures::StreamExt;
use futures::stream::BoxStream;
use gallium_pipe::radio::{FromRadio, Packet, Status, Text};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

use crate::ble::{About, CONNECT, Event, PAIR, Say, To, WRITE};
use crate::table::KINDS;

pub type Id = PeripheralId;

/// For CoreBluetooth to start; longer if the user is being asked.
const START: Duration = Duration::from_secs(2);

/// The computer's radio, from the first scan on.
pub struct Radio {
    adapter: Adapter,
    events: BoxStream<'static, CentralEvent>,
    /// The last state reported was neither on nor off: why is to be found.
    unclear: bool,
}

impl Radio {
    /// The OS asks the user for permission here, the first time.
    pub async fn new() -> Result<Radio, Status> {
        let status = |e: btleplug::Error| match e {
            btleplug::Error::PermissionDenied => Status::Denied,
            _ => Status::Unavailable,
        };
        let manager = Manager::new().await.map_err(status)?;
        let adapter = manager
            .adapters()
            .await
            .map_err(status)?
            .into_iter()
            .next()
            .ok_or(Status::Unavailable)?;
        let events = adapter.events().await.map_err(status)?;
        Ok(Radio {
            adapter,
            events,
            unclear: false,
        })
    }

    pub async fn status(&self) -> Status {
        let state = self.adapter.adapter_state().await;
        match state.ok().and_then(status_of) {
            Some(status) => status,
            None => unclear().await,
        }
    }

    pub async fn scan(&mut self) {
        let filter = ScanFilter {
            services: KINDS.iter().map(|k| k.service).collect(),
        };
        if let Err(e) = self.adapter.start_scan(filter).await {
            eprintln!("gallium-bluetooth: scan: {e}");
        }
    }

    pub async fn stop_scan(&self) {
        let _ = self.adapter.stop_scan().await;
    }

    /// The next event; None once the system's Bluetooth service is gone.
    pub async fn next(&mut self) -> Option<Event> {
        loop {
            // Kept until it is answered: this may be given up in between.
            if self.unclear {
                let status = unclear().await;
                self.unclear = false;
                return Some(Event::Status(status));
            }
            match self.events.next().await? {
                CentralEvent::StateUpdate(s) => match status_of(s) {
                    Some(status) => return Some(Event::Status(status)),
                    None => self.unclear = true,
                },
                CentralEvent::DeviceDiscovered(id)
                | CentralEvent::DeviceUpdated(id)
                | CentralEvent::ManufacturerDataAdvertisement { id, .. } => {
                    return Some(Event::Seen(id));
                }
                _ => {}
            }
        }
    }

    /// The device, if it is of a known type.
    pub async fn about(&self, id: &Id) -> Option<About> {
        let p = self.adapter.peripheral(id).await.ok()?;
        let about = p.properties().await.ok()??;
        let kind = KINDS.iter().find(|k| about.services.contains(&k.service))?;
        let name = about.advertisement_name.or(about.local_name);
        let says = about.manufacturer_data.get(&kind.company);
        Some(About {
            kind,
            says: says.map(|d| (kind.says)(d)).unwrap_or_default(),
            name: Text::tame(name.as_deref().unwrap_or_default()),
        })
    }

    pub async fn device(&self, id: &Id) -> Result<Device, String> {
        let p = self.adapter.peripheral(id).await;
        Ok(Device {
            p: p.map_err(|e| e.to_string())?,
            adapter: self.adapter.clone(),
        })
    }
}

fn status_of(s: CentralState) -> Option<Status> {
    match s {
        CentralState::PoweredOn => Some(Status::On),
        CentralState::PoweredOff => Some(Status::Off),
        CentralState::Unknown => None,
    }
}

/// What a state neither on nor off means. btleplug says no more when the
/// user declines the system's question; whether they did, it looks at only
/// when it starts, so it is started once more.
async fn unclear() -> Status {
    let start = async { Manager::new().await?.adapters().await };
    match timeout(START, start).await {
        Ok(Err(btleplug::Error::PermissionDenied)) => Status::Denied,
        _ => Status::Waiting,
    }
}

/// CoreBluetooth's reason (in English; in other languages as it is) in
/// words that say what to do.
pub fn explained(why: &str) -> &str {
    if why.contains("Peer removed pairing information") {
        "it has forgotten this computer. Forget it in macOS's Bluetooth settings too, then pair again"
    } else {
        why
    }
}

/// `f`, or an error after `limit`.
async fn within<T>(
    limit: Duration,
    what: &str,
    f: impl Future<Output = btleplug::Result<T>>,
) -> Result<T, String> {
    match timeout(limit, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer")),
    }
}

pub struct Device {
    p: Peripheral,
    adapter: Adapter,
}

impl Device {
    pub async fn disconnect(&self) {
        let _ = self.p.disconnect().await;
    }

    /// Connects and passes packets until the device disconnects (`Ok`) or
    /// something fails.
    pub async fn talk(
        &self,
        to: &To,
        to_device: &mut mpsc::UnboundedReceiver<Say>,
    ) -> Result<(), String> {
        talk(&self.p, &self.adapter, to, to_device).await
    }
}

async fn talk(
    p: &Peripheral,
    adapter: &Adapter,
    to: &To,
    to_device: &mut mpsc::UnboundedReceiver<Say>,
) -> Result<(), String> {
    let (kind, link, out, show) = (to.kind, to.id, &to.out, &to.show);
    let mut events = adapter.events().await.map_err(|e| e.to_string())?;
    within(CONNECT, "connecting", p.connect()).await?;
    let id = p.id();
    let gone = async {
        while let Some(e) = events.next().await {
            if matches!(e, CentralEvent::DeviceDisconnected(d) if d == id) {
                break;
            }
        }
    };
    let pass = async {
        within(CONNECT, "reading its services", p.discover_services()).await?;
        let find = |uuid| -> Result<Characteristic, String> {
            p.characteristics()
                .into_iter()
                .find(|c| c.service_uuid == kind.service && c.uuid == uuid)
                .ok_or_else(|| "the device does not offer what it should".into())
        };
        let (write, notify) = (find(kind.write)?, find(kind.notify)?);
        let mut packets = p.notifications().await.map_err(|e| e.to_string())?;
        let mut why = String::from("no answer");
        timeout(PAIR, subscribe(p, &notify, &mut why))
            .await
            .map_err(|_| format!("it was not paired with this computer ({why})"))?;
        out.send(FromRadio::Linked { link });
        show.connected(to.name.clone());
        // Both ways at once: a slow write must not hold up what arrives.
        let from = async {
            while let Some(n) = packets.next().await {
                if n.uuid != kind.notify {
                    continue;
                }
                let data = Packet::new(&n.value).ok_or("a bad packet from the device")?;
                out.send(FromRadio::Packet { link, data });
                show.packet();
            }
            Ok(())
        };
        let sent = async {
            let how = if kind.acknowledged {
                WriteType::WithResponse
            } else {
                WriteType::WithoutResponse
            };
            while let Some(say) = to_device.recv().await {
                // macOS compares the pairing code itself.
                let Say::Packet(d) = say else { continue };
                if !kind.takes(d.bytes().len()) {
                    return Err("a packet of the wrong length".into());
                }
                within(WRITE, "sending", p.write(&write, d.bytes(), how)).await?;
                show.packet();
            }
            Ok(())
        };
        tokio::select! { r = from => r, r = sent => r }
    };
    tokio::select! {
        r = pass => r,
        () = gone => Ok(()),
    }
}

/// Asks for the device's packets until it lets us have them: it refuses
/// while the user has not paired it with this computer yet, which the
/// first refusal makes the system ask for. Another error looks the same
/// (macOS words them in the user's language): `why` is the last one.
async fn subscribe(p: &Peripheral, notify: &Characteristic, why: &mut String) {
    while let Err(e) = p.subscribe(notify).await {
        *why = e.to_string();
        let _ = p.unsubscribe(notify).await;
        sleep(Duration::from_secs(1)).await;
    }
}
