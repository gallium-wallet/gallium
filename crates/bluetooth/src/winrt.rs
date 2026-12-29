//! Bluetooth on Windows: its own interface for programs (WinRT).
//!
//! A device is paired with the computer from here: Windows asks the program
//! that wants the pairing, and the answer is the user's, who compares the
//! code on the signer. No other way to pair is agreed to.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use gallium_pipe::radio::{Code, FromRadio, Packet, Says, Status, Text};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use uuid::Uuid;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisement, BluetoothLEAdvertisementReceivedEventArgs,
    BluetoothLEAdvertisementWatcher, BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristic, GattClientCharacteristicConfigurationDescriptorValue,
    GattCommunicationStatus, GattDeviceService, GattSession, GattValueChangedEventArgs,
    GattWriteOption, GattWriteResult,
};
use windows::Devices::Bluetooth::{
    BluetoothAdapter, BluetoothAddressType, BluetoothCacheMode, BluetoothConnectionStatus,
    BluetoothLEDevice,
};
use windows::Devices::Enumeration::{
    DevicePairingKinds, DevicePairingProtectionLevel, DevicePairingRequestedEventArgs,
    DevicePairingResult, DevicePairingResultStatus,
};
use windows::Devices::Radios::{Radio as Switch, RadioState};
use windows::Foundation::{Deferral, TypedEventHandler};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Storage::Streams::IBuffer;
use windows::core::{Array, GUID, RuntimeType};
use windows_future::IAsyncOperation;

use crate::ble::{About, CONNECT, Event, PAIR, Say, To, WRITE};
use crate::pairing::{Ask, compared};
use crate::table::{KINDS, Kind};

/// A device's Bluetooth address.
pub type Id = u64;

/// For Windows' own answers, which need no device.
const SYSTEM: Duration = Duration::from_secs(5);
/// Connections tried, the last one's error told.
const TRIES: u32 = 3;
const PAUSE: Duration = Duration::from_millis(1000);
/// Known devices remembered at most.
const MAX_HEARD: usize = 64;

const GONE: &str = "the device disconnected";
const LOST: &str = "the connection was lost. Keep the device on and near, then try again";
const SILENT: &str = "no answer. Unlock it and try again. If it forgot this computer, remove it in this computer's Bluetooth settings";
const REFUSED: &str =
    "it refused this computer. Remove it in this computer's Bluetooth settings, then pair again";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Windows' error in one line.
fn words(e: &windows::core::Error) -> String {
    let (code, says) = (e.code().0, e.message());
    match says.trim() {
        "" => format!("{code:#010x}"),
        says => format!("{says} ({code:#010x})"),
    }
}

/// What Windows answers to `asked`, waiting at most `limit`. An answer that
/// comes too late is not wanted: the question is taken back.
async fn answer<T: RuntimeType + 'static>(
    limit: Duration,
    what: &str,
    asked: windows::core::Result<IAsyncOperation<T>>,
) -> Result<T, String> {
    let asked = asked.map_err(|e| format!("{what}: {}", words(&e)))?;
    let mut undo = Undo(Some(asked.clone()));
    match timeout(limit, asked).await {
        Ok(r) => {
            undo.0 = None;
            r.map_err(|e| format!("{what}: {}", words(&e)))
        }
        Err(_) => Err(format!("{what}: no answer")),
    }
}

/// Takes a question back when dropped.
struct Undo<T: RuntimeType + 'static>(Option<IAsyncOperation<T>>);

impl<T: RuntimeType + 'static> Drop for Undo<T> {
    fn drop(&mut self) {
        if let Some(asked) = &self.0 {
            let _ = asked.Cancel();
        }
    }
}

fn guid(u: Uuid) -> GUID {
    GUID::from_u128(u.as_u128())
}

fn bytes(b: &IBuffer) -> windows::core::Result<Vec<u8>> {
    let mut out = Array::new();
    CryptographicBuffer::CopyToByteArray(b, &mut out)?;
    Ok(out.to_vec())
}

// ------------------------------------------------------------ searching

/// A device of a known type, as far as it was heard.
struct Heard {
    how: BluetoothAddressType,
    kind: &'static Kind,
    name: String,
    says: Says,
}

type Nearby = Arc<Mutex<HashMap<Id, Heard>>>;

/// What the device says of itself, if it does in this broadcast.
fn said(kind: &Kind, a: &BluetoothLEAdvertisement) -> Option<Says> {
    let of_maker = a.GetManufacturerDataByCompanyId(kind.company).ok()?;
    let data = of_maker.GetAt(0).ok()?.Data().ok()?;
    Some((kind.says)(&bytes(&data).ok()?))
}

/// What one broadcast says: its name and its service often come apart.
/// Devices of no known type are passed over.
fn hear(near: &Nearby, a: &BluetoothLEAdvertisementReceivedEventArgs) -> Option<Id> {
    let id = a.BluetoothAddress().ok()?;
    let says = a.Advertisement().ok()?;
    let name = says.LocalName().map(|n| n.to_string()).unwrap_or_default();
    let services: Vec<GUID> = says
        .ServiceUuids()
        .map(|all| all.into_iter().collect())
        .unwrap_or_default();
    let mut near = lock(near);
    if let Some(h) = near.get_mut(&id) {
        let says = said(h.kind, &says).unwrap_or(h.says);
        let name = if name.is_empty() {
            h.name.clone()
        } else {
            name
        };
        if h.name == name && h.says == says {
            return None;
        }
        (h.name, h.says) = (name, says);
        return Some(id);
    }
    let kind = KINDS
        .iter()
        .find(|k| services.contains(&guid(k.service)) || name.starts_with(k.name))?;
    if near.len() >= MAX_HEARD {
        return None;
    }
    let how = a.BluetoothAddressType().ok()?;
    let says = said(kind, &says).unwrap_or_default();
    let heard = Heard {
        how,
        kind,
        name,
        says,
    };
    near.insert(id, heard);
    Some(id)
}

/// The computer's Bluetooth.
pub struct Radio {
    switch: Switch,
    changed: i64,
    events: mpsc::UnboundedReceiver<Event>,
    tell: mpsc::UnboundedSender<Event>,
    near: Nearby,
    search: Mutex<Option<BluetoothLEAdvertisementWatcher>>,
}

fn state(switch: &Switch) -> Status {
    match switch.State() {
        Ok(RadioState::On) => Status::On,
        Ok(RadioState::Off | RadioState::Disabled) => Status::Off,
        _ => Status::Unavailable,
    }
}

impl Radio {
    pub async fn new() -> Result<Radio, Status> {
        let none = |e: String| {
            eprintln!("gallium-bluetooth: {e}");
            Status::Unavailable
        };
        let adapter = answer(SYSTEM, "adapter", BluetoothAdapter::GetDefaultAsync())
            .await
            .map_err(none)?;
        if !adapter.IsLowEnergySupported().unwrap_or(false) {
            return Err(Status::Unavailable);
        }
        let switch = answer(SYSTEM, "radio", adapter.GetRadioAsync())
            .await
            .map_err(none)?;
        let (tell, events) = mpsc::unbounded_channel();
        let on = tell.clone();
        let changed = switch
            .StateChanged(&TypedEventHandler::new(
                move |s: windows::core::Ref<Switch>, _| {
                    if let Some(s) = s.as_ref() {
                        let _ = on.send(Event::Status(state(s)));
                    }
                    Ok(())
                },
            ))
            .map_err(|e| none(words(&e)))?;
        Ok(Radio {
            switch,
            changed,
            events,
            tell,
            near: Nearby::default(),
            search: Mutex::default(),
        })
    }

    pub async fn status(&self) -> Status {
        state(&self.switch)
    }

    /// Looks for devices, asking each for all it says of itself.
    pub async fn scan(&mut self) {
        self.stop_scan().await;
        lock(&self.near).clear();
        match self.look() {
            Ok(w) => *lock(&self.search) = Some(w),
            Err(e) => eprintln!("gallium-bluetooth: searching: {}", words(&e)),
        }
    }

    fn look(&self) -> windows::core::Result<BluetoothLEAdvertisementWatcher> {
        let w = BluetoothLEAdvertisementWatcher::new()?;
        w.SetScanningMode(BluetoothLEScanningMode::Active)?;
        let (near, tell) = (self.near.clone(), self.tell.clone());
        w.Received(&TypedEventHandler::new(
            move |_, a: windows::core::Ref<BluetoothLEAdvertisementReceivedEventArgs>| {
                if let Some(id) = a.as_ref().and_then(|a| hear(&near, a)) {
                    let _ = tell.send(Event::Seen(id));
                }
                Ok(())
            },
        ))?;
        w.Start()?;
        Ok(w)
    }

    pub async fn stop_scan(&self) {
        if let Some(w) = lock(&self.search).take() {
            let _ = w.Stop();
        }
    }

    pub async fn next(&mut self) -> Option<Event> {
        self.events.recv().await
    }

    /// Of a known type and with a name to choose it by.
    pub async fn about(&self, id: &Id) -> Option<About> {
        let near = lock(&self.near);
        let h = near.get(id).filter(|h| !h.name.is_empty())?;
        Some(About {
            kind: h.kind,
            name: Text::tame(&h.name),
            says: h.says,
        })
    }

    pub async fn device(&self, id: &Id) -> Result<Device, String> {
        let how = lock(&self.near).get(id).map(|h| h.how);
        Ok(Device {
            id: *id,
            how: how.ok_or("the device is not there any more")?,
            open: Mutex::default(),
        })
    }
}

impl Drop for Radio {
    fn drop(&mut self) {
        let _ = self.switch.RemoveStateChanged(self.changed);
        if let Some(w) = lock(&self.search).take() {
            let _ = w.Stop();
        }
    }
}

/// The errors are told in words where they are met.
pub fn explained(why: &str) -> &str {
    why
}

// ----------------------------------------------------------- connecting

/// What keeps the connection: Windows ends it once all are closed.
#[derive(Default)]
struct Open {
    device: Option<BluetoothLEDevice>,
    session: Option<GattSession>,
    service: Option<GattDeviceService>,
}

impl Open {
    /// Closes the connection, not what is known of the device.
    fn hang_up(&mut self) {
        if let Some(s) = self.service.take() {
            let _ = s.Close();
        }
        if let Some(s) = self.session.take() {
            let _ = s.Close();
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.hang_up();
        if let Some(d) = self.device.take() {
            let _ = d.Close();
        }
    }
}

pub struct Device {
    id: Id,
    how: BluetoothAddressType,
    open: Mutex<Open>,
}

/// The device's two ends for packets.
struct Ends {
    write: GattCharacteristic,
    notify: GattCharacteristic,
}

/// What the device said to a request, as an error unless it agreed.
fn agreed(what: &str, s: windows::core::Result<GattCommunicationStatus>) -> Result<(), String> {
    match s {
        Ok(GattCommunicationStatus::Success) => Ok(()),
        Ok(GattCommunicationStatus::Unreachable) => Err(LOST.into()),
        Ok(GattCommunicationStatus::AccessDenied) => Err(REFUSED.into()),
        Ok(_) => Err(format!("{what}: the device refused")),
        Err(e) => Err(format!("{what}: {}", words(&e))),
    }
}

/// Windows' reason in words that say what to do.
fn unpaired(s: DevicePairingResultStatus) -> String {
    match s {
        DevicePairingResultStatus::AuthenticationTimeout => {
            "pairing took too long: try again".into()
        }
        DevicePairingResultStatus::RejectedByHandler
        | DevicePairingResultStatus::PairingCanceled => {
            "it was not paired: the code has to be confirmed on both".into()
        }
        DevicePairingResultStatus::OperationAlreadyInProgress => {
            "Windows is pairing it already. Close the Bluetooth settings, then try again".into()
        }
        DevicePairingResultStatus::RemoteDeviceHasAssociation => {
            "it knows this computer already. Remove the computer in its menu, then pair again"
                .into()
        }
        DevicePairingResultStatus::NotReadyToPair
        | DevicePairingResultStatus::NotPaired
        | DevicePairingResultStatus::ConnectionRejected
        | DevicePairingResultStatus::AuthenticationNotAllowed
        | DevicePairingResultStatus::AuthenticationFailure
        | DevicePairingResultStatus::Failed => {
            "it was not paired: start pairing in its menu, then try again".into()
        }
        s => format!("pairing: Windows says no ({})", s.0),
    }
}

/// A code Windows asks about; it waits for the deferral to be completed,
/// and takes that without [`Request::agree`] as a no.
struct Request {
    args: DevicePairingRequestedEventArgs,
    wait: Deferral,
    code: Code,
}

impl Request {
    fn new(args: &DevicePairingRequestedEventArgs) -> Option<Request> {
        if args.PairingKind().ok()? != DevicePairingKinds::ConfirmPinMatch {
            return None;
        }
        let pin = args.Pin().ok()?.to_string();
        let digits = pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit());
        let code = Code::new(pin.parse().ok().filter(|_| digits)?)?;
        Some(Request {
            args: args.clone(),
            wait: args.GetDeferral().ok()?,
            code,
        })
    }

    fn agree(&self) {
        let _ = self.args.Accept();
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        let _ = self.wait.Complete();
    }
}

/// The user's answer to the open request, or never without one.
async fn answered(open: &mut Option<(Request, oneshot::Receiver<()>)>) -> bool {
    match open {
        Some((_, yes)) => yes.await.is_ok(),
        None => std::future::pending().await,
    }
}

impl Device {
    pub async fn disconnect(&self) {
        *lock(&self.open) = Open::default();
    }

    /// Connects and passes packets until the device disconnects (`Ok`) or
    /// something fails.
    pub async fn talk(
        &self,
        to: &To,
        to_device: &mut mpsc::UnboundedReceiver<Say>,
    ) -> Result<(), String> {
        let d = answer(
            CONNECT,
            "connecting",
            BluetoothLEDevice::FromBluetoothAddressWithBluetoothAddressTypeAsync(self.id, self.how),
        )
        .await?;
        lock(&self.open).device = Some(d.clone());
        let paired = d
            .DeviceInformation()
            .and_then(|i| i.Pairing()?.IsPaired())
            .map_err(|e| words(&e))?;
        if !paired {
            self.pair(&d, to, to_device).await?;
        }
        let (lost, mut is_lost) = mpsc::unbounded_channel();
        d.ConnectionStatusChanged(&TypedEventHandler::new(move |_, _| {
            let _ = lost.send(());
            Ok(())
        }))
        .map_err(|e| words(&e))?;
        let (tx, mut packets) = mpsc::unbounded_channel();
        let mut tries = 0;
        let ends = loop {
            tries += 1;
            match timeout(CONNECT, self.begin(&d, to.kind, &tx)).await {
                Ok(Ok(ends)) => break ends,
                Ok(Err(e)) if tries == TRIES => {
                    return Err(if e == LOST { SILENT.into() } else { e });
                }
                // It waited long enough for one that does not answer.
                Err(_) => return Err(SILENT.into()),
                Ok(Err(_)) => {
                    lock(&self.open).hang_up();
                    sleep(PAUSE).await;
                }
            }
        };
        to.out.send(FromRadio::Linked { link: to.id });
        to.show.connected(to.name.clone());
        let gone = async {
            // By what is now: a change may be of a connection before.
            while d.ConnectionStatus() == Ok(BluetoothConnectionStatus::Connected) {
                if is_lost.recv().await.is_none() {
                    break;
                }
            }
        };
        let receive = async {
            while let Some(v) = packets.recv().await {
                let v: Vec<u8> = v;
                let data = Packet::new(&v).ok_or("a bad packet from the device")?;
                to.out.send(FromRadio::Packet { link: to.id, data });
                to.show.packet();
            }
            Ok(())
        };
        // Both ways at once: a slow write must not hold up what arrives.
        let r = tokio::select! {
            r = receive => r,
            r = send(to, &ends.write, to_device) => r,
            () = gone => Err(GONE.into()),
        };
        match r {
            Err(e) if e == GONE => Err(LOST.into()),
            r => r,
        }
    }

    /// Finds the two ends and asks for the device's packets, which go to
    /// `tx`. Windows connects for the first request.
    async fn begin(
        &self,
        d: &BluetoothLEDevice,
        kind: &Kind,
        tx: &mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<Ends, String> {
        let fresh = BluetoothCacheMode::Uncached;
        let id = d.BluetoothDeviceId().map_err(|e| words(&e))?;
        let session = answer(SYSTEM, "connecting", GattSession::FromDeviceIdAsync(&id)).await?;
        let _ = session.SetMaintainConnection(true);
        lock(&self.open).session = Some(session);
        let what = "reading its services";
        let found = answer(
            CONNECT,
            what,
            d.GetGattServicesForUuidWithCacheModeAsync(guid(kind.service), fresh),
        )
        .await?;
        agreed(what, found.Status())?;
        let none = |_| "the device does not offer what it should".to_string();
        let service = found.Services().and_then(|s| s.GetAt(0)).map_err(none)?;
        lock(&self.open).service = Some(service.clone());
        let find = async |uuid| {
            let found = answer(
                CONNECT,
                what,
                service.GetCharacteristicsForUuidWithCacheModeAsync(guid(uuid), fresh),
            )
            .await?;
            agreed(what, found.Status())?;
            let all = found.Characteristics();
            all.and_then(|c| c.GetAt(0)).map_err(none)
        };
        let ends = Ends {
            write: find(kind.write).await?,
            notify: find(kind.notify).await?,
        };
        let what = "asking for its packets";
        let tx = tx.clone();
        ends.notify
            .ValueChanged(&TypedEventHandler::new(
                move |_, a: windows::core::Ref<GattValueChangedEventArgs>| {
                    if let Some(a) = a.as_ref() {
                        let _ = tx.send(bytes(&a.CharacteristicValue()?)?);
                    }
                    Ok(())
                },
            ))
            .map_err(|e| format!("{what}: {}", words(&e)))?;
        let on = GattClientCharacteristicConfigurationDescriptorValue::Notify;
        let r: GattWriteResult = answer(
            CONNECT,
            what,
            ends.notify
                .WriteClientCharacteristicConfigurationDescriptorWithResultAsync(on),
        )
        .await?;
        // A device that does not know this computer refuses here.
        match r.Status() {
            Ok(GattCommunicationStatus::ProtocolError) => return Err(REFUSED.into()),
            s => agreed(what, s)?,
        }
        Ok(ends)
    }

    /// Pairs the device with the computer; the user compares the code.
    async fn pair(
        &self,
        d: &BluetoothLEDevice,
        to: &To,
        to_device: &mut mpsc::UnboundedReceiver<Say>,
    ) -> Result<(), String> {
        let custom = d
            .DeviceInformation()
            .and_then(|i| i.Pairing()?.Custom())
            .map_err(|e| format!("pairing: {}", words(&e)))?;
        let (tx, mut requests) = mpsc::unbounded_channel();
        let handler = custom
            .PairingRequested(&TypedEventHandler::new(
                move |_, a: windows::core::Ref<DevicePairingRequestedEventArgs>| {
                    if let Some(r) = a.as_ref().and_then(Request::new) {
                        let _ = tx.send(r);
                    }
                    Ok(())
                },
            ))
            .map_err(|e| format!("pairing: {}", words(&e)))?;
        let (ask, asks) = mpsc::unbounded_channel();
        // Only by comparing a code, and only so that nobody is in between.
        let pair = async {
            let mut result = std::pin::pin!(answer(
                PAIR,
                "pairing",
                custom.PairWithProtectionLevelAsync(
                    DevicePairingKinds::ConfirmPinMatch,
                    DevicePairingProtectionLevel::EncryptionAndAuthentication,
                ),
            ));
            let mut open = None;
            loop {
                tokio::select! {
                    r = &mut result => break r,
                    Some(r) = requests.recv() => {
                        let r: Request = r;
                        let (yes, is_yes) = oneshot::channel();
                        let _ = ask.send(Ask { code: r.code, yes });
                        open = Some((r, is_yes));
                    }
                    yes = answered(&mut open) => {
                        // Dropped, the request tells Windows to go on.
                        if let Some((r, _)) = open.take().filter(|_| yes) {
                            r.agree();
                        }
                    }
                }
            }
        };
        let done: Result<Result<DevicePairingResult, String>, String> =
            compared(pair, asks, to, to_device).await;
        let _ = custom.RemovePairingRequested(handler);
        let status = done??.Status().map_err(|e| words(&e))?;
        match status {
            DevicePairingResultStatus::Paired | DevicePairingResultStatus::AlreadyPaired => Ok(()),
            s => Err(unpaired(s)),
        }
    }
}

async fn send(
    to: &To,
    write: &GattCharacteristic,
    to_device: &mut mpsc::UnboundedReceiver<Say>,
) -> Result<(), String> {
    let how = if to.kind.acknowledged {
        GattWriteOption::WriteWithResponse
    } else {
        GattWriteOption::WriteWithoutResponse
    };
    while let Some(say) = to_device.recv().await {
        let Say::Packet(d) = say else { continue };
        if !to.kind.takes(d.bytes().len()) {
            return Err("a packet of the wrong length".into());
        }
        // The buffer may not be kept while waiting; Windows has its own hold.
        let asked = CryptographicBuffer::CreateFromByteArray(d.bytes())
            .and_then(|data| write.WriteValueWithResultAndOptionAsync(&data, how));
        let sent = answer(WRITE, "sending", asked).await?;
        agreed("sending", sent.Status())?;
        to.show.packet();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_told_whole() {
        for s in 0..=19 {
            let why = unpaired(DevicePairingResultStatus(s));
            assert!(why.len() <= gallium_pipe::radio::MAX_TEXT, "{why}");
        }
        for why in [LOST, SILENT, REFUSED] {
            assert!(why.len() <= gallium_pipe::radio::MAX_TEXT, "{why}");
        }
    }
}
