//! The Trezor Host Protocol (Safe 7): an encrypted channel (Noise XX over
//! X25519, AES-GCM, SHA-256) built with Trezor's `trezor-thp`, the pairing
//! of this computer with the Trezor (a 6-digit code shown on the Trezor,
//! typed on the signer, checked with CPace), and sessions.
//!
//! The first connection pairs; the Trezor then issues a credential, kept in
//! the pairing file, and later connections present it (the user still
//! confirms each connection on the Trezor: no autoconnect).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::bip32::Fingerprint;
use gallium_hw::{Ask, Error, Prompt, Ui};
use prost::Message;
use trezor_thp::ChannelIO;
use trezor_thp::channel::Phase;
use trezor_thp::channel::blocking::{self, BlockingChannel, HandshakeError};
use trezor_thp::credential::{CredentialStore, FoundCredential, credential_matches, public_key};
use trezor_thp::error::TransportError;
use zeroize::Zeroizing;

use crate::client::{Client, Device, SLICE, Wire, decode};
use crate::link::{self, Link};
use crate::proto::{self, ty};
use crate::{cpace, store};

/// What the Trezor shows as asking to pair: this on the computer's name.
const APP_NAME: &str = "Gallium";
/// In place of a computer's name that says nothing.
const NO_NAME: &str = "Gallium Signer";
/// The Trezor's list of paired computers keeps this many bytes.
const MAX_HOST_NAME: usize = 32;

/// The computer's name for the Trezor to show: without its domain, printable
/// and cut to what the Trezor keeps.
pub fn host_name(computer: Option<&str>) -> String {
    let full = computer.unwrap_or_default().trim();
    let is_address = full.parse::<std::net::IpAddr>().is_ok();
    let first = full.split('.').next().unwrap_or_default();
    let mut name = String::new();
    for c in first.chars().filter(|c| !c.is_control()) {
        if name.len() + c.len_utf8() > MAX_HOST_NAME {
            break;
        }
        name.push(c);
    }
    let name = name.trim();
    if is_address || name.is_empty() || name.eq_ignore_ascii_case("localhost") {
        return NO_NAME.into();
    }
    name.into()
}

/// The cryptography `trezor-thp` uses.
pub struct Backend;

impl trezor_thp::Backend for Backend {
    type DH = trezor_noise_rust_crypto::X25519;
    type Cipher = trezor_noise_rust_crypto::Aes256Gcm;
    type Hash = trezor_noise_rust_crypto::Sha256;

    fn random_bytes(dest: &mut [u8]) {
        getrandom::fill(dest).expect("the system's random numbers");
    }
}

fn random32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut b[..]).expect("the system's random numbers");
    b
}

/// How long the Trezor may send nothing at all where it answers at once,
/// without asking its user anything.
const SILENCE: Duration = Duration::from_secs(5);

/// The same on a channel kept: it may be asleep.
const ASLEEP: Duration = Duration::from_secs(60);

/// How long the answer to the first question on a channel kept may take: a
/// Safe 7 that was locked may acknowledge it and never answer. Asking again
/// did not help on a real one, a new channel did; its answers take less
/// than half a second.
const ANSWER: Duration = Duration::from_secs(2);

/// After this long the handshake waits for the Trezor to be unlocked.
const HINT: Duration = Duration::from_secs(1);

/// For the emulator test: how many answers to [`ty::GET_FEATURES`] to lose.
#[cfg(feature = "emulator")]
pub static UNANSWERED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The connection is there but nothing comes back over it (seen over
/// Bluetooth right after pairing with the computer): connecting again
/// helps.
pub fn silent() -> Error {
    Error::Device("the Trezor does not answer: try again".into())
}

struct ThpLink {
    link: Box<dyn Link>,
    /// Set while it should answer at once: when to give up, and how long
    /// it may be silent.
    until: Option<(Instant, Duration)>,
    /// ✕ on the signer, while the connection is being made: nothing on the
    /// Trezor to be cancelled yet.
    stop: Option<Arc<AtomicBool>>,
}

impl ThpLink {
    fn new(link: Box<dyn Link>, stop: Option<Arc<AtomicBool>>) -> ThpLink {
        ThpLink {
            link,
            until: None,
            stop,
        }
    }

    fn within(&mut self, limit: Option<Duration>) {
        self.until = limit.map(|l| (Instant::now() + l, l));
    }
}

impl blocking::Link for ThpLink {
    type Error = Error;

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.link.write(packet)
    }

    fn read_packet(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        // In slices, for ✕ to be seen; an early `None` would have the message
        // sent again.
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let packet = self.link.read(left.min(SLICE))?;
            if self
                .stop
                .as_ref()
                .is_some_and(|s| s.load(Ordering::Relaxed))
            {
                return Err(Error::Cancelled);
            }
            if let Some((until, limit)) = &mut self.until {
                if packet.is_some() {
                    *until = Instant::now() + *limit;
                } else if Instant::now() > *until {
                    return Err(silent());
                }
            }
            if packet.is_some() || left <= SLICE {
                return Ok(packet);
            }
        }
    }

    fn packet_len(&self) -> usize {
        self.link.kind().packet_len()
    }
}

fn thp_error(e: blocking::Error<Error>) -> Error {
    match e {
        blocking::Error::Link(e) => e,
        blocking::Error::Transport(TransportError::DeviceLocked) => {
            Error::Device("the Trezor is locked: unlock it".into())
        }
        blocking::Error::Transport(TransportError::UnallocatedChannel) => {
            Error::Device("the Trezor dropped the connection: try again".into())
        }
        blocking::Error::AllocationTimeout | blocking::Error::AckTimeout => silent(),
        e => Error::Device(format!("Trezor: {e}")),
    }
}

/// The encrypted channel and the session its messages belong to.
pub struct Channel {
    chan: BlockingChannel<ThpLink, Backend>,
    session: u8,
    kind: link::Kind,
    /// The Trezor's, over Bluetooth.
    name: Option<String>,
}

impl Channel {
    pub fn send(&mut self, t: u16, data: &[u8]) -> Result<(), Error> {
        self.chan.write(self.session, t, data).map_err(thp_error)
    }

    /// The next message of this session, if one comes within the slice.
    pub fn poll(&mut self) -> Result<Option<(u16, Vec<u8>)>, Error> {
        match self.chan.read() {
            Ok((s, t, d)) if s == self.session => Ok(Some((t, d))),
            // A late answer from another session: not ours.
            Ok(_) => Ok(None),
            Err(blocking::Error::Timeout) => Ok(None),
            Err(e) => Err(thp_error(e)),
        }
    }

    /// Resumes this channel on a new link (the same device plugged in
    /// still) with its session number `session` (0: none, for opening a
    /// new one). Fails if the device no longer has it (unplugged since, or
    /// another device). The link must be of the same [`Channel::kind`]:
    /// the device keeps a channel to the interface it was opened on.
    pub fn resume<'a>(
        mut self: Box<Self>,
        link: Box<dyn Link>,
        device: Device,
        session: u8,
        ui: &'a dyn Ui,
    ) -> Result<Client<'a>, Error> {
        *self.chan.link_mut() = ThpLink::new(link, ui.stop());
        self.session = session;
        let mut c = Client::new(Wire::Thp(self), ui);
        c.device = device;
        ready(&mut c, ASLEEP, true)?;
        Ok(c)
    }

    /// Lets go of the device: the channel stays good for
    /// [`Channel::resume`], as the device keeps it too.
    pub fn close(&mut self) {
        *self.chan.link_mut() = ThpLink::new(Box::new(link::Closed(self.kind)), None);
    }

    /// Whether the next answer must come at once ([`SILENCE`]) or may take
    /// as long as the user does. It ends with the first message.
    pub fn at_once(&mut self, yes: bool) {
        let l = self.chan.link_mut();
        l.within(yes.then_some(SILENCE));
        if !yes {
            l.stop = None;
        }
    }

    /// What it was opened over.
    pub fn kind(&self) -> link::Kind {
        self.kind
    }

    /// The name of the Trezor it was opened with, over Bluetooth.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Its session's number.
    pub fn session(&self) -> u8 {
        self.session
    }

    pub fn id(&self) -> u16 {
        self.chan.channel().channel_id()
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        *self.chan.channel().handshake_hash()
    }
}

/// Finds this computer's key and credential for the Trezor in the
/// handshake, or hands out a new key.
struct Lookup {
    creds: Vec<store::Credential>,
    fresh: Zeroizing<[u8; 32]>,
    /// The record used, if any.
    used: Option<usize>,
    payload: Vec<u8>,
}

impl CredentialStore for &mut Lookup {
    fn lookup<'a>(
        &mut self,
        ephemeral: &[u8],
        masked_static: &[u8],
        dest: &'a mut [u8],
    ) -> FoundCredential<'a> {
        self.used = self
            .creds
            .iter()
            .position(|c| credential_matches::<Backend>(&c.trezor, ephemeral, masked_static));
        let (key, credential): (&[u8; 32], Vec<u8>) = match self.used {
            Some(i) => {
                let c = &self.creds[i];
                let payload = proto::ThpHandshakeCompletionReqNoisePayload {
                    host_pairing_credential: Some(c.credential.clone()),
                }
                .encode_to_vec();
                (&c.host, payload)
            }
            None => (&self.fresh, Vec::new()),
        };
        self.payload = credential;
        let (k, rest) = dest.split_at_mut(32);
        k.copy_from_slice(key);
        let n = self.payload.len().min(rest.len());
        rest[..n].copy_from_slice(&self.payload[..n]);
        let k: &'a [u8] = k;
        FoundCredential {
            local_static_privkey: k.try_into().expect("32 bytes"),
            auth_credential: &rest[..n],
        }
    }
}

/// For the emulator test: the channel being paired, so it can read the
/// code over the debug link.
pub type PairingHook = Arc<Mutex<Option<(u16, [u8; 32])>>>;

/// The wallet to open on a new channel.
#[derive(Debug, Clone, Copy)]
pub struct Open {
    /// A session of the last channel that opened this wallet: tried first,
    /// as the Trezor moves them to the new one.
    pub moved: Option<(Fingerprint, u8)>,
    /// The number of a new session.
    pub free: u8,
}

/// Opens the channel on `link`, pairs if needed, and starts a session.
/// Without `wallet` the device need not have a seed.
pub fn open<'a>(
    link: Box<dyn Link>,
    pairings: &store::Store,
    host: &str,
    ui: &'a dyn Ui,
    hook: Option<&PairingHook>,
    wallet: Option<Open>,
) -> Result<Client<'a>, Error> {
    let config = blocking::Config {
        response_timeout: SLICE,
        // It opens its PIN screen, once. Never ask it anything while its
        // user types: a real Safe 7 closes that screen at every message.
        try_to_unlock: true,
        // Together over a minute, not acknowledged or told it is busy:
        // [`ASLEEP`] is to end the wait, not these.
        max_retransmissions: 45,
        max_busy_backoff: Duration::from_secs(3),
        protocol_version: |p| {
            let p = proto::ThpDeviceProperties::decode(p).ok()?;
            Some((
                u8::try_from(p.protocol_version_major?).ok()?,
                u8::try_from(p.protocol_version_minor?).ok()?,
            ))
        },
        ..Default::default()
    };
    ui.step("Starting an encrypted channel");
    let kind = link.kind();
    let name = link.name().map(str::to_string);
    let mut lookup = Lookup {
        creds: pairings.load(),
        fresh: random32(),
        used: None,
        payload: Vec::new(),
    };
    let mut opening =
        blocking::allocate::<Backend, _, _>(ThpLink::new(link, ui.stop()), &mut lookup, config)
            .map_err(thp_error)?;
    let props: proto::ThpDeviceProperties = decode(opening.device_properties())?;
    // The handshake waits while the Trezor is locked: it asks for its PIN.
    let since = Instant::now();
    let mut told = false;
    let chan = loop {
        match opening.handshake() {
            Ok(c) => break c,
            Err(HandshakeError::Timeout(o)) => {
                if ui.cancelled() {
                    return Err(Error::Cancelled);
                }
                if !told && since.elapsed() > HINT {
                    ui.prompt(Prompt::Unlock);
                    told = true;
                }
                opening = *o;
            }
            Err(HandshakeError::Failed(e)) => return Err(thp_error(e)),
        }
    };
    if told {
        ui.prompt(Prompt::Working);
    }
    let paired = match chan.channel().phase() {
        Phase::PairingCredential {
            handshake_pairing_state,
        } => Some(handshake_pairing_state.is_paired()),
        Phase::EncryptedTransport => None,
    };
    let mut client = Client::new(
        Wire::Thp(Box::new(Channel {
            chan,
            session: 0,
            kind,
            name: name.clone(),
        })),
        ui,
    );
    match paired {
        // Already in encrypted transport (autoconnect).
        None => {}
        // A credential was taken: the user confirms the connection.
        Some(true) if lookup.used.is_some() => {
            client.button = Prompt::Allow;
            ui.step("Showing it our pairing");
            channel(&mut client).at_once(true);
            client.call::<proto::Empty>(
                ty::THP_END_REQUEST,
                &proto::Empty {},
                ty::THP_END_RESPONSE,
            )?;
            end_pairing(&mut client);
            // To find it by the next time.
            let used = lookup.used.and_then(|i| lookup.creds.get(i));
            if let Some(c) = used.filter(|c| name.is_some() && c.name != name) {
                let _ = pairings.save(&store::Credential { name, ..c.clone() });
            }
        }
        _ => {
            let names = (host, name);
            pair(&mut client, &props, &lookup.fresh, pairings, names, hook)?;
        }
    }
    client.button = Prompt::Confirm;
    session(&mut client, wallet)?;
    Ok(client)
}

fn channel<'c>(client: &'c mut Client) -> &'c mut Channel {
    match &mut client.wire {
        Wire::Thp(c) => c,
        Wire::V1 { .. } => unreachable!("THP client"),
    }
}

fn end_pairing(client: &mut Client) {
    channel(client).chan.channel_mut().end_pairing();
}

/// Pairs with a code: the Trezor shows 6 digits, the user types them on
/// the signer, CPace proves both know them; then the Trezor issues a
/// credential for this computer's key. `names`: this computer's, for the
/// Trezor to show, and the Trezor's own over Bluetooth.
fn pair(
    client: &mut Client,
    props: &proto::ThpDeviceProperties,
    host_key: &Zeroizing<[u8; 32]>,
    pairings: &store::Store,
    (host, name): (&str, Option<String>),
    hook: Option<&PairingHook>,
) -> Result<(), Error> {
    if !props.pairing_methods.contains(&proto::PAIRING_CODE_ENTRY) {
        return Err(Error::Device(
            "the Trezor does not offer pairing with a code".into(),
        ));
    }
    client.button = Prompt::Allow;
    client.ui.step("Asking it to pair");
    channel(client).at_once(true);
    client.call::<proto::Empty>(
        ty::THP_PAIRING_REQUEST,
        &proto::ThpPairingRequest {
            host_name: host.into(),
            app_name: APP_NAME.into(),
        },
        ty::THP_PAIRING_REQUEST_APPROVED,
    )?;
    let commitment: proto::ThpCodeEntryCommitment = client.call(
        ty::THP_SELECT_METHOD,
        &proto::ThpSelectMethod {
            selected_pairing_method: proto::PAIRING_CODE_ENTRY,
        },
        ty::THP_CODE_ENTRY_COMMITMENT,
    )?;
    let challenge = random32();
    let trezor: proto::ThpCodeEntryCpaceTrezor = client.call(
        ty::THP_CODE_ENTRY_CHALLENGE,
        &proto::ThpCodeEntryChallenge {
            challenge: challenge.to_vec(),
        },
        ty::THP_CODE_ENTRY_CPACE_TREZOR,
    )?;
    let trezor_public: [u8; 32] = trezor
        .cpace_trezor_public_key
        .as_slice()
        .try_into()
        .map_err(|_| Error::Device("Trezor: bad pairing key".into()))?;
    let hh = channel(client).handshake_hash();
    if let Some(h) = hook {
        *h.lock().unwrap_or_else(|p| p.into_inner()) = Some((channel(client).id(), hh));
    }

    let code = typed_code(client)?;
    let code: Zeroizing<String> =
        Zeroizing::new(code.chars().filter(|c| !c.is_whitespace()).collect());
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        client.wire.cancel();
        return Err(Error::Device("the pairing code has 6 digits".into()));
    }
    client.prompt(Prompt::Working);
    client.ui.step("Checking the pairing code");
    let (host_public, shared) = cpace::cpace(code.as_bytes(), &hh, &trezor_public, &random32())
        .ok_or_else(|| Error::Device("Trezor: bad pairing key".into()))?;
    let secret: proto::ThpCodeEntrySecret = client.call(
        ty::THP_CODE_ENTRY_CPACE_HOST_TAG,
        &proto::ThpCodeEntryCpaceHostTag {
            cpace_host_public_key: host_public.to_vec(),
            tag: cpace::tag(&shared).to_vec(),
        },
        ty::THP_CODE_ENTRY_SECRET,
    )?;
    // The Trezor committed to its secret before seeing anything of ours,
    // and the code follows from it: both must check out.
    let committed: [u8; 32] = sha2::Digest::finalize(sha2::Digest::chain_update(
        sha2::Sha256::default(),
        &secret.secret,
    ))
    .into();
    let expected = format!("{:06}", cpace::code(&hh, &secret.secret, &challenge[..]));
    if committed[..] != commitment.commitment[..] || expected != *code {
        return Err(Error::Device(
            "the pairing code did not match: pair again".into(),
        ));
    }

    client.ui.step("Keeping the pairing");
    let issued: proto::ThpCredentialResponse = client.call(
        ty::THP_CREDENTIAL_REQUEST,
        &proto::ThpCredentialRequest {
            host_static_public_key: public_key::<Backend>(host_key).to_vec(),
            autoconnect: Some(false),
            credential: None,
        },
        ty::THP_CREDENTIAL_RESPONSE,
    )?;
    if let Ok(trezor) = <[u8; 32]>::try_from(issued.trezor_static_public_key.as_slice()) {
        // Not kept: the next connection pairs again (no harm done).
        let _ = pairings.save(&store::Credential {
            trezor,
            host: host_key.clone(),
            credential: issued.credential,
            name,
        });
    }
    client.call::<proto::Empty>(ty::THP_END_REQUEST, &proto::Empty {}, ty::THP_END_RESPONSE)?;
    end_pairing(client);
    Ok(())
}

/// The code as typed on the signer. The Trezor sends nothing meanwhile,
/// unless it is cancelled there: that, or a lost connection, ends the
/// question.
fn typed_code(client: &mut Client) -> Result<Zeroizing<String>, Error> {
    let (ui, wire) = (client.ui, &mut client.wire);
    let mut said = None;
    let code = ui.ask_while(Ask::PairingCode, &mut || {
        said = wire.poll(SLICE).transpose();
        said.is_some()
    });
    match (code, said) {
        (Ok(Some(code)), _) => Ok(code),
        (Ok(None), Some(Err(e))) => Err(e),
        (Ok(None), Some(Ok((ty::FAILURE, d)))) => Err(crate::client::failure(&decode(&d)?)),
        (Ok(None), _) => {
            client.wire.cancel();
            Err(Error::Device(
                "the Trezor stopped pairing: try again".into(),
            ))
        }
        (Err(e), _) => {
            client.wire.cancel();
            Err(e)
        }
    }
}

/// Its features, asked once: the first question on a channel, silent
/// altogether for `limit` it is given up. If it is locked, the next request
/// opens its PIN screen; nothing is sent meanwhile, as every message to a
/// real Safe 7 closes that screen.
fn ready(client: &mut Client, limit: Duration, wallet: bool) -> Result<(), Error> {
    channel(client).chan.link_mut().within(Some(limit));
    client.wire.send(ty::GET_FEATURES, &[])?;
    let until = Instant::now() + ANSWER;
    let features: proto::Features = loop {
        if client.ui.cancelled() {
            return Err(Error::Cancelled);
        }
        if Instant::now() > until {
            return Err(silent());
        }
        match channel(client).poll()? {
            #[cfg(feature = "emulator")]
            Some((ty::FEATURES, _))
                if UNANSWERED
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                    .is_ok() => {}
            Some((ty::FEATURES, d)) => break decode(&d)?,
            Some((ty::FAILURE, d)) => return Err(crate::client::failure(&decode(&d)?)),
            _ => {}
        }
    };
    channel(client).at_once(false);
    client.device = Device::from_features(features);
    crate::check_ready(&client.device, wallet)?;
    if client.device.features.unlocked == Some(false) {
        client.prompt(Prompt::Unlock);
    }
    Ok(())
}

/// Reads the features (no seed needed) and opens a wallet session (then
/// `Client::root` is set if it is the one moved here). Without `wallet`, a
/// device with no seed stays in the seedless session.
fn session(client: &mut Client, wallet: Option<Open>) -> Result<(), Error> {
    client.ui.step("Reading its firmware version");
    ready(client, SILENCE, wallet.is_some())?;
    if client.device.features.initialized != Some(true) {
        return Ok(());
    }
    client.ui.step("Opening the wallet");
    if let Some((want, n)) = wallet.and_then(|w| w.moved) {
        channel(client).session = n;
        match crate::btc::root_fingerprint(client, bitcoin::Network::Bitcoin) {
            Ok(root) if root == want => {
                client.root = Some(root);
                return Ok(());
            }
            Err(e) if e == Error::Cancelled || e == crate::air::closed() => return Err(e),
            // Not there any more: opened anew.
            _ => {}
        }
    }
    new_session(client, wallet.map_or(1, |w| w.free))
}

/// Opens a wallet as session `n` of the channel: with the passphrase typed
/// on the Trezor if it uses one.
pub fn new_session(client: &mut Client, n: u8) -> Result<(), Error> {
    let passphrase = client.device.features.passphrase_protection;
    channel(client).session = n;
    let mut create = |on_device: bool| {
        client.call::<proto::Empty>(
            ty::THP_CREATE_NEW_SESSION,
            &proto::ThpCreateNewSession {
                passphrase: None,
                on_device: on_device.then_some(true),
            },
            ty::SUCCESS,
        )?;
        Ok::<_, Error>(())
    };
    if let Some(on) = passphrase {
        return create(on);
    }
    // Locked, it does not say. Opening the standard wallet unlocks it; if
    // it uses a passphrase, that wallet's session is replaced.
    create(false)?;
    client.learn_passphrase()?;
    match client.device.features.passphrase_protection {
        Some(true) => new_session(client, n),
        Some(false) => Ok(()),
        None => Err(Error::Device(
            "the Trezor does not say whether it uses a passphrase: unlock it and try again".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_computers_name_is_fit_to_show() {
        for (computer, shown) in [
            ("SomePC", "SomePC"),
            ("somepc.home.lan", "somepc"),
            (" Some\u{7}PC\n", "SomePC"),
            ("", NO_NAME),
            (".local", NO_NAME),
            ("localhost.localdomain", NO_NAME),
            ("192.168.1.5", NO_NAME),
        ] {
            assert_eq!(host_name(Some(computer)), shown, "{computer:?}");
        }
        assert_eq!(host_name(None), NO_NAME);
        assert_eq!(host_name(Some(&"a".repeat(40))), "a".repeat(32));
        // Not cut within a character.
        assert_eq!(host_name(Some(&"€".repeat(11))).len(), 30);
    }
}
