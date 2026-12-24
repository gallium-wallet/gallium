//! The Trezor Host Protocol (Safe 7): an encrypted channel (Noise XX over
//! X25519, AES-GCM, SHA-256) built with Trezor's `trezor-thp`, the pairing
//! of this computer with the Trezor (a 6-digit code shown on the Trezor,
//! typed on the signer, checked with CPace), and sessions.
//!
//! The first connection pairs; the Trezor then issues a credential, kept in
//! the pairing file, and later connections present it (the user still
//! confirms each connection on the Trezor: no autoconnect).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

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

/// What the Trezor shows as asking to pair.
const HOST_NAME: &str = "Gallium Signer";
const APP_NAME: &str = "Gallium";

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

/// How long an answer to [`ty::GET_FEATURES`] may take before it is asked
/// again: a Safe 7 waking up acknowledges it and may never answer.
const ANSWER: Duration = Duration::from_secs(3);
/// How many times it is asked with no answer.
const ASKS: usize = 5;

/// How often a locked Trezor is asked whether it is unlocked by now.
const AGAIN: Duration = Duration::from_secs(1);

/// The first firmware that answers [`ty::GET_FEATURES`] without starting
/// over what it shows (its PIN screen).
const QUIETLY: (u32, u32, u32) = (2, 13, 0);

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
    /// Shared, for another handshake on the same connection.
    link: Arc<Mutex<Box<dyn Link>>>,
    /// Set while it should answer at once: when to give up, and how long
    /// it may be silent.
    until: Option<(Instant, Duration)>,
    /// ✕ on the signer, while the connection is being made: nothing on the
    /// Trezor to be cancelled yet.
    stop: Option<Arc<AtomicBool>>,
}

impl ThpLink {
    fn new(link: Arc<Mutex<Box<dyn Link>>>, stop: Option<Arc<AtomicBool>>) -> ThpLink {
        ThpLink {
            link,
            until: None,
            stop,
        }
    }

    fn link(&self) -> MutexGuard<'_, Box<dyn Link>> {
        self.link.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn within(&mut self, limit: Option<Duration>) {
        self.until = limit.map(|l| (Instant::now() + l, l));
    }
}

impl blocking::Link for ThpLink {
    type Error = Error;

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.link().write(packet)
    }

    fn read_packet(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        // In slices, for ✕ to be seen; an early `None` would have the message
        // sent again.
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let packet = self.link().read(left.min(SLICE))?;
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
        self.link().kind().packet_len()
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
        *self.chan.link_mut() = ThpLink::new(Arc::new(Mutex::new(link)), ui.stop());
        self.session = session;
        let mut c = Client::new(Wire::Thp(self), ui);
        c.device = device;
        ready(&mut c, ASLEEP, true)?;
        Ok(c)
    }

    /// Lets go of the device: the channel stays good for
    /// [`Channel::resume`], as the device keeps it too.
    pub fn close(&mut self) {
        *self.chan.link_mut() = ThpLink::new(
            Arc::new(Mutex::new(Box::new(link::Closed(self.kind)))),
            None,
        );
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

/// Opens the channel on `link`, pairs if needed, and starts a session.
pub fn open<'a>(
    link: Box<dyn Link>,
    pairings: &store::Store,
    ui: &'a dyn Ui,
    hook: Option<&PairingHook>,
    wallet: bool,
) -> Result<Client<'a>, Error> {
    let config = blocking::Config {
        response_timeout: SLICE,
        // It would open its PIN screen, over one its user types in already.
        try_to_unlock: false,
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
    let link = Arc::new(Mutex::new(link));
    let mut told = false;
    let (chan, props) = loop {
        let mut on = ThpLink::new(link.clone(), ui.stop());
        on.within(Some(SILENCE));
        let mut opening = blocking::allocate::<Backend, _, _>(on, &mut lookup, config.clone())
            .map_err(thp_error)?;
        let props: proto::ThpDeviceProperties = decode(opening.device_properties())?;
        let r = loop {
            match opening.handshake() {
                Ok(c) => break Ok(c),
                Err(HandshakeError::Timeout(o)) => opening = *o,
                Err(HandshakeError::Failed(e)) => break Err(e),
            }
        };
        match r {
            Ok(c) => break (c, props),
            Err(blocking::Error::Transport(TransportError::DeviceLocked)) => {
                if !told {
                    ui.prompt(Prompt::Unlock);
                    told = true;
                }
                pause(ui)?;
            }
            Err(e) => return Err(thp_error(e)),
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
        _ => pair(&mut client, &props, &lookup.fresh, pairings, name, hook)?,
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
/// credential for this computer's key.
fn pair(
    client: &mut Client,
    props: &proto::ThpDeviceProperties,
    host_key: &Zeroizing<[u8; 32]>,
    pairings: &store::Store,
    name: Option<String>,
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
            host_name: HOST_NAME.into(),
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

    let code = client
        .ui
        .ask(Ask::PairingCode)
        .inspect_err(|_| client.wire.cancel())?;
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

/// A moment before asking again; ✕ ends it.
fn pause(ui: &dyn Ui) -> Result<(), Error> {
    let until = Instant::now() + AGAIN;
    while Instant::now() < until {
        if ui.cancelled() {
            return Err(Error::Cancelled);
        }
        std::thread::sleep(SLICE);
    }
    Ok(())
}

/// Its features, asked again where no answer comes. Silent altogether for
/// `limit`, it is given up.
fn features(client: &mut Client, limit: Duration) -> Result<proto::Features, Error> {
    for _ in 0..ASKS {
        channel(client).chan.link_mut().within(Some(limit));
        client.wire.send(ty::GET_FEATURES, &[])?;
        let until = Instant::now() + ANSWER;
        while Instant::now() < until {
            if client.ui.cancelled() {
                return Err(Error::Cancelled);
            }
            match channel(client).poll()? {
                #[cfg(feature = "emulator")]
                Some((ty::FEATURES, _))
                    if UNANSWERED
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                        .is_ok() => {}
                Some((ty::FEATURES, d)) => return decode(&d),
                Some((ty::FAILURE, d)) => return Err(crate::client::failure(&decode(&d)?)),
                _ => {}
            }
        }
    }
    Err(silent())
}

/// Waits until its user has unlocked it. A request that needs it unlocked
/// would open its PIN screen, and start over one being typed in; asking for
/// its features leaves it alone.
fn ready(client: &mut Client, limit: Duration, wallet: bool) -> Result<(), Error> {
    let mut told = false;
    loop {
        client.device = Device::from_features(features(client, limit)?);
        crate::check_ready(&client.device, wallet)?;
        let locked = client.device.features.unlocked == Some(false);
        if !locked || client.device.firmware() < QUIETLY {
            break;
        }
        if !told {
            client.prompt(Prompt::Unlock);
            told = true;
        }
        pause(client.ui)?;
    }
    channel(client).at_once(false);
    if told {
        client.prompt(Prompt::Working);
    }
    Ok(())
}

/// Reads the features (no seed needed) and opens a wallet session. Without `wallet`, a
/// device with no seed stays in the seedless session.
fn session(client: &mut Client, wallet: bool) -> Result<(), Error> {
    client.ui.step("Reading its firmware version");
    ready(client, SILENCE, wallet)?;
    if client.device.features.initialized != Some(true) {
        return Ok(());
    }
    client.ui.step("Opening the wallet");
    new_session(client, 1)
}

/// Opens a wallet as session `n` of the channel: with the passphrase typed
/// on the Trezor if it uses one.
pub fn new_session(client: &mut Client, n: u8) -> Result<(), Error> {
    channel(client).session = n;
    let on_device = client.device.features.passphrase_protection == Some(true);
    client.call::<proto::Empty>(
        ty::THP_CREATE_NEW_SESSION,
        &proto::ThpCreateNewSession {
            passphrase: None,
            on_device: on_device.then_some(true),
        },
        ty::SUCCESS,
    )?;
    Ok(())
}
