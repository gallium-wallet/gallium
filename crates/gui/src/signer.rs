//! The main app's link to Gallium Signer: finds the signer next to this
//! executable, starts it, greets it, sends calls and hands back their
//! answers. Polled from the controller's timer; never blocks the UI thread
//! except when waiting for the last saves on exit.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use gallium_core::types::ScriptType;
use gallium_pipe::{ErrorCode, Event, Incoming, Reply, Request, Response, SignerProcess, VERSION};

const APP: &str = concat!("Gallium ", env!("CARGO_PKG_VERSION"));

/// Demo mode with the Ledger emulator: its port on this computer, passed
/// to the signer (set once, before the signer starts).
pub static LEDGER_EMULATOR: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

/// How long the signer may take to answer hello (first start of a large,
/// freshly signed binary can be slow on macOS).
const HELLO_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Never started (screenshots), or could not be started.
    Off(String),
    Starting,
    Ready,
    /// The session ended.
    Closed(String),
}

/// What a call was for, so its answer can be applied. Wallets are named by
/// file, which stays the same across signer restarts.
#[derive(Clone, Debug)]
pub enum Purpose {
    List,
    /// The key files the signer finds, for the wizard.
    KeyFiles,
    /// A key file's new password.
    KeyFilePassword,
    Create,
    /// Renaming or deleting a wallet file from the start screen.
    FileEdit,
    /// Opening a wallet for a new tab.
    Open {
        file: String,
    },
    /// Opening again after the signer restarted, for an existing tab.
    Reattach {
        file: String,
    },
    Save {
        file: String,
        version: u64,
    },
    Ignore,
    /// The signer's device and feature switches, for Settings.
    Switches,
    /// Turning one of them on or off.
    SetSwitch,
    Password {
        file: String,
    },
    Seed,
    Account {
        file: String,
    },
    Import {
        file: String,
        types: Vec<ScriptType>,
        compartment: u32,
    },
    /// More accounts of the wizard's seed, to look up.
    MoreAccounts {
        seed: gallium_pipe::SeedId,
        asked: Vec<gallium_pipe::AccountSpec>,
        /// Look all of them up, not only while there is history.
        every: bool,
    },
    /// A new key (Receive, wallet of private keys): shown once added.
    NewKey {
        file: String,
        script_type: ScriptType,
        compartment: u32,
        label: String,
    },
    /// For the message window `no` (`App::message_no`).
    Message {
        no: u64,
    },
    Address,
    Psbt {
        file: String,
    },
    /// A new watch-only wallet.
    CreateWatch,
    /// A seed typed (`typed`) or made on the signer for the wizard,
    /// on `chain`.
    WizardSeed {
        typed: bool,
        chain: gallium_core::types::Chain,
    },
    /// A wallet from what the signer keeps for the wizard (a seed, keys,
    /// or a multisig's seeds).
    CreateSeed,
    /// Private keys (or a brain wallet's phrase) entered on the signer:
    /// for a wallet, or (`sweep`) to move their coins.
    WizardKeys {
        brain: bool,
        sweep: bool,
        chain: gallium_core::types::Chain,
    },
    /// A SATSCARD read for the wizard's sweep.
    Satscard {
        chain: gallium_core::types::Chain,
    },
    /// A seed for key `row` of a multisig in the wizard.
    MsSeed {
        row: usize,
        chain: gallium_core::types::Chain,
    },
    /// The multisig key of the seed kept for `row`.
    MsKey {
        row: usize,
        seed: gallium_pipe::SeedId,
    },
    /// The multisig key of the hardware wallet of `row` (`device`, the
    /// row's device when asked).
    MsDevKey {
        row: usize,
        device: i32,
    },
    /// The signing test of a device (row `row` of its window).
    TestSigning {
        file: String,
        row: usize,
    },
    /// A brain wallet sweep, signed by the signer.
    SweepSign,
    /// More to watch in an open wallet.
    Watch {
        file: String,
    },
}

pub struct SignerLink {
    process: Option<SignerProcess>,
    state: State,
    hello: Option<u64>,
    started: Instant,
    /// Bring the window up once the session is ready.
    show_when_ready: bool,
    /// Open the signer's Settings once it is ready.
    settings_when_ready: bool,
    pending: HashMap<u64, Purpose>,
    /// Calls made before the session was ready.
    queued: Vec<(Request, Purpose)>,
    /// Answers for calls that will never be answered (session ended).
    lost: Vec<(Purpose, Response)>,
    /// Set when a new session becomes ready: open wallets must be opened
    /// again in it. The controller clears it.
    pub fresh_session: bool,
    /// Set when a session ends: its wallet ids mean nothing any more (the
    /// next session numbers wallets from 1 again). The controller clears it.
    pub session_ended: bool,
    /// Set when a window of the signer wants to come to the front: to be
    /// answered with [`SignerLink::give_front`]. The controller clears it.
    pub wants_front: bool,
    /// Never start the signer (headless screenshots).
    disabled: bool,
}

/// Where one of our other programs (`gallium-signer`, `gallium-bluetooth`)
/// is: in its `bundle` inside the app bundle on macOS, next to this
/// executable elsewhere. Debug builds may override it with the variable
/// `var`.
fn locate(program: &str, bundle: &str, var: &str) -> Result<PathBuf, String> {
    if cfg!(debug_assertions)
        && let Some(p) = std::env::var_os(var)
    {
        return Ok(p.into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("no directory for this executable")?;
    let name = format!("{program}{}", std::env::consts::EXE_SUFFIX);
    let mut candidates = Vec::new();
    if cfg!(target_os = "macos") {
        candidates.push(
            dir.join("../Helpers")
                .join(bundle)
                .join("Contents/MacOS")
                .join(&name),
        );
    }
    candidates.push(dir.join(&name));
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} not found next to {}", exe.display()))
}

/// Starts the program that uses Bluetooth.
fn start_radio(window: Option<&str>) -> std::io::Result<gallium_pipe::radio::Started> {
    let exe = locate(
        "gallium-bluetooth",
        "Gallium Bluetooth.app",
        "GALLIUM_BLUETOOTH",
    )
    .map_err(std::io::Error::other)?;
    gallium_pipe::radio::start(&exe, window)
}

fn gone(message: &str) -> Response {
    Response::Error {
        code: ErrorCode::Failed,
        message: message.into(),
    }
}

impl SignerLink {
    pub fn new() -> SignerLink {
        SignerLink {
            process: None,
            state: State::Off("not started".into()),
            hello: None,
            started: Instant::now(),
            show_when_ready: false,
            settings_when_ready: false,
            pending: HashMap::new(),
            queued: Vec::new(),
            lost: Vec::new(),
            fresh_session: false,
            wants_front: false,
            session_ended: false,
            disabled: false,
        }
    }

    pub fn start(&mut self) {
        self.stop();
        // Set only by `--ledger-emulator` (demo builds).
        let port = LEDGER_EMULATOR.get().map(u16::to_string);
        let extra: Vec<&str> = match &port {
            Some(p) => vec!["--ledger-emulator", p.as_str()],
            None => Vec::new(),
        };
        let spawned =
            locate("gallium-signer", "Gallium Signer.app", "GALLIUM_SIGNER").and_then(|exe| {
                SignerProcess::spawn_with(&exe, APP, &extra, start_radio)
                    .map_err(|e| format!("{}: {e}", exe.display()))
            });
        match spawned {
            Ok(p) => {
                // `spawn` sent hello as call 1.
                self.hello = Some(1);
                self.process = Some(p);
                self.started = Instant::now();
                self.state = State::Starting;
            }
            Err(e) => {
                eprintln!("gallium: signer: {e}");
                self.state = State::Off(e);
                self.drop_all("the signer is not running");
            }
        }
    }

    /// Ends the session: the signer quits (killed if it does not).
    pub fn stop(&mut self) {
        self.process = None;
        self.hello = None;
        self.drop_all("the signer was stopped");
    }

    fn drop_all(&mut self, why: &str) {
        let pending = std::mem::take(&mut self.pending);
        let queued = std::mem::take(&mut self.queued);
        self.lost.extend(
            pending
                .into_values()
                .chain(queued.into_iter().map(|(_, p)| p))
                .map(|p| (p, gone(why))),
        );
    }

    /// Screenshots: calls fail instead of starting a signer.
    pub fn disable(&mut self) {
        self.disabled = true;
    }

    pub fn ready(&self) -> bool {
        self.state == State::Ready
    }

    /// Starts the signer unless it is running or starting.
    pub fn ensure_started(&mut self) {
        if !self.disabled && matches!(self.state, State::Off(_) | State::Closed(_)) {
            self.start();
        }
    }

    /// Sends a call, or queues it until the signer is ready, starting the
    /// signer if it is not running. If it cannot start, the call fails
    /// through `poll`.
    pub fn call(&mut self, req: Request, purpose: Purpose) {
        self.ensure_started();
        // It may be answered on the device.
        self.yield_focus();
        match self.state {
            State::Ready => {
                let id = self.process.as_mut().and_then(|p| p.client.send(req));
                match id {
                    Some(id) => {
                        self.pending.insert(id, purpose);
                    }
                    None => self.lost.push((purpose, gone("the signer is not running"))),
                }
            }
            State::Starting => self.queued.push((req, purpose)),
            State::Off(_) | State::Closed(_) => {
                self.lost
                    .push((purpose, gone("the signer could not be started")));
            }
        }
    }

    /// Whether a save of `file` is on its way.
    pub fn saving(&self, file: &str) -> bool {
        self.pending
            .values()
            .chain(self.queued.iter().map(|(_, p)| p))
            .any(|p| matches!(p, Purpose::Save { file: f, .. } if f == file))
    }

    /// The answer to [`SignerLink::wants_front`].
    pub fn give_front(&mut self, token: Option<String>) {
        // Gone since: not started again for this.
        if self.state == State::Ready {
            self.call(Request::Front { token }, Purpose::Ignore);
        }
    }

    /// Opens the signer's Settings window, starting the signer if it is
    /// not running.
    pub fn show_settings(&mut self) {
        match &self.state {
            State::Ready => self.call(Request::ShowSettings, Purpose::Ignore),
            State::Starting => self.settings_when_ready = true,
            State::Off(_) | State::Closed(_) => {
                self.start();
                self.settings_when_ready = true;
            }
        }
    }

    /// Lets the signer take the focus from this app when it next asks:
    /// macOS 14 and later bring a program forward only when the active one
    /// yields to it.
    fn yield_focus(&self) {
        #[cfg(target_os = "macos")]
        if let (Some(p), Some(mtm)) = (&self.process, objc2::MainThreadMarker::new())
            && objc2::available!(macos = 14.0)
            && let Ok(pid) = i32::try_from(p.pid())
            && let Some(signer) =
                objc2_app_kit::NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
        {
            objc2_app_kit::NSApplication::sharedApplication(mtm)
                .yieldActivationToApplication(&signer);
        }
    }

    /// Shows the device window, starting the signer if it is not running.
    pub fn show(&mut self) {
        match &self.state {
            State::Ready => self.call(Request::Show, Purpose::Ignore),
            State::Starting => self.show_when_ready = true,
            State::Off(_) | State::Closed(_) => {
                self.start();
                self.show_when_ready = true;
            }
        }
    }

    fn end(&mut self, why: String) {
        if !matches!(self.state, State::Closed(_)) {
            eprintln!("gallium: signer: {why}");
        }
        self.state = State::Closed(why.clone());
        self.process = None;
        self.hello = None;
        self.session_ended = true;
        self.drop_all(&format!("the signer closed ({why})"));
    }

    /// Handles what the signer sent since the last call. Returns whether
    /// the state changed, and the answered calls.
    pub fn poll(&mut self) -> (bool, Vec<(Purpose, Response)>) {
        let before = self.state.clone();
        let mut done = std::mem::take(&mut self.lost);
        while let Some(m) = self.process.as_ref().and_then(|p| p.client.try_recv()) {
            match m {
                Incoming::Msg(Reply::Response { id, res }) => {
                    if Some(id) == self.hello {
                        self.hello_answer(res);
                    } else if let Some(p) = self.pending.remove(&id) {
                        let fatal = match &res {
                            Response::Error {
                                code: ErrorCode::Protocol | ErrorCode::Version,
                                message,
                            } => Some(format!("refused: {message}")),
                            _ => None,
                        };
                        done.push((p, res));
                        if let Some(why) = fatal {
                            self.end(why);
                        }
                    }
                }
                Incoming::Msg(Reply::Event {
                    event: Event::Closing,
                }) => self.end("switched off on the device".into()),
                // Turned on or off in the signer's Settings: show it in ours.
                Incoming::Msg(Reply::Event {
                    event: Event::SwitchesChanged,
                }) => self.call(Request::Switches, Purpose::Switches),
                Incoming::Msg(Reply::Event {
                    event: Event::WantsFront,
                }) => self.wants_front = true,
                // Taken by the relay before it gets here.
                Incoming::Msg(Reply::Radio { .. }) => {}
                Incoming::End(why) => {
                    self.end(why.unwrap_or_else(|| "the signer exited".into()));
                }
            }
        }
        if self.state == State::Starting && self.started.elapsed() > HELLO_TIMEOUT {
            self.end("the signer did not answer".into());
        }
        done.append(&mut self.lost);
        (self.state != before, done)
    }

    fn hello_answer(&mut self, res: Response) {
        self.hello = None;
        match res {
            Response::Hello { version, .. } if version == VERSION => {
                self.state = State::Ready;
                self.fresh_session = true;
                for (req, p) in std::mem::take(&mut self.queued) {
                    self.call(req, p);
                }
                if std::mem::take(&mut self.show_when_ready) {
                    self.call(Request::Show, Purpose::Ignore);
                }
                if std::mem::take(&mut self.settings_when_ready) {
                    self.call(Request::ShowSettings, Purpose::Ignore);
                }
            }
            Response::Hello { version, .. } => self.end(format!(
                "protocol version {version}, this app speaks {VERSION}"
            )),
            Response::Error { message, .. } => self.end(format!("refused: {message}")),
            _ => self.end("unexpected answer to hello".into()),
        }
    }

    /// Waits (blocking, at most `limit`) until no save is pending; returns
    /// everything answered meanwhile. For quitting.
    pub fn finish_saves(&mut self, limit: Duration) -> Vec<(Purpose, Response)> {
        let until = Instant::now() + limit;
        let mut out = Vec::new();
        loop {
            let (_, mut done) = self.poll();
            out.append(&mut done);
            let saving = self
                .pending
                .values()
                .chain(self.queued.iter().map(|(_, p)| p))
                .any(|p| matches!(p, Purpose::Save { .. }));
            if !saving || Instant::now() >= until || self.process.is_none() {
                return out;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Status bar text and whether it is good news.
    pub fn status(&self) -> (bool, String) {
        match &self.state {
            State::Off(_) => (false, "Signer not running".into()),
            State::Starting => (true, "Signer starting…".into()),
            State::Ready => (true, "Signer ready".into()),
            State::Closed(why) => (false, format!("Signer closed: {why}")),
        }
    }
}
