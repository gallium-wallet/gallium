//! Locks a process down at start and reports what the OS actually enforces.
//!
//! [`lock_down`] runs first thing in `main`, before any thread, window or
//! file exists:
//!
//! | | macOS | Linux | Windows |
//! |---|---|---|---|
//! | Signer: no network | Seatbelt profile (`deny network*`) | seccomp: only `AF_UNIX` sockets (the display needs them), no `io_uring` | not enforced (no network code; said so) |
//! | Signer: no programs | Seatbelt `deny process-exec* process-fork` | seccomp: no `execve`/`execveat` | – |
//! | Signer: writes only to its folders ([`allow_writes`]) and drives | Seatbelt `deny file-write*`; on drives only in `Gallium Keys` | Landlock, where the kernel has it (5.19) | – |
//! | Not debuggable by the same user | hardened runtime (code signature) + `PT_DENY_ATTACH` | not dumpable (closes `/proc/<pid>/mem`, ptrace) | no extension points, no remote or low-label DLLs (same-user reads stay possible) |
//! | No core dumps | `RLIMIT_CORE` 0 | `RLIMIT_CORE` 0 | – |
//!
//! `gallium-bluetooth` gets what the signer gets, but on Linux it writes no
//! files at all and reads no home folders or drives, and on macOS its profile is stricter: all is denied but
//! Bluetooth, the user's files too (and drawing, when it shows its window).
//!
//! The app has a sandbox on macOS (`APP_PROFILE`): TCP, its settings file,
//! files it knows at the top of drives, its window; no other files, no
//! programs. Elsewhere it gets no file or network sandbox yet. `gallium-launcher`,
//! which starts them all (`spawn`, `launch`), cannot have one: sandboxes are
//! inherited by child processes.
//!
//! [`self_check`] then tests what holds (a socket the OS must refuse, a
//! program it must not start, the process flags) for the signer's
//! self-check screen, and names the system's locks: Seatbelt, seccomp,
//! Landlock, and AppArmor or SELinux (`policy.rs`). [`config_base`] finds the per-user configuration
//! folder from the OS account, not from environment variables the parent
//! process could set.
//!
//! [`computer`] says whether the computer itself started with Secure Boot,
//! and whether a Mac's System Integrity Protection is on.
//!
//! [`Wiping`], the allocator of both processes, zeroes memory when it is
//! freed.
//!
//! Besides the OS bindings (`camera`, `nfc`), this is the only Gallium crate
//! with `unsafe` code: each block is one OS call with its arguments checked here, or part of
//! the allocator.

use std::path::PathBuf;
use std::sync::Mutex;

mod computer;
#[cfg(target_os = "macos")]
mod input;
#[cfg(target_os = "linux")]
mod landlock;
pub mod launch;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod listen;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "linux")]
mod policy;
mod say;
pub mod spawn;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_front;
mod wipe;

pub use computer::{Protection, computer};
pub use say::{fail, say, use_console};
#[cfg(unix)]
pub use unix::Unseen;
#[cfg(windows)]
pub use windows_front::{allow_front, bring_front, first};
pub use wipe::Wiping;

/// Which process is being locked down.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// The signer: keys, wallet files; never network, never programs.
    Signer,
    /// The main app: network, no keys.
    App,
    /// `gallium-launcher`: no sandbox, as what it starts would inherit it.
    Launcher,
    /// `gallium-bluetooth`: the radio; no keys, no network, no programs,
    /// and on macOS no files of the user's.
    Bluetooth,
    /// The same with a window: on macOS its sandbox lets it draw one.
    BluetoothWindow,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Enforced by the OS (tested where it can be).
    On,
    /// Partly enforced; the detail says what is missing.
    Partial,
    /// Not enforced.
    Off,
    /// An extra this system does not have or use; nothing is missing that
    /// Gallium counts on.
    Unused,
}

#[derive(Clone, Debug)]
pub struct Check {
    pub name: &'static str,
    pub state: State,
    pub detail: String,
}

impl Check {
    fn new(name: &'static str, state: State, detail: impl Into<String>) -> Check {
        Check {
            name,
            state,
            detail: detail.into(),
        }
    }
}

/// The signer's own folders, for [`lock_down`].
static OWN_FOLDERS: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();

/// The folders the signer keeps its files in, set before [`lock_down`]:
/// besides drives, the only ones it can then write to (macOS, and Linux
/// where the kernel has Landlock; on Windows nothing changes).
pub fn allow_writes(own: Vec<PathBuf>) {
    let _ = OWN_FOLDERS.set(own);
}

static SCREEN_READERS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Whether the signer may be reached by screen readers, set before
/// [`lock_down`] (without it: yes). Linux only: they come over D-Bus, so
/// without them the signer offers its text to no program, and where the
/// kernel can hold it to that it connects to no local service but its
/// window and card readers.
pub fn screen_readers(on: bool) {
    let _ = SCREEN_READERS.set(on);
}

/// Whether this process's sandbox lets it write at `path`. A place for
/// drives that did not exist at [`lock_down`] stays closed to it.
pub fn may_write(path: &std::path::Path) -> bool {
    #[cfg(target_os = "linux")]
    return landlock::may_write(path);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        true
    }
}

/// What `lock_down` did, step by step: `Err` is why a step failed.
static APPLIED: Mutex<Vec<(&'static str, Result<(), String>)>> = Mutex::new(Vec::new());

fn applied(step: &'static str, r: Result<(), String>) {
    if let Err(e) = &r {
        eprintln!("gallium: lock-down step {step} failed: {e}");
    }
    APPLIED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((step, r));
}

/// Whether `lock_down` applied `step` (`None`: not attempted).
fn was_applied(step: &str) -> Option<Result<(), String>> {
    APPLIED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|(s, _)| *s == step)
        .map(|(_, r)| r.clone())
}

/// Applies every protection for `role` this OS has. Call it once, first
/// thing in `main`. Failures are logged and show up in [`self_check`];
/// the process carries on (a missing protection is reported, not hidden).
#[cfg(feature = "emulator")]
static LOOPBACK: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

/// One exception to the signer's "no network", set before [`lock_down`]:
/// outgoing TCP to `127.0.0.1:port` and nothing else (the Ledger emulator
/// in demo mode). macOS only; elsewhere the sandbox stays as it is. Only
/// in demo builds (feature `emulator`): release builds have no exception.
#[cfg(feature = "emulator")]
pub fn allow_loopback_port(port: u16) {
    let _ = LOOPBACK.set(port);
}

/// The loopback port allowed, if any (never, without feature `emulator`).
pub fn loopback_port() -> Option<u16> {
    #[cfg(feature = "emulator")]
    return LOOPBACK.get().copied();
    #[cfg(not(feature = "emulator"))]
    None
}

pub fn lock_down(role: Role) {
    if role == Role::App {
        computer::ask();
    }
    #[cfg(unix)]
    applied("no-core-dumps", unix::no_core_dumps());
    #[cfg(target_os = "macos")]
    {
        if !matches!(role, Role::App | Role::Launcher) {
            applied("deny-attach", macos::deny_attach());
        }
        match role {
            Role::Signer => {
                macos::no_autofill();
                // Without rules for files the rest still holds.
                let own = OWN_FOLDERS.get().map_or(&[][..], |v| v);
                let writes = macos::signer_writes(own);
                let done = macos::sandbox(writes.as_deref().ok());
                applied("files", writes.and(done.clone()));
                applied("sandbox", done);
            }
            Role::Bluetooth => applied("sandbox", macos::bluetooth_sandbox(false)),
            Role::BluetoothWindow => applied("sandbox", macos::bluetooth_sandbox(true)),
            Role::App => applied("sandbox", macos::app_sandbox()),
            Role::Launcher => {}
        }
    }
    #[cfg(target_os = "linux")]
    {
        applied("not-dumpable", linux::not_dumpable());
        policy::ask_first();
        if !matches!(role, Role::App | Role::Launcher) {
            linux::no_shader_cache();
        }
        match role {
            Role::App | Role::Launcher => {}
            Role::Signer => {
                let sockets = match SCREEN_READERS.get() {
                    Some(false) => {
                        linux::no_bus();
                        Some(linux::needed_sockets())
                    }
                    _ => None,
                };
                applied(
                    "files",
                    match OWN_FOLDERS.get() {
                        Some(own) if !own.is_empty() => {
                            landlock::restrict_writes(own, &DRIVES, sockets.as_ref())
                        }
                        _ => Err("no folder of its own to write to".into()),
                    },
                )
            }
            Role::Bluetooth | Role::BluetoothWindow => {
                // X11's key, without which there is no window there.
                let cookie = std::env::var_os("XAUTHORITY")
                    .map(PathBuf::from)
                    .or_else(|| Some(unix::account_home()?.join(".Xauthority")));
                applied(
                    "files",
                    landlock::restrict_all(&SYSTEM_FOLDERS, cookie.as_deref()),
                );
            }
        }
        if !matches!(role, Role::App | Role::Launcher) {
            applied("sandbox", linux::seccomp());
        }
    }
    #[cfg(windows)]
    {
        let _ = role;
        applied("mitigations", windows::mitigations());
    }
}

/// Whether [`lock_down`] put this process in its sandbox.
pub fn sandboxed() -> bool {
    matches!(was_applied("sandbox"), Some(Ok(())))
}

/// What keeps the app away from the signer's files, for its Settings:
/// AppArmor or SELinux on Linux, its sandbox on macOS. None on Windows.
pub fn app_policy() -> Option<Check> {
    #[cfg(target_os = "macos")]
    return Some(app_files_check());
    #[cfg(target_os = "linux")]
    return Some(policy::check());
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    None
}

/// What holds right now, for the self-check screen.
pub fn self_check(role: Role) -> Vec<Check> {
    let mut out = Vec::new();
    if role != Role::App {
        out.push(network_check());
        out.push(programs_check());
    }
    #[cfg(target_os = "macos")]
    if role == Role::App {
        out.push(app_files_check());
        out.push(programs_check());
    }
    #[cfg(target_os = "linux")]
    if role != Role::App {
        out.push(files_check(role));
    }
    #[cfg(target_os = "linux")]
    if role == Role::Signer {
        out.push(services_check());
    }
    #[cfg(target_os = "macos")]
    if role == Role::Signer {
        out.push(signer_files_check());
    }
    #[cfg(target_os = "macos")]
    if matches!(role, Role::Bluetooth | Role::BluetoothWindow) {
        out.push(files_check());
    }
    out.push(debug_check());
    #[cfg(unix)]
    out.push(unix::core_dump_check());
    // Below what was tested: the system's locks behind it, by name.
    #[cfg(target_os = "macos")]
    {
        out.push(match was_applied("sandbox") {
            Some(Ok(())) => Check::new("Seatbelt", State::On, "macOS's sandbox is on."),
            Some(Err(e)) => Check::new("Seatbelt", State::Off, format!("Could not turn on: {e}.")),
            None => Check::new("Seatbelt", State::Off, "Not turned on."),
        });
    }
    #[cfg(target_os = "linux")]
    {
        if role != Role::App {
            out.push(linux::seccomp_check());
        }
        if role != Role::App {
            out.push(match (was_applied("files"), landlock::abi()) {
                (Some(Ok(())), Ok(v)) => {
                    Check::new("Landlock", State::On, format!("On (version {v})."))
                }
                (Some(Err(e)), _) | (_, Err(e)) => {
                    Check::new("Landlock", State::Off, format!("Off: {e}."))
                }
                (None, Ok(_)) => Check::new("Landlock", State::Off, "Not turned on."),
            });
        }
        out.push(policy::check());
    }
    out
}

fn network_check() -> Check {
    const NAME: &str = "Network";
    if cfg!(windows) {
        return Check::new(
            NAME,
            State::Off,
            "Not blocked by Windows. It has no network code.",
        );
    }
    // Binding to loopback sends nothing anywhere, yet a sandbox without
    // network must refuse it.
    let udp = std::net::UdpSocket::bind("127.0.0.1:0");
    let tcp = std::net::TcpListener::bind("127.0.0.1:0");
    match (udp, tcp) {
        (Err(_), Err(_)) => Check::new(
            NAME,
            State::On,
            match loopback_port() {
                Some(p) => format!(
                    "Blocked by the OS: a test socket was refused. Allowed: only 127.0.0.1:{p} (the Ledger emulator, demo mode)."
                ),
                None => "Blocked by the OS: a test socket was refused.".into(),
            },
        ),
        _ => Check::new(
            NAME,
            State::Off,
            "Not blocked: the OS allowed a test socket.",
        ),
    }
}

fn programs_check() -> Check {
    const NAME: &str = "Other programs";
    if cfg!(windows) {
        return Check::new(
            NAME,
            State::Off,
            "Not blocked by Windows. It starts no programs.",
        );
    }
    let probe = if cfg!(target_os = "macos") {
        "/usr/bin/true"
    } else {
        "/bin/true"
    };
    match std::process::Command::new(probe)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        #[cfg(target_os = "macos")]
        Err(_) if !macos::opening_denied() => Check::new(
            NAME,
            State::Partial,
            "Starting one is blocked, but not having macOS open one.",
        ),
        Err(_) => Check::new(
            NAME,
            State::On,
            if cfg!(target_os = "macos") {
                "Blocked by the OS: a test program was refused, and macOS opens none for it."
            } else {
                "Blocked by the OS: a test program was refused."
            },
        ),
        Ok(_) => Check::new(NAME, State::Off, "Not blocked: a test program started."),
    }
}

/// The app: the user's home folder and the wallets' must be closed to it.
#[cfg(target_os = "macos")]
fn app_files_check() -> Check {
    const NAME: &str = "Files";
    use std::io::ErrorKind::{NotFound, PermissionDenied};
    let error = |dir: Option<PathBuf>| std::fs::read_dir(dir?).err().map(|e| e.kind());
    let wallets = config_base().map(|b| b.join("Gallium/wallets"));
    let folders = match (error(unix::account_home()), error(wallets)) {
        (Some(PermissionDenied), Some(PermissionDenied)) => {
            Some("your home folder or the wallets folder")
        }
        // Not made yet: Gallium has not kept a wallet here.
        (Some(PermissionDenied), Some(NotFound)) => Some("your home folder"),
        _ => None,
    };
    if let Some(f) = folders {
        return Check::new(
            NAME,
            State::On,
            format!("Protected: macOS does not let this app into {f} (it just tried)."),
        );
    }
    let why = match was_applied("sandbox") {
        Some(Err(e)) => format!("Not kept from your files: {e}."),
        _ => "Not kept from your files by macOS.".into(),
    };
    Check::new(NAME, State::Off, why)
}

/// Whether the signer is kept from writing where macOS would start it
/// something, or anywhere else in the home folder.
#[cfg(target_os = "macos")]
fn signer_files_check() -> Check {
    const NAME: &str = "Files";
    let refused = unix::account_home().is_some_and(|h| {
        ["gallium-test", "Library/LaunchAgents/gallium-test"]
            .iter()
            .all(|f| macos::writing_denied(&h.join(f)))
    });
    match was_applied("files") {
        Some(Ok(())) if refused => Check::new(
            NAME,
            State::On,
            "Writes only to its own folders and to key files on drives: macOS refuses it your home folder.",
        ),
        Some(Err(e)) => Check::new(
            NAME,
            State::Off,
            format!("It can write wherever you can: {e}."),
        ),
        _ => Check::new(NAME, State::Off, "It can write wherever you can."),
    }
}

/// `gallium-bluetooth`: the folder of everyone's home folders must be
/// closed to it.
#[cfg(target_os = "macos")]
fn files_check() -> Check {
    const NAME: &str = "Files";
    match std::fs::read_dir("/Users") {
        Err(_) => Check::new(
            NAME,
            State::On,
            "Blocked by the OS: home folders were refused.",
        ),
        Ok(_) => Check::new(NAME, State::Off, "Not blocked: home folders can be read."),
    }
}

/// The signer and `gallium-bluetooth`: a new file in the user's home folder
/// must be refused.
#[cfg(target_os = "linux")]
fn files_check(role: Role) -> Check {
    const NAME: &str = "Files";
    let only = match role {
        Role::Signer => "Writes only to its own folders and to drives",
        _ => "Reads no home folders or drives, writes no files",
    };
    let reads = role != Role::Signer;
    let refused = unix::account_home()
        .is_some_and(|h| landlock::refused_in(&h) && !(reads && std::fs::read_dir(&h).is_ok()));
    let can = if reads { "read and write" } else { "write" };
    match was_applied("files") {
        Some(Ok(())) if refused && landlock::abi().is_ok_and(|v| v < 3) => Check::new(
            NAME,
            State::Partial,
            format!("{only}, but this Linux kernel lets it empty other files."),
        ),
        Some(Ok(())) if refused => Check::new(
            NAME,
            State::On,
            match role {
                Role::Signer => format!("{only}: a test file elsewhere was refused."),
                _ => format!("{only}: your home folder was refused."),
            },
        ),
        Some(Err(e)) => Check::new(
            NAME,
            State::Off,
            format!("It can {can} wherever you can: {e}."),
        ),
        _ => Check::new(NAME, State::Off, format!("It can {can} wherever you can.")),
    }
}

/// The signer: whether it is kept from D-Bus, tried.
#[cfg(target_os = "linux")]
fn services_check() -> Check {
    const NAME: &str = "Desktop services";
    if SCREEN_READERS.get() != Some(&false) {
        return Check::new(
            NAME,
            State::Unused,
            "Not blocked: screen readers need them to read this signer aloud.",
        );
    }
    match linux::bus_refused() {
        Some(true) => Check::new(
            NAME,
            State::On,
            "Blocked by the OS: D-Bus, over which programs ask each other for things, was refused.",
        ),
        Some(false) => Check::new(
            NAME,
            State::Partial,
            "The signer uses none, but this Linux kernel cannot block them (Landlock version 9 needed).",
        ),
        None => Check::new(NAME, State::Unused, "This system has no D-Bus."),
    }
}

fn debug_check() -> Check {
    const NAME: &str = "Memory and debugging";
    #[cfg(target_os = "macos")]
    {
        macos::debug_check(NAME)
    }
    #[cfg(target_os = "linux")]
    {
        linux::debug_check(NAME)
    }
    #[cfg(windows)]
    {
        windows::debug_check(NAME)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Check::new(NAME, State::Off, "No protection on this OS.")
    }
}

/// The per-user configuration folder, from the OS account rather than the
/// environment: `~/Library/Application Support` on macOS, `~/.config`
/// elsewhere on Unix (not `$XDG_CONFIG_HOME`), the Roaming AppData known
/// folder on Windows.
pub fn config_base() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        unix::account_home().map(|h| h.join("Library/Application Support"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        unix::account_home().map(|h| h.join(".config"))
    }
    #[cfg(windows)]
    {
        windows::roaming_app_data()
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// What `gallium-bluetooth` may read on Linux: libraries, fonts, graphics
/// drivers and settings of the system's; no home folders, no drives.
#[cfg(target_os = "linux")]
const SYSTEM_FOLDERS: [&str; 17] = [
    "/bin",
    "/etc",
    "/gnu",
    "/lib",
    "/lib32",
    "/lib64",
    "/nix",
    "/opt",
    "/proc",
    "/run/current-system",
    "/run/dbus",
    "/run/opengl-driver",
    "/sbin",
    "/sys",
    "/usr",
    "/var/cache",
    "/var/lib",
];

/// Where Linux mounts drives.
const DRIVES: [&str; 3] = ["/media", "/run/media", "/mnt"];

/// The top folders of mounted drives, as the OS lists them: macOS
/// `/Volumes/*` but what the Finder does not show (Recovery, Time Machine's
/// folders, which no program may look at), Windows' drive letters, Linux's `/media/<user>/*`,
/// `/run/media/<user>/*`, `/media/*` and `/mnt/*` (but `/media/<user>`,
/// which only holds the drives). The system's own disk may be among them
/// (macOS lists it in `/Volumes` too).
pub fn drives() -> Vec<PathBuf> {
    fn children(dir: &std::path::Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect()
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    if cfg!(target_os = "macos") {
        roots = children(std::path::Path::new("/Volumes"));
        #[cfg(target_os = "macos")]
        roots.retain(|r| !macos::hidden_volume(r));
    } else if cfg!(windows) {
        for l in b'A'..=b'Z' {
            roots.push(PathBuf::from(format!("{}:\\", l as char)));
        }
    } else {
        let [media, run_media, mnt] = DRIVES;
        for base in [media, run_media] {
            for p in children(std::path::Path::new(base)) {
                roots.extend(children(&p));
                if is_mounted(&p) {
                    roots.push(p);
                }
            }
        }
        roots.extend(children(std::path::Path::new(mnt)));
    }
    roots.into_iter().filter(|r| r.is_dir()).collect()
}

/// [`drives`] but the system's own disk, each once.
pub fn other_drives() -> Vec<PathBuf> {
    let mut seen = Vec::new();
    drives()
        .into_iter()
        .filter(|d| !is_system_drive(d))
        .filter(|d| {
            let c = d.canonicalize().unwrap_or_else(|_| d.clone());
            let new = !seen.contains(&c);
            seen.push(c);
            new
        })
        .collect()
}

/// Whether another disk than its parent folder's is seen at `dir`.
#[cfg(unix)]
fn is_mounted(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let disk = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.dev()).ok();
    dir.parent().is_none_or(|up| disk(dir) != disk(up))
}
#[cfg(not(unix))]
fn is_mounted(_dir: &std::path::Path) -> bool {
    true
}

/// Whether `dir` is the system's own disk (its top folder is the root of
/// the file system, or Windows' `C:`).
pub fn is_system_drive(dir: &std::path::Path) -> bool {
    let c = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    c.parent().is_none()
        && (cfg!(not(windows))
            || c.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_ascii_uppercase()
                .starts_with("C:"))
}

/// The computer's name from the system, unchecked: it may be empty, or a
/// full network name.
pub fn computer_name() -> Option<String> {
    #[cfg(unix)]
    {
        unix::computer_name()
    }
    #[cfg(windows)]
    {
        windows::computer_name()
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Ends the process at once, successfully, from any thread. Unlike
/// `std::process::exit` it runs no cleanup of the C libraries: that crashes
/// when the main thread is drawing at that moment (seen in Mesa). What has to
/// be written must have been written.
#[cfg(unix)]
pub fn end_now() -> ! {
    // SAFETY: takes a number, touches no memory of ours, does not return.
    unsafe { libc::_exit(0) }
}

/// As on Unix: at once, no library's cleanup is run.
#[cfg(windows)]
pub fn end_now() -> ! {
    windows::end_now()
}

/// A program that gets input meant for others from the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub name: String,
    /// Part of the system itself.
    pub system: bool,
    pub keys: bool,
    pub mouse: bool,
}

/// See [`listeners`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listeners {
    pub named: Vec<Listener>,
    /// Processes more whose name the system does not give.
    pub nameless: usize,
}

impl Listeners {
    /// One line per program, and one for those without a name.
    pub fn text(&self) -> String {
        let mut lines: Vec<String> = self
            .named
            .iter()
            .map(|l| {
                let what = match (l.keys, l.mouse) {
                    (true, true) => "keyboard and mouse",
                    (true, false) => "keyboard",
                    (false, true) => "mouse",
                    (false, false) => "special keys or gestures",
                };
                let system = if l.system { " (part of macOS)" } else { "" };
                format!("• {}{system}: {what}", l.name)
            })
            .collect();
        match self.nameless {
            0 => {}
            n if lines.is_empty() => lines.push(format!("• {n} whose name macOS does not give")),
            n => lines.push(format!("• and {n} more whose name macOS does not give")),
        }
        if lines.is_empty() {
            lines.push("None found of the kind macOS tells of.".into());
        }
        lines.join("\n")
    }
}

/// The programs that have asked macOS for the input meant for others (event
/// taps), switched on now or not. Not all that can listen: macOS does not
/// tell of those that see the screen, use its accessibility interface or
/// read the keyboard itself. `None` on other systems.
pub fn listeners() -> Option<Listeners> {
    #[cfg(target_os = "macos")]
    return input::listeners();
    #[cfg(not(target_os = "macos"))]
    None
}

/// Keeps what is typed from the programs [`listeners`] finds, as long as it
/// is on (macOS; elsewhere nothing happens). It holds for the whole system:
/// only on while this process has the keyboard. From the main thread.
pub fn secure_typing(on: bool) {
    #[cfg(target_os = "macos")]
    input::secure_typing(on);
    #[cfg(not(target_os = "macos"))]
    let _ = on;
}

/// Calls `stop`, from a thread of its own, once this process floods the
/// system with messages (macOS; elsewhere never). A system library that is
/// refused something can ask for it again without end, and take the whole
/// Mac with it.
pub fn on_flood(stop: impl FnOnce() + Send + 'static) {
    #[cfg(target_os = "macos")]
    input::on_flood(stop);
    #[cfg(not(target_os = "macos"))]
    drop(stop);
}

/// The report as plain text (one line per check), for `--self-check`.
pub fn report_text(checks: &[Check]) -> String {
    checks
        .iter()
        .map(|c| {
            let mark = match c.state {
                State::On => "on     ",
                State::Partial => "partial",
                State::Off => "OFF    ",
                State::Unused => "–      ",
            };
            format!("{mark}  {}: {}\n", c.name, c.detail)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_computer_has_a_name() {
        let name = computer_name().unwrap();
        assert!(!name.is_empty() && !name.contains('\0'), "{name:?}");
    }

    #[test]
    fn config_base_comes_from_the_account() {
        let base = config_base().expect("a config folder");
        assert!(base.is_absolute(), "{}", base.display());
    }

    #[test]
    fn system_drive() {
        let tmp = std::env::temp_dir();
        assert!(!is_system_drive(&tmp), "{}", tmp.display());
        #[cfg(unix)]
        assert!(is_system_drive(std::path::Path::new("/")));
        // A plain folder is no drive.
        #[cfg(unix)]
        {
            let dir = tmp.join(format!("gallium-mount-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            assert!(!is_mounted(&dir) && is_mounted(std::path::Path::new("/")));
            let _ = std::fs::remove_dir(&dir);
        }
        // Every listed drive is a folder.
        assert!(drives().iter().all(|d| d.is_dir()));
    }

    #[test]
    fn checks_without_lock_down_report_off() {
        // Tests run unsandboxed: sockets and programs work.
        let checks = self_check(Role::Signer);
        assert_eq!(checks[0].name, "Network");
        assert_eq!(checks[0].state, State::Off);
        assert_eq!(checks[1].state, State::Off);
        // Nor does a lock count that is not this program's (a container's).
        assert!(
            checks
                .iter()
                .filter(|c| ["Seatbelt", "seccomp", "Landlock"].contains(&c.name))
                .all(|c| c.state == State::Off)
        );
    }
}
