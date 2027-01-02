//! macOS: Seatbelt profiles for the signer, the app and
//! `gallium-bluetooth`, `PT_DENY_ATTACH`, and the code signature's flags (hardened runtime) for the self-check.

use std::ffi::{CStr, CString, c_char, c_int, c_void};

use crate::{Check, State, was_applied};

/// Everything a GUI process needs stays allowed; the network and starting
/// other programs do not. The window server is reached over Mach ports,
/// not sockets, so `deny network*` leaves the window alone. Having macOS
/// open a program is denied like starting one ([`OPENING`]).
const SIGNER_PROFILE: &str = "\
(version 1)
(allow default)
(deny network*)
(deny process-exec*)
(deny process-fork)
(deny lsopen)
(deny appleevent-send)
";

/// No password AutoFill in this process, to call before its first window.
/// For any text field, not only passwords, AppKit opens its AutoFill helper, which
/// `SIGNER_SERVICES` refuses; it then tries again at once and without end,
/// moving the keyboard focus each time, until the whole Mac stops
/// responding. Nothing is written to the user's settings.
pub fn no_autofill() {
    use objc2_foundation::{NSDictionary, NSNumber, NSString, NSUserDefaults};
    let key = NSString::from_str("NSAutoFillHeuristicsEnabled");
    let no = NSNumber::new_bool(false);
    let values =
        NSDictionary::<NSString, objc2::runtime::AnyObject>::from_slices(&[&*key], &[no.as_ref()]);
    // SAFETY: the dictionary holds only a string and a number, which are
    // property list values.
    unsafe { NSUserDefaults::standardUserDefaults().registerDefaults(&values) };
}

/// The system services the signer may ask, after [`SIGNER_PROFILE`]: what
/// every process asks, what a window takes, cameras (with Apple Vision for
/// their QR codes) and smart card readers. The names are from Apple's own
/// `system.sb`, `application.sb` and `appsandbox-common.sb`. No others:
/// some use the internet for whoever asks (`nsurlsessiond`; `trustd`, which
/// follows addresses in certificates), open programs or write files.
/// USB devices need none.
const SIGNER_SERVICES: &str = r##"
(deny mach-lookup)
(allow mach-lookup (global-name
  "com.apple.bsd.dirhelper"
  "com.apple.cfprefsd.agent"
  "com.apple.cfprefsd.daemon"
  "com.apple.logd"
  "com.apple.logd.events"
  "com.apple.secinitd"
  "com.apple.system.logger"
  "com.apple.system.notification_center"
  "com.apple.system.opendirectoryd.libinfo"
  "com.apple.system.opendirectoryd.membership"))
(allow mach-lookup
  (local-name "com.apple.CFPasteboardClient")
  (local-name "com.apple.coredrag"))
(allow mach-lookup (global-name
  "com.apple.CARenderServer"
  "com.apple.CoreDisplay.master"
  "com.apple.CoreDisplay.Notification"
  "com.apple.cvmsServ"
  "com.apple.lsd.mapdb"
  "com.apple.windowserver.active"
  "com.apple.windowmanager.server"
  "com.apple.window_proxies"
  "com.apple.dock.server"
  "com.apple.dock.fullscreen"
  "com.apple.coreservices.launchservicesd"
  "com.apple.CoreServices.coreservicesd"
  "com.apple.coreservices.appleevents"
  "com.apple.distributed_notifications@1v3"
  "com.apple.distributed_notifications@Uv3"
  "com.apple.pasteboard.1"
  "com.apple.fonts"
  "com.apple.FontObjectsServer"
  "com.apple.iconservices"
  "com.apple.iconservices.store"
  "com.apple.colorsyncd"
  "com.apple.colorsync.useragent"
  "com.apple.tsm.uiserver"
  "com.apple.inputmethodkit.getxpcendpoint"
  "com.apple.inputmethodkit.launchagent"
  "com.apple.inputmethodkit.launcher"
  "com.apple.inputmethodkit.setxpcendpoint"
  "com.apple.iohideventsystem"
  "com.apple.backboard.hid-services.xpc"
  "com.apple.MenuBarAgent.systemservices"
  "com.apple.VoiceOver.running"))
(allow mach-lookup (global-name
  "com.apple.tccd"
  "com.apple.tccd.system"
  "com.apple.applecamerad"
  "com.apple.appleh13camerad"
  "com.apple.appleh16camerad"
  "com.apple.cameracaptured"
  "com.apple.cmio"
  "com.apple.cmio.registerassistantservice"
  "com.apple.cmio.registerassistantservice.system-extensions"
  "com.apple.cmio.VDCAssistant"
  "com.apple.coremedia"
  "com.apple.coremediaio.support"
  "com.apple.avfoundation"
  "com.apple.appleneuralengine"))
(allow mach-lookup (xpc-service-name "com.apple.MTLCompilerService"))
(allow mach-lookup (global-name
  "com.apple.ctkd.slot-client"
  "com.apple.ctkd.watcher-client"))
(allow mach-lookup (xpc-service-name "com.apple.ctkpcscd"))
"##;

/// What the signer may write, after [`SIGNER_PROFILE`]: its own folders
/// (`@FOLDERS@`), key files in a drive's `Gallium Keys`, its graphics cache
/// and its own preferences. The last matching rule wins. Neither symbolic
/// links nor devices are made, and its folders cannot be moved or removed:
/// a link in the place of one would be followed at the next start. A hard
/// link to another file would let it write that one.
const SIGNER_WRITES: &str = r##"
(deny file-write* file-link file-mount file-mount-update file-unmount)
(deny user-preference-write)
(allow user-preference-write (preference-domain "@ID@"))
(allow file-write*
  @FOLDERS@
  (regex #"^/Volumes/[^/]+/Gallium Keys/[^/]+$")
  (subpath "@CACHE@/@ID@"))
(allow file-write-data
  (literal "/dev/null")
  (literal "/dev/tty")
  (literal "/dev/dtracehelper"))
(deny file-write-create (require-not (require-any
  (vnode-type REGULAR-FILE)
  (vnode-type DIRECTORY))))
(deny file-write-unlink @OWN@)
"##;

/// The signer's bundle identifier (`packaging/macos/Signer-Info.plist`).
const SIGNER_ID: &str = "org.gallium.wallet.signer";

/// The ways to have a program opened outside the sandbox, by operation and
/// Mach service: LaunchServices, which itself checks `lsopen` in the
/// process that asks, so that RunningBoard, which does the launching, must
/// be out of reach too; and asking another program (Finder, Terminal) with
/// an Apple Event.
const OPENING: [(&CStr, Option<&CStr>); 3] = [
    (c"lsopen", None),
    (c"mach-lookup", Some(c"com.apple.runningboard")),
    (c"appleevent-send", None),
];

/// `gallium-bluetooth`: everything is denied but what CoreBluetooth needs
/// (its daemon, and the one that asks the user) and what every process does
/// (`system.sb`). No files of the user's, no network, no programs: not
/// through RunningBoard either, which `system.sb` allows and which opens an
/// application for whoever asks.
const BLUETOOTH_PROFILE: &str = r#"
(version 1)
(deny default)
(import "system.sb")
(allow user-preference-read (preference-domain "com.apple.Bluetooth"))
(allow file-read* (literal "/Library/Preferences/com.apple.Bluetooth.plist"))
(allow mach-lookup (global-name
  "com.apple.bluetoothd"
  "com.apple.server.bluetooth.le.att.xpc"
  "com.apple.tccd"
  "com.apple.tccd.system"))
(deny network*)
(deny process-exec*)
(deny process-fork)
(deny lsopen)
(deny mach-lookup (global-name "com.apple.runningboard"))
(deny appleevent-send)
"#;

/// What it needs besides to show a window: the window server, the graphics
/// hardware, and to be an application at all.
const WINDOW_RULES: &str = r#"
(system-graphics)
(allow mach-lookup (global-name
  "com.apple.windowserver.active"
  "com.apple.windowmanager.server"
  "com.apple.coreservices.launchservicesd"))
"#;

/// The app's bundle identifier (`packaging/macos/App-Info.plist`).
const APP_ID: &str = "org.gallium.wallet.app";

/// The app: everything is denied but what every process does
/// (`system.sb`), TCP to the internet, and what a window with text,
/// clipboard, input methods, screen readers and notifications takes. The
/// services are among those Apple's own profile for sandboxed applications
/// allows (`application.sb`), without the ones that start, open or register
/// programs, open files for the caller (`pboxd`) or keep secrets. Local
/// sockets are denied but the one names are looked up over: some would do
/// anything for whoever connects (Docker's).
///
/// On drives it reads and writes at the top of each only, by the endings of
/// the files it knows (as `packaging/linux/apparmor/gallium`). A rule for a
/// path is for what a symbolic link leads to, and the app makes none.
const APP_PROFILE: &str = r##"
(version 1)
(deny default)
(import "system.sb")
(system-graphics)

(allow network-outbound (remote tcp))
(allow network-outbound (literal "/private/var/run/mDNSResponder"))
(allow mach-lookup (global-name
  "com.apple.SystemConfiguration.configd"
  "com.apple.SystemConfiguration.DNSConfiguration"
  "com.apple.dnssd.service"))
(allow file-read*
  (literal "/private/etc/hosts")
  (literal "/private/etc/resolv.conf")
  (literal "/private/var/run/resolv.conf"))

(allow mach-lookup
  (local-name "com.apple.CFPasteboardClient")
  (local-name "com.apple.coredrag"))
(allow mach-lookup (global-name
  "com.apple.windowserver.active"
  "com.apple.windowmanager.server"
  "com.apple.window_proxies"
  "com.apple.dock.server"
  "com.apple.dock.fullscreen"
  "com.apple.coreservices.launchservicesd"
  "com.apple.CoreServices.coreservicesd"
  "com.apple.coreservices.appleevents"
  "com.apple.distributed_notifications@1v3"
  "com.apple.distributed_notifications@Uv3"
  "com.apple.pasteboard.1"
  "com.apple.fonts"
  "com.apple.FontObjectsServer"
  "com.apple.iconservices"
  "com.apple.iconservices.store"
  "com.apple.colorsyncd"
  "com.apple.colorsync.useragent"
  "com.apple.tsm.uiserver"
  "com.apple.inputmethodkit.getxpcendpoint"
  "com.apple.inputmethodkit.launchagent"
  "com.apple.inputmethodkit.launcher"
  "com.apple.inputmethodkit.setxpcendpoint"
  "com.apple.iohideventsystem"
  "com.apple.backboard.hid-services.xpc"
  "com.apple.MenuBarAgent.systemservices"
  "com.apple.VoiceOver.running"
  "com.apple.usernoted.client"
  "com.apple.usernoted.daemon_client"
  "com.apple.usernotifications.listener"
  "com.apple.usernotifications.usernotificationservice"
  "com.apple.tccd"
  "com.apple.tccd.system"))
(allow iokit-open (iokit-user-client-class "IOHIDParamUserClient"))
(allow ipc-posix-shm-read* ipc-posix-shm-write-data
  (ipc-posix-name-prefix "CFPBS:"))
(allow ipc-posix-shm-read* (ipc-posix-name-prefix "ls."))
(allow user-preference-read (preference-domain
  "kCFPreferencesAnyApplication"
  "com.apple.Accessibility"
  "com.apple.AppleMultitouchTrackpad"
  "com.apple.CoreGraphics"
  "com.apple.HIToolbox"
  "com.apple.LaunchServices"
  "com.apple.MultitouchSupport"
  "com.apple.coreanimation"
  "com.apple.driver.AppleBluetoothMultitouch.mouse"
  "com.apple.driver.AppleBluetoothMultitouch.trackpad"
  "com.apple.driver.AppleHIDMouse"
  "com.apple.inputmethodkit"
  "com.apple.inputsources"
  "com.apple.universalaccess"))
(allow user-preference-read user-preference-write
  (preference-domain "@ID@"))
(allow file-read*
  (subpath "/Library/ColorSync/Profiles")
  (subpath "/Library/Fonts")
  (subpath "/Library/Input Methods")
  (subpath "/Library/Keyboard Layouts")
  (literal "/Library/Preferences/.GlobalPreferences.plist")
  (literal "/Library/Preferences/com.apple.HIToolbox.plist")
  (literal "@HOME@/.CFUserTextEncoding")
  (subpath "@HOME@/Library/ColorSync")
  (subpath "@HOME@/Library/Fonts")
  (subpath "@HOME@/Library/KeyBindings")
  (subpath "@HOME@/Library/Input Methods")
  (subpath "@HOME@/Library/Keyboard Layouts")
  (subpath "@OWN@"))
(allow file-read* file-write* (subpath "@CACHE@/@ID@"))

(allow file-read-metadata @ABOVE@)
(allow file-write-create (require-all
  (literal "@DIR@") (vnode-type DIRECTORY)))
(allow file-read* file-write-data file-write-unlink
  (literal "@DIR@/settings.json")
  (literal "@DIR@/settings.json.tmp"))
(allow file-write-create (require-all (vnode-type REGULAR-FILE)
  (require-any
    (literal "@DIR@/settings.json")
    (literal "@DIR@/settings.json.tmp"))))
; Lists of known addresses, put there by the user.
(allow file-read* (subpath "@DIR@/intelligence"))
(allow file-write-create (require-all
  (literal "@DIR@/intelligence") (vnode-type DIRECTORY)))

(allow file-read*
  (literal "/Volumes")
  (regex #"^/Volumes/[^/]+$")
  (regex #"^/Volumes/[^/]+/[^/]+\.([tT][xX][tT]|[pP][sS][bB][tT]|[tT][xX][nN]?|[jJ][sS][oO][nN])$"))
(allow file-write-data file-write-unlink
  (regex #"^/Volumes/[^/]+/[^/]+\.txt$")
  (regex #"^/Volumes/[^/]+/gallium-[^/]+\.(psbt|txn)$"))
(allow file-write-create (require-all (vnode-type REGULAR-FILE)
  (require-any
    (regex #"^/Volumes/[^/]+/[^/]+\.txt$")
    (regex #"^/Volumes/[^/]+/gallium-[^/]+\.(psbt|txn)$"))))

(deny process-exec*)
(deny process-fork)
(deny lsopen)
(deny mach-lookup (global-name "com.apple.runningboard"))
(deny appleevent-send)
"##;

unsafe extern "C" {
    // libsystem_sandbox (part of libSystem). Deprecated as API, still what
    // browsers use to sandbox their own processes.
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
    // Whether a process's sandbox denies an operation (nonzero: it does);
    // a string follows for a filter by name.
    fn sandbox_check(pid: libc::pid_t, operation: *const c_char, filter: c_int, ...) -> c_int;
    // libsystem_kernel: the code-signing status of a process.
    fn csops(pid: libc::pid_t, ops: u32, useraddr: *mut c_void, usersize: usize) -> c_int;
}

/// Applies `SIGNER_PROFILE` and `SIGNER_SERVICES` to this process (and anything it would start),
/// with the one loopback port of [`crate::allow_loopback_port`] if set
/// (the last matching rule wins, so it goes after the deny). `writes` is
/// [`signer_writes`], if there are any rules for it.
pub fn sandbox(writes: Option<&str>) -> Result<(), String> {
    let mut text = SIGNER_PROFILE.to_string() + SIGNER_SERVICES;
    text += writes.unwrap_or_default();
    if let Some(port) = crate::loopback_port() {
        text += &format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n");
    }
    apply(text)
}

/// [`SIGNER_WRITES`] for the folders `own`, made if missing.
pub fn signer_writes(own: &[std::path::PathBuf]) -> Result<String, String> {
    if own.is_empty() {
        return Err("no folder of its own to write to".into());
    }
    let (mut folders, mut literals) = (String::new(), String::new());
    for dir in own {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let dir = real(dir)?;
        folders += &format!("(subpath \"{dir}\")");
        literals += &format!("(literal \"{dir}\")");
    }
    Ok(SIGNER_WRITES
        .replace("@FOLDERS@", &folders)
        .replace("@OWN@", &literals)
        .replace("@CACHE@", &real(&cache_folder()?)?)
        .replace("@ID@", SIGNER_ID))
}

/// Whether this process's sandbox denies making a file at `path`, as macOS
/// answers it (nothing is made to find out).
pub fn writing_denied(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: NUL-terminated strings that outlive the call; the path filter
    // takes one string.
    let denied = unsafe {
        sandbox_check(
            libc::getpid(),
            c"file-write-create".as_ptr(),
            SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT,
            path.as_ptr(),
        )
    };
    denied != 0
}

/// Applies [`BLUETOOTH_PROFILE`] to this process, for one with a `window`
/// [`WINDOW_RULES`] too.
pub fn bluetooth_sandbox(window: bool) -> Result<(), String> {
    if !window {
        return apply(BLUETOOTH_PROFILE.into());
    }
    let own = own_files()?;
    apply(format!(
        "{BLUETOOTH_PROFILE}{WINDOW_RULES}(allow file-read* (subpath \"{own}\"))\n"
    ))
}

/// Applies [`APP_PROFILE`] to this process.
pub fn app_sandbox() -> Result<(), String> {
    let home = crate::unix::account_home().ok_or("no home folder")?;
    let cache = real(&cache_folder()?)?;
    let dir = crate::config_base()
        .ok_or("no settings folder")?
        .join("Gallium");
    let dir = real(&dir)?;
    // The folders on the way to those it uses: that they are there.
    let mut above = String::new();
    for path in [&dir, &cache] {
        for (i, _) in path.match_indices('/').skip(1) {
            above += &format!("(literal \"{}\")", &path[..i]);
        }
        above += &format!("(literal \"{path}\")");
    }
    apply(
        APP_PROFILE
            .replace("@ABOVE@", &above)
            .replace("@DIR@", &dir)
            .replace("@HOME@", &real(&home)?)
            .replace("@CACHE@", &cache)
            .replace("@OWN@", &own_files()?)
            .replace("@ID@", APP_ID),
    )
}

/// `path` as it really is, as text for a profile: rules are for paths
/// without symbolic links.
fn real(path: &std::path::Path) -> Result<String, String> {
    let p = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    quoted(p.to_str().ok_or("a folder's path is not text")?)
}

/// Where macOS has programs of this user keep what they can make again.
fn cache_folder() -> Result<std::path::PathBuf, String> {
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: `buf` is writable for its whole length, which is passed.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_CACHE_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n == 0 || n > buf.len() {
        return Err("no cache folder".into());
    }
    let path = std::str::from_utf8(&buf[..n - 1]).map_err(|e| e.to_string())?;
    Ok(path.into())
}

/// The app bundle this program is in, else the program itself, as text for
/// a profile: AppKit reads its own.
fn own_files() -> Result<String, String> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| e.to_string())?;
    let own = exe
        .ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app"))
        .unwrap_or(&exe);
    let own = own.to_str().ok_or("the program's path is not text")?;
    quoted(own)
}

/// `path` for between quotes in a profile, where it could not end them.
fn quoted(path: &str) -> Result<String, String> {
    if path.chars().any(char::is_control) {
        return Err("a path has control characters".into());
    }
    Ok(path.replace('\\', "\\\\").replace('"', "\\\""))
}

const SANDBOX_FILTER_NONE: c_int = 0;
const SANDBOX_FILTER_PATH: c_int = 1;
const SANDBOX_FILTER_GLOBAL_NAME: c_int = 2;
/// Asking is not to be logged as an attempt.
const SANDBOX_CHECK_NO_REPORT: c_int = 0x4000_0000;

/// Whether this process's sandbox denies every way of [`OPENING`] programs,
/// as macOS answers it (nothing is opened to find out).
pub fn opening_denied() -> bool {
    OPENING.iter().all(|(operation, service)| {
        // SAFETY: NUL-terminated strings that outlive the call; the name
        // filter takes one string, no filter takes none.
        let denied = unsafe {
            match service {
                None => sandbox_check(
                    libc::getpid(),
                    operation.as_ptr(),
                    SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT,
                ),
                Some(name) => sandbox_check(
                    libc::getpid(),
                    operation.as_ptr(),
                    SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT,
                    name.as_ptr(),
                ),
            }
        };
        denied != 0
    })
}

fn apply(profile: String) -> Result<(), String> {
    let profile = CString::new(profile).map_err(|e| e.to_string())?;
    let mut err: *mut c_char = std::ptr::null_mut();
    // SAFETY: `profile` is NUL-terminated and outlives the call; flags 0
    // means it is profile source; `err` is a valid out-pointer.
    let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut err) };
    if rc == 0 {
        return Ok(());
    }
    let why = if err.is_null() {
        format!("sandbox_init returned {rc}")
    } else {
        // SAFETY: on failure `err` is a NUL-terminated string from the
        // sandbox library, freed right after copying it.
        let s = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { sandbox_free_error(err) };
        s
    };
    Err(why)
}

/// Debuggers can no longer attach with ptrace (an attached one makes this
/// fail and the process exit).
pub fn deny_attach() -> Result<(), String> {
    // SAFETY: PT_DENY_ATTACH takes no address or data.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

/// `sys/mount.h`: not to be shown to the user as a volume.
const MNT_DONTBROWSE: u32 = 0x0010_0000;

/// Whether `path` is on a volume the Finder does not show. Plain folders in
/// `/Volumes` are too: they are on the system's data volume, which has the
/// mark. False if macOS does not say.
pub fn hidden_volume(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` ends in NUL and `fs` is writable for one `statfs`.
    let rc = unsafe { libc::statfs(path.as_ptr(), fs.as_mut_ptr()) };
    // SAFETY: `statfs` returned 0, so it filled `fs`.
    rc == 0 && unsafe { fs.assume_init() }.f_flags & MNT_DONTBROWSE != 0
}

const CS_OPS_STATUS: u32 = 0;
const CS_VALID: u32 = 0x1;
const CS_ADHOC: u32 = 0x2;
const CS_GET_TASK_ALLOW: u32 = 0x4;
const CS_RUNTIME: u32 = 0x1_0000;
const CS_DEBUGGED: u32 = 0x1000_0000;

fn code_signing_flags() -> Option<u32> {
    let mut flags: u32 = 0;
    // SAFETY: `flags` is a writable u32 and its size is passed along.
    let rc = unsafe {
        csops(
            libc::getpid(),
            CS_OPS_STATUS,
            (&mut flags as *mut u32).cast(),
            std::mem::size_of::<u32>(),
        )
    };
    (rc == 0).then_some(flags)
}

const CS_OPS_TEAMID: u32 = 14;

/// The signing team, if any (none: ad hoc). The kernel does not keep the
/// ad hoc flag in the process's status, so the team id tells them apart.
fn team_id() -> Option<String> {
    // A blob: 4-byte type, 4-byte big-endian length (header included),
    // then the NUL-terminated id.
    let mut buf = [0u8; 128];
    // SAFETY: `buf` is writable for its whole length, which is passed.
    let rc = unsafe {
        csops(
            libc::getpid(),
            CS_OPS_TEAMID,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if rc != 0 {
        return None;
    }
    let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let id = buf.get(8..len.min(buf.len()))?;
    let id = id.split(|b| *b == 0).next()?;
    let id = std::str::from_utf8(id).ok()?;
    (!id.is_empty()).then(|| id.to_string())
}

pub fn debug_check(name: &'static str) -> Check {
    let Some(f) = code_signing_flags() else {
        return Check::new(name, State::Off, "Could not read the code signature.");
    };
    let signed = match team_id() {
        Some(team) if f & CS_ADHOC == 0 => format!("Developer ID, team {team}"),
        _ => "signed for this Mac only".to_string(),
    };
    let attach = match was_applied("deny-attach") {
        Some(Ok(())) => "; debuggers refused",
        _ => "",
    };
    if f & CS_VALID == 0 {
        Check::new(name, State::Off, "The code signature is not valid.")
    } else if f & CS_DEBUGGED != 0 {
        Check::new(name, State::Off, "A debugger has been attached.")
    } else if f & CS_RUNTIME != 0 && f & CS_GET_TASK_ALLOW == 0 {
        Check::new(
            name,
            State::On,
            format!(
                "Hardened runtime ({signed}){attach}: other programs cannot read or change this process's memory or inject code."
            ),
        )
    } else if f & CS_GET_TASK_ALLOW != 0 {
        Check::new(
            name,
            State::Off,
            format!("Debuggable build ({signed}): other programs may read its memory."),
        )
    } else {
        Check::new(
            name,
            State::Partial,
            format!(
                "No hardened runtime ({signed}){attach}: tools with debugging rights may read its memory."
            ),
        )
    }
}
