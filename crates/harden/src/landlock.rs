//! Linux: Landlock, the kernel's file rules a process puts on itself. The
//! signer may read what the user can, and write only to its own folders,
//! to drives and to devices; `gallium-bluetooth` only to devices, and it
//! reads only the system's own folders. Where the user wants no screen
//! readers, the signer also connects to no local service but those it needs.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// LANDLOCK_ACCESS_FS_*.
const WRITE_FILE: u64 = 1 << 1;
/// Reading a file, listing a folder.
const READ: u64 = 1 << 2 | 1 << 3;
const READ_FILE: u64 = 1 << 2;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const MAKE_FIFO: u64 = 1 << 10;
const MAKE_BLOCK: u64 = 1 << 11;
const MAKE_SYM: u64 = 1 << 12;
/// Moving and linking files between folders (ABI 2; before it, always
/// refused).
const REFER: u64 = 1 << 13;
/// Emptying a file that is there (ABI 3; before it, never refused).
const TRUNCATE: u64 = 1 << 14;

/// Connecting to a local service by its socket file (ABI 9; before it,
/// never refused).
const RESOLVE_UNIX: u64 = 1 << 16;
/// LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: no connecting to sockets without a
/// file, but this process's own (ABI 6).
const SCOPE_ABSTRACT: u64 = 1;
/// The first version that can keep a process from local services.
pub const SOCKETS_ABI: i64 = 9;

const HANDLED: u64 = WRITE_FILE
    | REMOVE_DIR
    | REMOVE_FILE
    | MAKE_CHAR
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SOCK
    | MAKE_FIFO
    | MAKE_BLOCK
    | MAKE_SYM
    | REFER
    | TRUNCATE;

/// Files and folders, no devices, sockets or links.
const FILES: u64 = WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG | REFER | TRUNCATE;

const CREATE_RULESET_VERSION: libc::c_ulong = 1;
const RULE_PATH_BENEATH: libc::c_ulong = 1;

/// `struct landlock_ruleset_attr` as of ABI 6. Older kernels take it as long
/// as the fields they do not know are zero.
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr`.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// The local services a process may connect to.
#[derive(Debug)]
pub struct Sockets {
    /// Socket files, or folders with some.
    pub files: Vec<PathBuf>,
    /// Also any socket without a file.
    pub nameless: bool,
}

/// The folders the rules let this process write to, once they are on.
static ROOTS: Mutex<Option<Vec<PathBuf>>> = Mutex::new(None);

/// The version of Landlock this kernel has.
pub fn abi() -> Result<i64, String> {
    // SAFETY: with this flag the kernel takes no attribute (null, size 0)
    // and only returns its version.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if v >= 0 {
        return Ok(v);
    }
    let e = io::Error::last_os_error();
    Err(match e.raw_os_error() {
        Some(libc::ENOSYS) => "this Linux kernel has no Landlock (5.19 or newer needed)".into(),
        Some(libc::EOPNOTSUPP) => "Landlock is turned off on this system".into(),
        _ => format!("Landlock: {e}"),
    })
}

/// From here on this thread, and every thread it starts, writes only
/// beneath `own` (made if missing), `drives` (those that exist) and /dev.
/// With `sockets` it also connects only to these (those that exist), where the kernel can hold it to that ([`SOCKETS_ABI`]).
/// It cannot be undone. Call it before any other thread exists.
pub fn restrict_writes(
    own: &[PathBuf],
    drives: &[&str],
    sockets: Option<&Sockets>,
) -> Result<(), String> {
    restrict(own, drives, None, sockets)
}

/// From here on this thread, and every thread it starts, writes only to
/// devices and reads only what is beneath `folders`, those that exist, /dev
/// and the file `cookie`. It cannot be undone. Call it before any other
/// thread exists.
pub fn restrict_all(folders: &[&str], cookie: Option<&Path>) -> Result<(), String> {
    restrict(&[], &[], Some((folders, cookie)), None)
}

fn restrict(
    own: &[PathBuf],
    drives: &[&str],
    reads: Option<(&[&str], Option<&Path>)>,
    sockets: Option<&Sockets>,
) -> Result<(), String> {
    let abi = abi()?;
    if abi < 2 {
        // Moving a deleted wallet into its folder would fail.
        return Err("this Linux kernel's Landlock is too old (5.19 or newer needed)".into());
    }
    let handled = if abi < 3 {
        HANDLED & !TRUNCATE
    } else {
        HANDLED
    } | if reads.is_some() { READ } else { 0 };
    let sockets = sockets.filter(|_| abi >= SOCKETS_ABI);
    let handled = handled | if sockets.is_some() { RESOLVE_UNIX } else { 0 };
    let attr = RulesetAttr {
        handled_access_fs: handled,
        handled_access_net: 0,
        scoped: match sockets {
            Some(s) if !s.nameless => SCOPE_ABSTRACT,
            _ => 0,
        },
    };
    // SAFETY: `attr` is a valid attribute of the size given.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            size_of::<RulesetAttr>(),
            0 as libc::c_ulong,
        )
    };
    if fd < 0 {
        return Err(format!("Landlock rules: {}", io::Error::last_os_error()));
    }
    // SAFETY: the call returned a new descriptor that nothing else owns.
    let rules = unsafe { OwnedFd::from_raw_fd(fd as i32) };

    let mut roots = Vec::new();
    let mut add = |path: &Path, access: u64| -> Result<(), String> {
        allow(&rules, path, access & handled)
            .map_err(|e| format!("Landlock rule for {}: {e}", path.display()))?;
        roots.push(path.to_path_buf());
        Ok(())
    };
    for dir in own {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        add(dir, FILES)?;
    }
    for dir in drives.iter().map(Path::new).filter(|d| d.is_dir()) {
        add(dir, FILES)?;
    }
    // Hardware wallets, plugged in at any time, and the graphics card.
    add(Path::new("/dev"), READ | WRITE_FILE | TRUNCATE)?;
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        add(shm, READ | WRITE_FILE | TRUNCATE | MAKE_REG | REMOVE_FILE)?;
    }
    if let Some((folders, cookie)) = reads {
        for dir in folders.iter().map(Path::new).filter(|d| d.is_dir()) {
            allow(&rules, dir, READ)
                .map_err(|e| format!("Landlock rule for {}: {e}", dir.display()))?;
        }
        if let Some(file) = cookie.filter(|c| c.is_file()) {
            allow(&rules, file, READ_FILE).map_err(|e| format!("Landlock rule: {e}"))?;
        }
    }

    for at in sockets.iter().flat_map(|s| &s.files).filter(|s| s.exists()) {
        allow(&rules, at, RESOLVE_UNIX)
            .map_err(|e| format!("Landlock rule for {}: {e}", at.display()))?;
    }

    crate::linux::no_new_privs()?;
    // SAFETY: `rules` is an open ruleset; the call takes no pointers.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            rules.as_raw_fd(),
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(format!("Landlock: {}", io::Error::last_os_error()));
    }
    *ROOTS.lock().unwrap_or_else(|e| e.into_inner()) = Some(roots);
    Ok(())
}

/// Allows `access` to the folder `at` and all in it, or to that file.
fn allow(rules: &OwnedFd, at: &Path, access: u64) -> io::Result<()> {
    let at: File = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(at)?;
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd: at.as_raw_fd(),
    };
    // SAFETY: `rules` is an open ruleset and `attr` a valid rule of the
    // type named, whose descriptor stays open for the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            rules.as_raw_fd(),
            RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0 as libc::c_ulong,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether the rules, if on, let this process write at `path`.
pub fn may_write(path: &Path) -> bool {
    ROOTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_none_or(|roots| roots.iter().any(|r| path.starts_with(r)))
}

/// Whether a new file in `dir` is refused: tried with one that has no
/// name, so nothing is left behind.
pub fn refused_in(dir: &Path) -> bool {
    let r = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .open(dir);
    matches!(r, Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// In a child process: under `gallium-bluetooth`'s rules the system's
    /// folders are read, nothing else but the one file, and nothing is
    /// written. Skipped as the test below.
    #[test]
    fn reads_only_the_systems_folders() {
        if let Some(base) = std::env::var_os("GALLIUM_LANDLOCK_READER") {
            let base = PathBuf::from(base);
            restrict_all(&["/usr", "/not/there"], Some(&base.join("cookie"))).expect("rules");
            fs::read_dir("/usr").unwrap();
            assert_eq!(fs::read_to_string(base.join("cookie")).unwrap(), "yes");
            assert!(fs::read_dir(&base).is_err());
            assert!(fs::read_to_string(base.join("wallet")).is_err());
            assert!(fs::write(base.join("cookie"), "x").is_err());
            assert!(refused_in(&base));
            fs::write("/dev/null", "x").unwrap();
            return;
        }
        if !matches!(abi(), Ok(v) if v >= 2) {
            eprintln!("skipped: Landlock here: {:?}", abi());
            return;
        }
        let base = std::env::temp_dir().join(format!("gallium-reader-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("cookie"), "yes").unwrap();
        fs::write(base.join("wallet"), "no").unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "landlock::tests::reads_only_the_systems_folders",
                "--nocapture",
            ])
            .env("GALLIUM_LANDLOCK_READER", &base)
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&base);
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// In a child process: only the sockets named are connected to, by file
    /// or by folder, and none without a file. Skipped where the kernel
    /// cannot do it.
    #[test]
    fn connects_only_to_the_sockets_named() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
        if let Some(base) = std::env::var_os("GALLIUM_LANDLOCK_SOCKETS") {
            let base = PathBuf::from(base);
            let abstract_ = |name: &str| SocketAddr::from_abstract_name(name).unwrap();
            let outside = abstract_(&format!("{}", base.display()));
            UnixStream::connect(base.join("bus")).unwrap();
            UnixStream::connect_addr(&outside).unwrap();
            let named = Sockets {
                files: vec![
                    base.join("window"),
                    base.join("cards"),
                    base.join("not-there"),
                ],
                nameless: false,
            };
            restrict_writes(&[base.join("own")], &[], Some(&named)).expect("rules");
            std::thread::spawn(move || {
                UnixStream::connect(base.join("window")).unwrap();
                UnixStream::connect(base.join("cards/socket")).unwrap();
                let e = UnixStream::connect(base.join("bus")).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
                assert!(UnixStream::connect_addr(&outside).is_err());
                // Its own folder is for files.
                assert!(UnixStream::connect(base.join("own/socket")).is_err());
                UnixStream::pair().unwrap();
            })
            .join()
            .unwrap();
            return;
        }
        if !matches!(abi(), Ok(v) if v >= SOCKETS_ABI) {
            eprintln!("skipped: Landlock here: {:?}", abi());
            return;
        }
        let base = std::env::temp_dir().join(format!("gallium-sockets-{}", std::process::id()));
        fs::create_dir_all(base.join("cards")).unwrap();
        fs::create_dir_all(base.join("own")).unwrap();
        let _files: Vec<_> = ["window", "bus", "cards/socket", "own/socket"]
            .iter()
            .map(|n| UnixListener::bind(base.join(n)).unwrap())
            .collect();
        let name = SocketAddr::from_abstract_name(format!("{}", base.display())).unwrap();
        let _nameless = UnixListener::bind_addr(&name).unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "landlock::tests::connects_only_to_the_sockets_named",
                "--nocapture",
            ])
            .env("GALLIUM_LANDLOCK_SOCKETS", &base)
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&base);
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// In a child process (the rules cannot be removed): writing, moving
    /// and deleting work in its own folder only, reading everywhere, in a
    /// thread started later too. Skipped where the kernel has no Landlock
    /// the signer uses.
    #[test]
    fn writes_only_to_its_own_folders() {
        if let Some(base) = std::env::var_os("GALLIUM_LANDLOCK_CHILD") {
            let base = PathBuf::from(base);
            let (own, other) = (base.join("own"), base.join("other"));
            assert!(may_write(&other) && !refused_in(&other));
            restrict_writes(std::slice::from_ref(&own), &[], None).expect("rules");
            std::thread::spawn(move || {
                let f = own.join("wallet");
                fs::write(&f, "1").unwrap();
                fs::write(&f, "2").unwrap();
                fs::copy(&f, own.join("copy")).unwrap();
                fs::create_dir(own.join("deleted")).unwrap();
                fs::rename(&f, own.join("deleted/wallet")).unwrap();
                fs::remove_file(own.join("copy")).unwrap();
                assert!(may_write(&own.join("x")) && !refused_in(&own));

                let there = other.join("there");
                assert_eq!(fs::read_to_string(&there).unwrap(), "kept");
                let denied = |r: io::Result<()>| assert!(r.is_err());
                denied(fs::write(other.join("new"), "x"));
                denied(fs::OpenOptions::new().append(true).open(&there).map(drop));
                denied(fs::remove_file(&there));
                denied(fs::create_dir(other.join("dir")));
                denied(std::os::unix::fs::symlink(&own, other.join("link")));
                denied(fs::rename(own.join("deleted/wallet"), other.join("moved")));
                // Nor by way of its own folder.
                denied(fs::hard_link(&there, own.join("link")));
                std::os::unix::fs::symlink(&there, own.join("link")).unwrap_err();
                assert!(!may_write(&there) && refused_in(&other));
                fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/null")
                    .unwrap();
            })
            .join()
            .unwrap();
            return;
        }
        match abi() {
            Ok(v) if v >= 2 => {}
            other => {
                eprintln!("skipped: Landlock here: {other:?}");
                return;
            }
        }
        let base = std::env::temp_dir().join(format!("gallium-landlock-{}", std::process::id()));
        fs::create_dir_all(base.join("other")).unwrap();
        fs::write(base.join("other/there"), "kept").unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "landlock::tests::writes_only_to_its_own_folders",
                "--nocapture",
            ])
            .env("GALLIUM_LANDLOCK_CHILD", &base)
            .output()
            .unwrap();
        let kept = fs::read_to_string(base.join("other/there"));
        let _ = fs::remove_dir_all(&base);
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(kept.unwrap(), "kept");
    }
}
