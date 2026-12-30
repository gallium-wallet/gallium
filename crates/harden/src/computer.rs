//! Whether the computer started with Secure Boot, and on a Mac whether
//! System Integrity Protection is on. Neither changes before a restart, so
//! both are asked once, before the lock-down: the app's sandbox needs no
//! hole for it. The system's word: one that was taken over can lie.

use std::sync::OnceLock;

use crate::State;

/// One protection of the computer itself, for the app's Settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protection {
    pub name: &'static str,
    /// `Unused`: this computer has none, or it is not known.
    pub state: State,
    /// The state in a word or two.
    pub word: &'static str,
    pub detail: String,
}

static ASKED: OnceLock<Vec<Protection>> = OnceLock::new();

/// Asks the system; [`crate::lock_down`] calls it for the app.
pub(crate) fn ask() {
    ASKED.get_or_init(|| {
        #[cfg(target_os = "macos")]
        return vec![
            mac_secure_boot(macos::boot_policy()),
            integrity(macos::integrity_config()),
        ];
        #[cfg(target_os = "linux")]
        return vec![uefi(linux::secure_boot())];
        #[cfg(windows)]
        return vec![uefi(crate::windows::secure_boot())];
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        Vec::new()
    });
}

/// What the computer protects itself with, as the system said before
/// [`crate::lock_down`]`(Role::App)` (empty without it).
pub fn computer() -> Vec<Protection> {
    ASKED.get().cloned().unwrap_or_default()
}

const SECURE_BOOT: &str = "Secure Boot";

fn unknown(name: &'static str, why: &str) -> Protection {
    Protection {
        name,
        state: State::Unused,
        word: "Not known",
        detail: format!("The system did not tell: {why}."),
    }
}

/// What the Mac's startup policy allows (`smb0`, `smb1` and `smb2` in
/// "Contents of a LocalPolicy file", Apple Platform Security).
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Default)]
struct BootPolicy {
    /// `smb0`: any macOS Apple ever signed, not only the one made out to this Mac.
    older: bool,
    /// `smb1`: a kernel Apple did not sign.
    own_kernel: bool,
    /// `smb2`: other makers' kernel extensions.
    extensions: bool,
}

#[cfg(any(target_os = "macos", test))]
fn mac_secure_boot(policy: Result<BootPolicy, String>) -> Protection {
    let p = match policy {
        Ok(p) => p,
        Err(e) => return unknown(SECURE_BOOT, &e),
    };
    let (state, word, detail) = if p.own_kernel {
        (
            State::Off,
            "Off",
            "Permissive Security: this Mac may start a system that Apple did not sign. Full Security is set in macOS Recovery, Startup Security Utility.",
        )
    } else if p.older || p.extensions {
        (
            State::Partial,
            "Reduced",
            "Reduced Security: this Mac starts only macOS signed by Apple, but also older versions or, if you allowed them, other makers' kernel extensions. Full Security is set in macOS Recovery, Startup Security Utility.",
        )
    } else {
        (
            State::On,
            "On",
            "Full Security: this Mac starts only macOS as Apple signed it.",
        )
    };
    Protection {
        name: SECURE_BOOT,
        state,
        word,
        detail: detail.into(),
    }
}

/// `config`: what is switched off (`CSR_ALLOW_*`, `bsd/sys/csr.h` of XNU).
#[cfg(any(target_os = "macos", test))]
fn integrity(config: Result<u32, String>) -> Protection {
    const NAME: &str = "System Integrity Protection";
    const UNRESTRICTED_FILES: u32 = 1 << 1;
    const ANY_PROCESS: u32 = 1 << 2;
    const BOTH: u32 = UNRESTRICTED_FILES | ANY_PROCESS;
    let (state, word, detail) = match config {
        Err(e) => return unknown(NAME, &e),
        Ok(0) => (
            State::On,
            "On",
            "Other programs cannot change macOS itself, not even with an administrator's rights.",
        ),
        Ok(c) if c & BOTH == BOTH => (
            State::Off,
            "Off",
            "A program with an administrator's rights can change macOS and look into other programs, Gallium's too. It is turned on in macOS Recovery, Terminal: csrutil enable",
        ),
        Ok(_) => (
            State::Partial,
            "Partly",
            "Some of it is switched off. It is turned on in macOS Recovery, Terminal: csrutil enable",
        ),
    };
    Protection {
        name: NAME,
        state,
        word,
        detail: detail.into(),
    }
}

/// Secure Boot of a PC's firmware (UEFI).
#[cfg(any(target_os = "linux", windows, test))]
#[derive(Clone, Debug)]
pub(crate) enum Uefi {
    On,
    /// On, but `shim`, which starts Linux, was told not to check
    /// (`mokutil --disable-validation`).
    #[cfg_attr(windows, allow(dead_code))]
    Unchecked,
    Off,
    /// Started the old way (BIOS), or firmware that has none.
    None,
    Unknown(String),
}

#[cfg(any(target_os = "linux", windows, test))]
fn uefi(found: Uefi) -> Protection {
    let (state, word, detail) = match found {
        Uefi::On => (
            State::On,
            "On",
            "This computer checks the signature of what starts it, before the system runs.",
        ),
        Uefi::Unchecked => (
            State::Partial,
            "Partly",
            "The computer checks the first program that starts it, but that one (shim) was told not to check Linux: mokutil --enable-validation turns it on.",
        ),
        Uefi::Off => (
            State::Off,
            "Off",
            "This computer starts any system, also a changed one. It is turned on in the computer's own setup (UEFI), if your system supports it.",
        ),
        Uefi::None => (
            State::Unused,
            "None",
            "This computer was started without it: its firmware has none, or starts the system the old way (BIOS).",
        ),
        Uefi::Unknown(e) => return unknown(SECURE_BOOT, &e),
    };
    Protection {
        name: SECURE_BOOT,
        state,
        word,
        detail: detail.into(),
    }
}

/// The value of a UEFI variable of one byte, as Linux gives it: four bytes
/// of attributes, then the value.
#[cfg(any(target_os = "linux", test))]
fn flag(file: &[u8]) -> Option<bool> {
    match file {
        [_, _, _, _, 0] => Some(false),
        [_, _, _, _, 1] => Some(true),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Uefi, flag};
    use std::io::{self, ErrorKind, Read};
    use std::path::Path;

    const VARIABLES: &str = "/sys/firmware/efi/efivars";
    const SECURE_BOOT: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    /// Set by `shim` when it does not check; the kernel reads it too
    /// (`drivers/firmware/efi/libstub/secureboot.c`).
    const NOT_CHECKED: &str = "MokSBStateRT-605dab50-e046-4300-abb6-3dd810dd8b23";

    fn read(name: &str) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        std::fs::File::open(Path::new(VARIABLES).join(name))?
            .take(16)
            .read_to_end(&mut out)?;
        Ok(out)
    }

    pub fn secure_boot() -> Uefi {
        if matches!(Path::new("/sys/firmware/efi").try_exists(), Ok(false)) {
            return Uefi::None;
        }
        match read(SECURE_BOOT).map(|f| flag(&f)) {
            Ok(Some(true)) => match read(NOT_CHECKED) {
                Ok(f) if flag(&f) == Some(true) => Uefi::Unchecked,
                _ => Uefi::On,
            },
            Ok(Some(false)) => Uefi::Off,
            Ok(None) => Uefi::Unknown("an answer Gallium does not know".into()),
            // Not there: none, unless the variables are not shown at all.
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match std::fs::read_dir(VARIABLES).map(|mut d| d.next().is_some()) {
                    Ok(true) => Uefi::None,
                    _ => Uefi::Unknown("the firmware's variables are not shown".into()),
                }
            }
            Err(e) => Uefi::Unknown(e.to_string()),
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::BootPolicy;
    use std::ffi::{CStr, c_char, c_int, c_void};

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegistryEntryFromPath(main_port: u32, path: *const c_char) -> u32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *const c_void;
        fn IOObjectRelease(object: u32) -> c_int;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            allocator: *const c_void,
            text: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFGetTypeID(object: *const c_void) -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFDataGetLength(data: *const c_void) -> isize;
        fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
        fn CFRelease(object: *const c_void);
    }

    unsafe extern "C" {
        // libsystem_kernel, what `csrutil status` asks.
        fn csr_get_active_config(config: *mut u32) -> c_int;
    }

    const UTF8: u32 = 0x0800_0100;

    pub fn integrity_config() -> Result<u32, String> {
        let mut config = 0;
        // SAFETY: writes one number into `config`.
        match unsafe { csr_get_active_config(&mut config) } {
            0 => Ok(config),
            _ => Err(std::io::Error::last_os_error().to_string()),
        }
    }

    /// The startup policy this Mac started with, as the boot loader wrote
    /// it into the device tree: what is not in it is not allowed.
    pub fn boot_policy() -> Result<BootPolicy, String> {
        // SAFETY: a NUL-terminated path, and 0 for the default port.
        let entry = unsafe { IORegistryEntryFromPath(0, c"IODeviceTree:/chosen/asmb".as_ptr()) };
        if entry == 0 {
            return Err("no startup policy".into());
        }
        // `nsih`, the hash of the system started, is in every policy.
        let policy = property(entry, c"lp-nsih").map(|_| {
            let set = |key| property(entry, key).is_some_and(|v| v.iter().any(|b| *b != 0));
            BootPolicy {
                older: set(c"lp-smb0"),
                own_kernel: set(c"lp-smb1"),
                extensions: set(c"lp-smb2"),
            }
        });
        // SAFETY: `entry` is ours and released once.
        unsafe { IOObjectRelease(entry) };
        policy.ok_or_else(|| "its startup policy is empty".into())
    }

    fn property(entry: u32, key: &CStr) -> Option<Vec<u8>> {
        // SAFETY: `key` is NUL-terminated; the string and the value are ours
        // (made by "Create" functions), checked for null, and released once.
        // The bytes are copied while the data they belong to is held.
        unsafe {
            let key = CFStringCreateWithCString(std::ptr::null(), key.as_ptr(), UTF8);
            if key.is_null() {
                return None;
            }
            let value = IORegistryEntryCreateCFProperty(entry, key, std::ptr::null(), 0);
            CFRelease(key);
            if value.is_null() {
                return None;
            }
            let mut out = None;
            if CFGetTypeID(value) == CFDataGetTypeID() {
                let (at, len) = (CFDataGetBytePtr(value), CFDataGetLength(value));
                out = match usize::try_from(len) {
                    Ok(n) if n > 0 && !at.is_null() => {
                        Some(std::slice::from_raw_parts(at, n).to_vec())
                    }
                    _ => Some(Vec::new()),
                };
            }
            CFRelease(value);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_policies_of_a_mac() {
        let state = |older, own_kernel, extensions| {
            mac_secure_boot(Ok(BootPolicy {
                older,
                own_kernel,
                extensions,
            }))
            .state
        };
        assert_eq!(state(false, false, false), State::On);
        assert_eq!(state(true, false, false), State::Partial);
        assert_eq!(state(false, false, true), State::Partial);
        assert_eq!(state(true, true, true), State::Off);
        assert_eq!(mac_secure_boot(Err("x".into())).word, "Not known");
    }

    #[test]
    fn integrity_protection() {
        let state = |c| integrity(Ok(c)).state;
        assert_eq!(state(0), State::On);
        // `csrutil disable`, with and without what is Apple's own.
        assert_eq!(state(0x7f), State::Off);
        assert_eq!(state(0x6f), State::Off);
        // `csrutil enable --without debug`, `--without fs`, and a bit not
        // known here.
        assert_eq!(state(0x4), State::Partial);
        assert_eq!(state(0x2), State::Partial);
        assert_eq!(state(0x8000), State::Partial);
        assert_eq!(integrity(Err("x".into())).word, "Not known");
    }

    #[test]
    fn firmware_variables() {
        assert_eq!(flag(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(flag(&[6, 0, 0, 0, 0]), Some(false));
        for odd in [
            &[][..],
            &[1],
            &[6, 0, 0, 0],
            &[6, 0, 0, 0, 2],
            &[6, 0, 0, 0, 1, 1],
        ] {
            assert_eq!(flag(odd), None, "{odd:?}");
        }
        let state = |u| uefi(u).state;
        assert_eq!(state(Uefi::On), State::On);
        assert_eq!(state(Uefi::Unchecked), State::Partial);
        assert_eq!(state(Uefi::Off), State::Off);
        assert_eq!(state(Uefi::None), State::Unused);
        assert_eq!(uefi(Uefi::Unknown("x".into())).word, "Not known");
    }

    #[test]
    fn asked_of_this_computer() {
        ask();
        let names: Vec<_> = computer().iter().map(|p| p.name).collect();
        assert_eq!(names.first(), Some(&SECURE_BOOT));
        assert_eq!(names.len(), if cfg!(target_os = "macos") { 2 } else { 1 });
    }
}
