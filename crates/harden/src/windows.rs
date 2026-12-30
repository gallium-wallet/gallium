//! Windows: process mitigation policies and the Roaming AppData folder.
//! Windows has no self-applied network sandbox and no protection of an
//! ordinary process's memory from other processes of the same user; the
//! self-check says so.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNamePhysicalDnsHostname, GetComputerNameExW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, ProcessExtensionPointDisablePolicy,
    ProcessImageLoadPolicy, SetProcessMitigationPolicy, TerminateProcess,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_RoamingAppData, SHGetKnownFolderPath};

use crate::computer::Uefi;
use crate::{Check, State, was_applied};

// PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY: DisableExtensionPoints.
const EXTENSION_POINTS_OFF: u32 = 0x1;
// PROCESS_MITIGATION_IMAGE_LOAD_POLICY: NoRemoteImages,
// NoLowMandatoryLabelImages, PreferSystem32Images.
const IMAGE_LOAD: u32 = 0x1 | 0x2 | 0x4;

fn set(policy: i32, flags: u32) -> Result<(), String> {
    // SAFETY: both policies take a 4-byte flags structure.
    let ok = unsafe {
        SetProcessMitigationPolicy(
            policy,
            (&flags as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>(),
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

fn get(policy: i32) -> Option<u32> {
    let mut flags: u32 = 0;
    // SAFETY: as in `set`, with a writable buffer for the current process.
    let ok = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            policy,
            (&mut flags as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>(),
        )
    };
    (ok != 0).then_some(flags)
}

/// No AppInit DLLs, window hooks or IMEs injected through extension
/// points; no DLLs from network shares or low-integrity folders.
pub fn mitigations() -> Result<(), String> {
    let a = set(ProcessExtensionPointDisablePolicy, EXTENSION_POINTS_OFF);
    let b = set(ProcessImageLoadPolicy, IMAGE_LOAD);
    match (a, b) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), _) => Err(format!("extension points: {e}")),
        (_, Err(e)) => Err(format!("image load: {e}")),
    }
}

pub fn debug_check(name: &'static str) -> Check {
    let ext =
        get(ProcessExtensionPointDisablePolicy).is_some_and(|f| f & EXTENSION_POINTS_OFF != 0);
    let img = get(ProcessImageLoadPolicy).is_some_and(|f| f & IMAGE_LOAD == IMAGE_LOAD);
    if ext && img {
        Check::new(
            name,
            State::Partial,
            "No injected or remote DLLs. Windows still lets other programs of this user read its memory.",
        )
    } else if let Some(Err(e)) = was_applied("mitigations") {
        Check::new(name, State::Off, format!("Could not protect: {e}"))
    } else {
        Check::new(
            name,
            State::Off,
            "Other programs of this user may inject code or read its memory.",
        )
    }
}

/// Whether Windows started with Secure Boot, as it wrote it into its
/// registry at start. Without UEFI the key is not there.
pub fn secure_boot() -> Uefi {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
    let name = wide("UEFISecureBootEnabled");
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: NUL-terminated strings that outlive the call; `value` has the
    // `size` bytes said, and only a DWORD is taken.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut value as *mut u32).cast::<c_void>(),
            &mut size,
        )
    };
    match (r, value) {
        (ERROR_SUCCESS, 0) => Uefi::Off,
        (ERROR_SUCCESS, 1) => Uefi::On,
        (ERROR_SUCCESS, _) => Uefi::Unknown("an answer Gallium does not know".into()),
        (ERROR_FILE_NOT_FOUND, _) => Uefi::None,
        (e, _) => Uefi::Unknown(std::io::Error::from_raw_os_error(e as i32).to_string()),
    }
}

pub fn end_now() -> ! {
    // SAFETY: this process, which needs no handle to be closed.
    unsafe { TerminateProcess(GetCurrentProcess(), 0) };
    // Not reached; for the compiler, and should it ever fail.
    std::process::exit(0)
}

/// The computer's name, as the system gives it.
pub fn computer_name() -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is writable for `len` units; `len` is a valid in-out
    // parameter, on success the units written without the NUL.
    let ok =
        unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    String::from_utf16(buf.get(..len as usize)?).ok()
}

/// Longest Windows path, in UTF-16 units with its NUL.
const MAX_WIDE_PATH: usize = 32_768;

pub fn roaming_app_data() -> Option<PathBuf> {
    let mut p: *mut u16 = std::ptr::null_mut();
    // SAFETY: a known-folder id, default flags, no token, and a valid
    // out-pointer; the returned string is freed with CoTaskMemFree.
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_RoamingAppData, 0, std::ptr::null_mut(), &mut p) };
    if p.is_null() {
        return None;
    }
    let path = if hr < 0 {
        None
    } else {
        // SAFETY: on success `p` is a NUL-terminated UTF-16 string: nothing
        // after its NUL is read, nor past the longest path without one.
        let len = (0..MAX_WIDE_PATH).find(|&i| unsafe { *p.add(i) } == 0);
        len.map(|len| {
            // SAFETY: the `len` units before the NUL were just read.
            let wide = unsafe { std::slice::from_raw_parts(p, len) };
            PathBuf::from(OsString::from_wide(wide))
        })
    };
    // SAFETY: `p` came from SHGetKnownFolderPath and is freed once.
    unsafe { CoTaskMemFree(p as *const c_void) };
    path.filter(|p| p.is_absolute())
}
