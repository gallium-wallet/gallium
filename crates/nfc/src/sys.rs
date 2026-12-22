//! The PC/SC calls this crate makes, as the system declares them: the
//! PCSC framework on macOS, WinSCard on Windows (both linked), pcsc-lite
//! on Linux and other Unix systems (loaded at run time, so the signer
//! starts without it and NFC just reports it missing).
//!
//! Sizes differ: macOS and Windows use 32-bit `DWORD`s, pcsc-lite C
//! `unsigned long`s; macOS packs its structs to one byte; Windows keeps 36
//! bytes for an ATR, the others 33.

#![allow(non_camel_case_types, non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::{c_char, c_void};

#[cfg(any(target_os = "macos", windows))]
pub type DWORD = u32;
#[cfg(any(target_os = "macos", windows))]
pub type LONG = i32;
#[cfg(not(any(target_os = "macos", windows)))]
pub type DWORD = std::ffi::c_ulong;
#[cfg(not(any(target_os = "macos", windows)))]
pub type LONG = std::ffi::c_long;

#[cfg(windows)]
pub type SCARDCONTEXT = usize;
#[cfg(windows)]
pub type SCARDHANDLE = usize;
#[cfg(not(windows))]
pub type SCARDCONTEXT = LONG;
#[cfg(not(windows))]
pub type SCARDHANDLE = LONG;

/// Error codes are `0x8010_00xx` cast to `LONG` as C does: wrapped where
/// it is 32 bits, zero-extended where it is 64 (pcsc-lite on 64-bit).
const fn code(c: u32) -> LONG {
    c as LONG
}

pub const SCARD_S_SUCCESS: LONG = 0;
pub const SCARD_E_CANCELLED: LONG = code(0x8010_0002);
pub const SCARD_E_TIMEOUT: LONG = code(0x8010_000A);
pub const SCARD_E_SHARING_VIOLATION: LONG = code(0x8010_000B);
pub const SCARD_E_NO_SMARTCARD: LONG = code(0x8010_000C);
pub const SCARD_E_INSUFFICIENT_BUFFER: LONG = code(0x8010_0008);
pub const SCARD_E_UNKNOWN_READER: LONG = code(0x8010_0009);
pub const SCARD_E_READER_UNAVAILABLE: LONG = code(0x8010_0017);
pub const SCARD_E_NO_SERVICE: LONG = code(0x8010_001D);
pub const SCARD_E_SERVICE_STOPPED: LONG = code(0x8010_001E);
pub const SCARD_E_NO_READERS_AVAILABLE: LONG = code(0x8010_002E);
pub const SCARD_W_UNRESPONSIVE_CARD: LONG = code(0x8010_0066);
pub const SCARD_W_UNPOWERED_CARD: LONG = code(0x8010_0067);
pub const SCARD_W_RESET_CARD: LONG = code(0x8010_0068);
pub const SCARD_W_REMOVED_CARD: LONG = code(0x8010_0069);

pub const SCARD_SCOPE_USER: DWORD = 0;
pub const SCARD_SHARE_SHARED: DWORD = 2;
pub const SCARD_PROTOCOL_T0: DWORD = 1;
pub const SCARD_PROTOCOL_T1: DWORD = 2;
pub const SCARD_LEAVE_CARD: DWORD = 0;

pub const SCARD_STATE_UNAWARE: DWORD = 0x0000;
pub const SCARD_STATE_PRESENT: DWORD = 0x0020;
pub const SCARD_STATE_MUTE: DWORD = 0x0200;

#[cfg(windows)]
pub const ATR_BUFFER_SIZE: usize = 36;
#[cfg(not(windows))]
pub const ATR_BUFFER_SIZE: usize = 33;

#[cfg_attr(not(target_os = "macos"), repr(C))]
#[cfg_attr(target_os = "macos", repr(C, packed))]
#[derive(Clone, Copy)]
pub struct SCARD_IO_REQUEST {
    pub dwProtocol: DWORD,
    pub cbPciLength: DWORD,
}

#[cfg_attr(not(target_os = "macos"), repr(C))]
#[cfg_attr(target_os = "macos", repr(C, packed))]
#[derive(Clone, Copy)]
pub struct SCARD_READERSTATE {
    pub szReader: *const c_char,
    pub pvUserData: *mut c_void,
    pub dwCurrentState: DWORD,
    pub dwEventState: DWORD,
    pub cbAtr: DWORD,
    pub rgbAtr: [u8; ATR_BUFFER_SIZE],
}

type Establish =
    unsafe extern "system" fn(DWORD, *const c_void, *const c_void, *mut SCARDCONTEXT) -> LONG;
type Release = unsafe extern "system" fn(SCARDCONTEXT) -> LONG;
type ListReaders =
    unsafe extern "system" fn(SCARDCONTEXT, *const c_char, *mut c_char, *mut DWORD) -> LONG;
type GetStatusChange =
    unsafe extern "system" fn(SCARDCONTEXT, DWORD, *mut SCARD_READERSTATE, DWORD) -> LONG;
type Connect = unsafe extern "system" fn(
    SCARDCONTEXT,
    *const c_char,
    DWORD,
    DWORD,
    *mut SCARDHANDLE,
    *mut DWORD,
) -> LONG;
type Disconnect = unsafe extern "system" fn(SCARDHANDLE, DWORD) -> LONG;
type Transaction = unsafe extern "system" fn(SCARDHANDLE) -> LONG;
type EndTransaction = unsafe extern "system" fn(SCARDHANDLE, DWORD) -> LONG;
type Transmit = unsafe extern "system" fn(
    SCARDHANDLE,
    *const SCARD_IO_REQUEST,
    *const u8,
    DWORD,
    *mut SCARD_IO_REQUEST,
    *mut u8,
    *mut DWORD,
) -> LONG;

/// The calls, wherever they come from.
pub struct Api {
    pub establish: Establish,
    pub release: Release,
    pub list_readers: ListReaders,
    pub get_status_change: GetStatusChange,
    pub connect: Connect,
    pub disconnect: Disconnect,
    pub begin_transaction: Transaction,
    pub end_transaction: EndTransaction,
    pub transmit: Transmit,
}

#[cfg(any(target_os = "macos", windows))]
mod linked {
    use super::*;

    #[cfg_attr(target_os = "macos", link(name = "PCSC", kind = "framework"))]
    #[cfg_attr(windows, link(name = "winscard"))]
    unsafe extern "system" {
        pub fn SCardEstablishContext(
            dwScope: DWORD,
            pvReserved1: *const c_void,
            pvReserved2: *const c_void,
            phContext: *mut SCARDCONTEXT,
        ) -> LONG;
        pub fn SCardReleaseContext(hContext: SCARDCONTEXT) -> LONG;
        #[cfg_attr(windows, link_name = "SCardListReadersA")]
        pub fn SCardListReaders(
            hContext: SCARDCONTEXT,
            mszGroups: *const c_char,
            mszReaders: *mut c_char,
            pcchReaders: *mut DWORD,
        ) -> LONG;
        #[cfg_attr(windows, link_name = "SCardGetStatusChangeA")]
        pub fn SCardGetStatusChange(
            hContext: SCARDCONTEXT,
            dwTimeout: DWORD,
            rgReaderStates: *mut SCARD_READERSTATE,
            cReaders: DWORD,
        ) -> LONG;
        #[cfg_attr(windows, link_name = "SCardConnectA")]
        pub fn SCardConnect(
            hContext: SCARDCONTEXT,
            szReader: *const c_char,
            dwShareMode: DWORD,
            dwPreferredProtocols: DWORD,
            phCard: *mut SCARDHANDLE,
            pdwActiveProtocol: *mut DWORD,
        ) -> LONG;
        pub fn SCardDisconnect(hCard: SCARDHANDLE, dwDisposition: DWORD) -> LONG;
        pub fn SCardBeginTransaction(hCard: SCARDHANDLE) -> LONG;
        pub fn SCardEndTransaction(hCard: SCARDHANDLE, dwDisposition: DWORD) -> LONG;
        pub fn SCardTransmit(
            hCard: SCARDHANDLE,
            pioSendPci: *const SCARD_IO_REQUEST,
            pbSendBuffer: *const u8,
            cbSendLength: DWORD,
            pioRecvPci: *mut SCARD_IO_REQUEST,
            pbRecvBuffer: *mut u8,
            pcbRecvLength: *mut DWORD,
        ) -> LONG;
    }

    pub static API: Api = Api {
        establish: SCardEstablishContext,
        release: SCardReleaseContext,
        list_readers: SCardListReaders,
        get_status_change: SCardGetStatusChange,
        connect: SCardConnect,
        disconnect: SCardDisconnect,
        begin_transaction: SCardBeginTransaction,
        end_transaction: SCardEndTransaction,
        transmit: SCardTransmit,
    };
}

/// The calls, or why there are none (pcsc-lite not installed; on macOS,
/// a sandboxed process without the smart card entitlement).
#[cfg(windows)]
pub fn api() -> Result<&'static Api, String> {
    Ok(&linked::API)
}

#[cfg(target_os = "macos")]
pub fn api() -> Result<&'static Api, String> {
    use std::sync::OnceLock;
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    if !*ALLOWED.get_or_init(|| !macos::sandboxed() || macos::smartcard_entitlement()) {
        return Err(NO_ENTITLEMENT.into());
    }
    Ok(&linked::API)
}

/// Why a sandboxed macOS process does not touch PC/SC without the
/// entitlement: the smart card service turns it away (it sees no
/// readers), and Apple's PCSC framework then crashes the process after a
/// few dozen calls, in its own XPC callback.
#[cfg(target_os = "macos")]
pub const NO_ENTITLEMENT: &str = "this Gallium Signer lacks macOS's smart card entitlement, so the system hides the card readers from it";

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{c_char, c_int, c_void};

    type CFTypeRef = *const c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: CFTypeRef;
        fn CFStringCreateWithCString(
            alloc: CFTypeRef,
            s: *const c_char,
            encoding: u32,
        ) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecTaskCreateFromSelf(alloc: CFTypeRef) -> CFTypeRef;
        fn SecTaskCopyValueForEntitlement(
            task: CFTypeRef,
            entitlement: CFTypeRef,
            error: *mut CFTypeRef,
        ) -> CFTypeRef;
    }

    unsafe extern "C" {
        // libsystem_sandbox: nonzero when the process is sandboxed.
        fn sandbox_check(pid: c_int, operation: *const c_char, filter: c_int, ...) -> c_int;
        fn getpid() -> c_int;
    }

    const UTF8: u32 = 0x0800_0100;
    const SANDBOX_FILTER_NONE: c_int = 0;

    pub fn sandboxed() -> bool {
        // SAFETY: no operation and no filter: asks only whether this
        // process has a sandbox.
        unsafe { sandbox_check(getpid(), std::ptr::null(), SANDBOX_FILTER_NONE) != 0 }
    }

    /// Whether this process's code signature grants
    /// `com.apple.security.smartcard` (a boolean true).
    pub fn smartcard_entitlement() -> bool {
        // SAFETY: CoreFoundation and Security calls with valid arguments;
        // every object we create or copy is released once; the value is
        // only compared by pointer with the `kCFBooleanTrue` singleton.
        unsafe {
            let task = SecTaskCreateFromSelf(std::ptr::null());
            if task.is_null() {
                return false;
            }
            let name = CFStringCreateWithCString(
                std::ptr::null(),
                c"com.apple.security.smartcard".as_ptr(),
                UTF8,
            );
            let mut ok = false;
            if !name.is_null() {
                let v = SecTaskCopyValueForEntitlement(task, name, std::ptr::null_mut());
                if !v.is_null() {
                    ok = v == kCFBooleanTrue;
                    CFRelease(v);
                }
                CFRelease(name);
            }
            CFRelease(task);
            ok
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn api() -> Result<&'static Api, String> {
    use std::sync::OnceLock;
    static API: OnceLock<Result<Api, String>> = OnceLock::new();
    API.get_or_init(dynamic::load)
        .as_ref()
        .map_err(Clone::clone)
}

#[cfg(not(any(target_os = "macos", windows)))]
mod dynamic {
    use super::*;
    use std::ffi::CStr;

    /// Looks up `name` in the library `lib` and returns it as a function
    /// pointer of type `F`.
    ///
    /// # Safety
    /// `F` must be the function pointer type the library declares for
    /// `name`.
    unsafe fn symbol<F: Copy>(lib: *mut c_void, name: &CStr) -> Result<F, String> {
        // SAFETY: `lib` is a handle from dlopen, never closed; `name` is
        // NUL-terminated.
        let p = unsafe { libc::dlsym(lib, name.as_ptr()) };
        if p.is_null() {
            return Err(format!("pcsc-lite has no {}", name.to_str().unwrap_or("?")));
        }
        assert_eq!(std::mem::size_of::<F>(), std::mem::size_of::<*mut c_void>());
        // SAFETY: a non-null symbol of the type the caller vouches for;
        // function and data pointers have the same size here (checked).
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, F>(&p) })
    }

    pub fn load() -> Result<Api, String> {
        let mut lib = std::ptr::null_mut();
        for name in [c"libpcsclite.so.1", c"libpcsclite.so"] {
            // SAFETY: a NUL-terminated name; the handle is kept for the
            // life of the process.
            lib = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if !lib.is_null() {
                break;
            }
        }
        if lib.is_null() {
            return Err("pcsc-lite (libpcsclite.so.1) is not installed".into());
        }
        // SAFETY: each type is the one pcsc-lite's winscard.h declares.
        unsafe {
            Ok(Api {
                establish: symbol(lib, c"SCardEstablishContext")?,
                release: symbol(lib, c"SCardReleaseContext")?,
                list_readers: symbol(lib, c"SCardListReaders")?,
                get_status_change: symbol(lib, c"SCardGetStatusChange")?,
                connect: symbol(lib, c"SCardConnect")?,
                disconnect: symbol(lib, c"SCardDisconnect")?,
                begin_transaction: symbol(lib, c"SCardBeginTransaction")?,
                end_transaction: symbol(lib, c"SCardEndTransaction")?,
                transmit: symbol(lib, c"SCardTransmit")?,
            })
        }
    }
}
