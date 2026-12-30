//! Windows: which program may come to the front, and Gallium opened again.

use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HWND};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, FindWindowExW, GetWindowThreadProcessId, IsIconic, SW_RESTORE,
    SetForegroundWindow, ShowWindow,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Lets process `pid` bring its window to the front: Windows lets only the
/// program the user is in do so, and those that one names.
pub fn allow_front(pid: u32) {
    // SAFETY: takes no pointers.
    unsafe { AllowSetForegroundWindow(pid) };
}

/// Whether this is the first launcher called `name` in this session. It
/// stays that until it ends.
pub fn first(name: &str) -> bool {
    let name = wide(&format!("Local\\{name}"));
    // SAFETY: a NUL-terminated name; the handle is kept, so that the name is
    // taken for as long as this process runs.
    unsafe {
        CreateMutexW(null(), 0, name.as_ptr()).is_null() || GetLastError() != ERROR_ALREADY_EXISTS
    }
}

/// Brings the window called `title` of the program at `exe` to the front.
/// Whether there is one.
pub fn bring_front(title: &str, exe: &Path) -> bool {
    let title = wide(title);
    let mut window: HWND = null_mut();
    loop {
        // SAFETY: a NUL-terminated title; `window` is null or was just found.
        window = unsafe { FindWindowExW(null_mut(), window, null(), title.as_ptr()) };
        if window.is_null() {
            return false;
        }
        if program_of(window).is_some_and(|p| Path::new(&p) == exe) {
            // SAFETY: a window handle; the calls fail if it is gone.
            unsafe {
                if IsIconic(window) != 0 {
                    ShowWindow(window, SW_RESTORE);
                }
                SetForegroundWindow(window);
            }
            return true;
        }
    }
}

/// The program a window belongs to.
fn program_of(window: HWND) -> Option<String> {
    let mut pid = 0;
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    // SAFETY: valid out-pointers, `path` writable for `len` units; the
    // process handle is closed again.
    let ok = unsafe {
        GetWindowThreadProcessId(window, &mut pid);
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let ok =
            QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut len);
        CloseHandle(process);
        ok
    };
    (ok != 0).then(|| String::from_utf16_lossy(&path[..len as usize]))
}
