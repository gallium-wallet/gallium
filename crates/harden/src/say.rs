//! What a program prints, on Windows too: there Gallium's programs have no
//! console, and what they print goes nowhere unless it is redirected.

/// Lets this process print to the command line it was started from.
/// Returns whether what it prints can be seen. Only for a process about to
/// end: closing that command line ends every process attached to it.
pub fn use_console() -> bool {
    #[cfg(windows)]
    return windows::use_console();
    #[cfg(not(windows))]
    true
}

/// Prints `text` for the user, or on Windows without a command line to
/// print to shows it in a message box and waits until it is closed.
pub fn say(title: &str, text: &str) {
    if use_console() {
        println!("{text}");
    } else {
        message_box(title, text);
    }
}

/// Says why the program cannot go on: printed, and on Windows always in a
/// message box as well.
pub fn fail(title: &str, text: &str) {
    use_console();
    eprintln!("{title}: {text}");
    message_box(title, text);
}

#[cfg(not(windows))]
fn message_box(_title: &str, _text: &str) {}

#[cfg(windows)]
use windows::message_box;

#[cfg(windows)]
mod windows {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE,
        STD_OUTPUT_HANDLE, SetStdHandle,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MessageBoxW,
    };

    fn std_handle(which: STD_HANDLE) -> Option<HANDLE> {
        // SAFETY: takes no pointers.
        let h = unsafe { GetStdHandle(which) };
        (!h.is_null() && h != INVALID_HANDLE_VALUE).then_some(h)
    }

    pub fn use_console() -> bool {
        let both = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];
        let redirected = both.map(std_handle);
        // SAFETY: takes no pointers; fails when there is no console there.
        let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } != 0;
        // What was redirected to a file or a pipe still goes there.
        for (which, h) in both.into_iter().zip(redirected) {
            if let Some(h) = h {
                // SAFETY: `h` was this process's own handle a moment ago.
                unsafe { SetStdHandle(which, h) };
            }
        }
        attached || redirected.iter().any(Option::is_some)
    }

    pub fn message_box(title: &str, text: &str) {
        let wide =
            |s: &str| -> Vec<u16> { s.encode_utf16().filter(|c| *c != 0).chain([0]).collect() };
        let (title, text) = (wide(title), wide(text));
        // SAFETY: both are NUL-terminated and outlive the call; no owner.
        unsafe {
            MessageBoxW(
                null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND,
            )
        };
    }
}
