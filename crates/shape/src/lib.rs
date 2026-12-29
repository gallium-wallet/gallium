//! Windows: whether the see-through parts of a window drawn with OpenGL
//! are see-through is up to the graphics driver; some show them black. A
//! window cut to a shape has no such parts, on every driver, and clicks
//! beside the shape reach what is behind it.
#![cfg(windows)]

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::{HWND, POINT, RECT};
use windows::Win32::Graphics::Gdi::{
    ClientToScreen, CreateRoundRectRgn, DeleteObject, SetWindowRgn,
};
use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;

/// A rounded rectangle in a window's content, in pixels of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rounded {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub radius: i32,
}

/// Cuts the window to `shape`, until the next call. False if it could not.
pub fn cut(window: &impl HasWindowHandle, shape: Rounded) -> bool {
    let Ok(RawWindowHandle::Win32(handle)) = window.window_handle().map(|h| h.as_raw()) else {
        return false;
    };
    let hwnd = HWND(handle.hwnd.get() as *mut _);
    let mut frame = RECT::default();
    let mut content = POINT::default();
    // SAFETY: a live window, borrowed by the caller, and valid places for
    // the answers.
    let known = unsafe {
        GetWindowRect(hwnd, &mut frame).is_ok() && ClientToScreen(hwnd, &mut content).as_bool()
    };
    if !known {
        return false;
    }
    // Measured from the window's corner, not from its content's.
    let x = content.x.saturating_sub(frame.left).saturating_add(shape.x);
    let y = content.y.saturating_sub(frame.top).saturating_add(shape.y);
    let round = shape.radius.saturating_mul(2);
    // SAFETY: numbers only. The right and bottom edges are not part of it.
    let region = unsafe {
        CreateRoundRectRgn(
            x,
            y,
            x.saturating_add(shape.width).saturating_add(1),
            y.saturating_add(shape.height).saturating_add(1),
            round,
            round,
        )
    };
    if region.is_invalid() {
        return false;
    }
    // SAFETY: a live window and a new region, which is the system's once
    // this succeeds.
    if unsafe { SetWindowRgn(hwnd, Some(region), true) } != 0 {
        return true;
    }
    // SAFETY: not taken by the system, so still ours: freed once.
    let _ = unsafe { DeleteObject(region.into()) };
    false
}
