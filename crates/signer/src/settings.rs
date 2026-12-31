//! The signer's settings window (≡ menu → Settings…): the self-check, and
//! each open wallet's policy. Only this window changes a policy; the main
//! app cannot. The approval log has its own window (`approvals`).

use std::cell::RefCell;

use gallium_core::policy::{Policy, SignerRecord};
use gallium_harden::{Role, State};
use gallium_pipe::WalletId;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::device::with_device;
use crate::{CheckRow, DeviceRow, SignerSettings};

const MAX_SATS: u64 = 21_000_000 * 100_000_000;

thread_local! {
    static WINDOW: RefCell<Option<SignerSettings>> = const { RefCell::new(None) };
    /// The wallets in the picker, in its order.
    static IDS: RefCell<Vec<WalletId>> = const { RefCell::new(Vec::new()) };
    /// The cameras in the picker after "System default", in its order.
    static CAMERAS: RefCell<Vec<gallium_camera::Device>> = const { RefCell::new(Vec::new()) };
}

/// Shows the window, filled in afresh.
pub fn open() {
    WINDOW.with(|cell| {
        let mut c = cell.borrow_mut();
        if c.is_none() {
            let Ok(w) = SignerSettings::new() else { return };
            let weak = w.as_weak();
            w.on_dismiss(move || {
                if let Some(w) = weak.upgrade() {
                    let _ = w.hide();
                    crate::focus::back_to_app();
                }
            });
            w.window().on_close_requested(|| {
                crate::focus::back_to_app();
                slint::CloseRequestResponse::HideWindow
            });
            let weak = w.as_weak();
            w.on_pick_wallet(move |i| {
                if let Some(w) = weak.upgrade() {
                    show_wallet(&w, i as usize, "");
                }
            });
            let weak = w.as_weak();
            w.on_pick_camera(move |i| {
                if let Some(w) = weak.upgrade() {
                    pick_camera(&w, i as usize);
                }
            });
            let weak = w.as_weak();
            w.on_device_on(move |i, on| {
                if let Some(w) = weak.upgrade() {
                    device_on(&w, i as usize, on);
                }
            });
            let weak = w.as_weak();
            w.on_quirk_on(move |i, on| {
                if let Some(w) = weak.upgrade() {
                    quirk_on(&w, i as usize, on);
                }
            });
            let weak = w.as_weak();
            w.on_save_policy(move || {
                if let Some(w) = weak.upgrade() {
                    save(&w);
                }
            });
            *c = Some(w);
        }
        if let Some(w) = c.as_ref() {
            fill(w);
            let _ = w.show();
            // Asked by the app: come forward, over the app's windows (the
            // app yields the focus to us first).
            #[cfg(target_os = "macos")]
            if let Some(mtm) = objc2::MainThreadMarker::new() {
                let app = objc2_app_kit::NSApplication::sharedApplication(mtm);
                if objc2::available!(macos = 14.0) {
                    app.activate();
                } else {
                    #[allow(deprecated)]
                    app.activateIgnoringOtherApps(true);
                }
            }
            w.window().set_minimized(false);
            use slint::winit_030::WinitWindowAccessor;
            w.window().with_winit_window(|w| w.focus_window());
            #[cfg(target_os = "linux")]
            crate::front::ask(w);
        }
    });
}

fn fill(w: &SignerSettings) {
    fill_quirks(w, "");
    let checks: Vec<CheckRow> = gallium_harden::self_check(Role::Signer)
        .into_iter()
        .map(|c| CheckRow {
            name: c.name.into(),
            state: match c.state {
                State::On => 0,
                State::Partial => 1,
                State::Off => 2,
                State::Unused => 3,
            },
            detail: c.detail.into(),
        })
        .collect();
    w.set_checks(ModelRc::new(VecModel::from(checks)));
    let listeners = gallium_harden::listeners();
    w.set_listeners(listeners.map(|l| l.text()).unwrap_or_default().into());
    fill_cameras(w);
    fill_devices(w, "");
    let mut records = Vec::new();
    with_device(|d| records = d.records());
    let names: Vec<SharedString> = records.iter().map(|r| r.1.as_str().into()).collect();
    IDS.with(|ids| *ids.borrow_mut() = records.iter().map(|r| r.0).collect());
    w.set_wallets(ModelRc::new(VecModel::from(names)));
    let i = (w.get_wallet_index().max(0) as usize).min(records.len().saturating_sub(1));
    show_wallet(w, i, "");
}

fn fill_cameras(w: &SignerSettings) {
    let on = !crate::hw::is_off("camera");
    w.set_camera_on(on);
    if !on {
        // Not even listed: the camera code is not run.
        CAMERAS.with(|c| c.borrow_mut().clear());
        w.set_cameras(ModelRc::new(VecModel::from(vec![SharedString::from(
            "Camera off",
        )])));
        w.set_camera_index(0);
        w.set_camera_note("Turned off in Devices.".into());
        return;
    }
    let found = gallium_camera::devices();
    let chosen = crate::scan::chosen();
    let mut names: Vec<SharedString> = vec!["System default".into()];
    names.extend(found.iter().map(|d| SharedString::from(d.name.as_str())));
    let index = chosen
        .as_deref()
        .and_then(|id| found.iter().position(|d| d.id == id))
        .map_or(0, |i| i + 1);
    let note = match (gallium_camera::access(), found.is_empty(), &chosen) {
        (gallium_camera::Access::Unavailable, _, _) if found.is_empty() => {
            "No camera support on this system yet.".to_string()
        }
        (gallium_camera::Access::Denied, _, _) if cfg!(target_os = "linux") => {
            "This user may not use the camera (its device files belong to the group “video”).".into()
        }
        (gallium_camera::Access::Denied, _, _) if cfg!(windows) => {
            "Windows refused the camera when it was last opened: see its Settings → Privacy → Camera, also the switch for desktop apps."
                .into()
        }
        (gallium_camera::Access::Denied, _, _) => {
            "Camera access is off: System Settings → Privacy & Security → Camera.".into()
        }
        (_, true, _) if cfg!(target_os = "linux") => {
            "No camera found that works here. The built-in cameras of many newer laptops need more than Linux itself offers: a USB webcam works."
                .into()
        }
        (_, true, _) if cfg!(windows) => {
            "No camera found. “N” editions of Windows need the Media Feature Pack for one.".into()
        }
        (_, true, _) => {
            "No camera found. An iPhone shows up here when it is near, locked and on its side."
                .into()
        }
        (_, false, Some(_)) if index == 0 => {
            "The chosen camera is not connected now: the default one is used.".into()
        }
        _ => String::new(),
    };
    CAMERAS.with(|c| *c.borrow_mut() = found);
    w.set_cameras(ModelRc::new(VecModel::from(names)));
    w.set_camera_index(index as i32);
    w.set_camera_note(note.into());
}

fn devices() -> Vec<(&'static str, &'static str)> {
    crate::hw::switches()
}

/// Shows switches changed from the app, if the window is open.
pub fn refresh() {
    WINDOW.with(|cell| {
        if let Some(w) = cell.borrow().as_ref() {
            fill_devices(w, "");
            fill_quirks(w, "");
            fill_cameras(w);
        }
    });
}

fn fill_devices(w: &SignerSettings, note: &str) {
    let rows: Vec<DeviceRow> = devices()
        .into_iter()
        .map(|(id, name)| DeviceRow {
            name: name.into(),
            detail: gallium_pipe::switch_about(id).into(),
            on: !crate::hw::is_off(id),
        })
        .collect();
    w.set_devices(ModelRc::new(VecModel::from(rows)));
    w.set_devices_note(note.into());
}

fn device_on(w: &SignerSettings, i: usize, on: bool) {
    let Some((id, _)) = devices().get(i).copied() else {
        return;
    };
    let note = match crate::hw::set_on(id, on) {
        Ok(()) => {
            with_device(|d| d.notify(gallium_pipe::Event::SwitchesChanged));
            String::new()
        }
        Err(e) => format!("Not saved: {e}"),
    };
    fill_devices(w, &note);
    if id == "camera" {
        fill_cameras(w);
    }
}

fn fill_quirks(w: &SignerSettings, note: &str) {
    let rows: Vec<DeviceRow> = crate::hw::QUIRKS
        .iter()
        .map(|(id, name, about)| DeviceRow {
            name: (*name).into(),
            detail: (*about).into(),
            on: crate::hw::quirk_accepted(id),
        })
        .collect();
    w.set_quirks(ModelRc::new(VecModel::from(rows)));
    w.set_quirks_note(note.into());
}

/// Off at once; on only after ✓ on the signer.
fn quirk_on(w: &SignerSettings, i: usize, on: bool) {
    let Some((id, _, _)) = crate::hw::QUIRKS.get(i).copied() else {
        return;
    };
    let mut note = String::new();
    if on {
        with_device(|d| {
            note = match d.ask_quirk(id) {
                Ok(()) => "Confirm with ✓ on the signer.".into(),
                Err(e) => e.into(),
            };
        });
    } else if let Err(e) = crate::hw::set_quirk(id, false) {
        note = format!("Not saved: {e}");
    }
    fill_quirks(w, &note);
}

fn pick_camera(w: &SignerSettings, i: usize) {
    let id = CAMERAS.with(|c| {
        i.checked_sub(1)
            .and_then(|j| c.borrow().get(j).map(|d| d.id.clone()))
    });
    if let Err(e) = crate::scan::choose(id.as_deref()) {
        w.set_camera_note(format!("Not saved: {e}").into());
        return;
    }
    fill_cameras(w);
}

fn record_of(i: usize) -> Option<(WalletId, SignerRecord)> {
    let id = IDS.with(|ids| ids.borrow().get(i).copied())?;
    let mut found = None;
    with_device(|d| {
        found = d
            .records()
            .into_iter()
            .find(|r| r.0 == id)
            .map(|r| (r.0, r.2))
    });
    found
}

fn show_wallet(w: &SignerSettings, i: usize, status: &str) {
    w.set_wallet_index(i as i32);
    let Some((_, rec)) = record_of(i) else {
        return;
    };
    let p = &rec.policy;
    w.set_no_mixing(p.no_mixing);
    w.set_max_send(btc_field(p.max_send).into());
    w.set_max_daily(btc_field(p.max_daily).into());
    w.set_max_fee_rate(num_field(p.max_fee_rate).into());
    w.set_max_fee_percent(num_field(p.max_fee_percent).into());
    w.set_status(status.into());
    w.set_status_bad(false);
}

fn save(w: &SignerSettings) {
    let i = w.get_wallet_index().max(0) as usize;
    let bad = |why: String| {
        w.set_status(why.into());
        w.set_status_bad(true);
    };
    let Some((id, _)) = record_of(i) else {
        return bad("That wallet is no longer open.".into());
    };
    let parsed = (|| {
        Ok::<_, String>(Policy {
            no_mixing: w.get_no_mixing(),
            max_send: parse_btc(&w.get_max_send()).map_err(|e| format!("Per transaction: {e}"))?,
            max_daily: parse_btc(&w.get_max_daily()).map_err(|e| format!("Per 24 hours: {e}"))?,
            max_fee_rate: parse_num(&w.get_max_fee_rate(), 100_000)
                .map_err(|e| format!("Fee rate: {e}"))?,
            max_fee_percent: parse_num(&w.get_max_fee_percent(), 100)
                .map_err(|e| format!("Fee: {e}"))?,
        })
    })();
    let p = match parsed {
        Ok(p) => p,
        Err(e) => return bad(e),
    };
    let mut r = Err("the signer is busy".to_string());
    with_device(|d| r = d.set_policy(id, p));
    match r {
        Ok(()) => show_wallet(w, i, "Saved in the wallet file."),
        Err(e) => bad(e),
    }
}

fn btc_field(sats: u64) -> String {
    if sats == 0 {
        return String::new();
    }
    let s = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn num_field(n: u64) -> String {
    if n == 0 { String::new() } else { n.to_string() }
}

/// BTC as typed (`0.5`, `1`, `.25`, empty for no limit) to sats.
fn parse_btc(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits = |t: &str| t.chars().all(|c| c.is_ascii_digit());
    if !digits(whole) || !digits(frac) || frac.len() > 8 || (whole.is_empty() && frac.is_empty()) {
        return Err("not an amount in BTC".into());
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| "too large".to_string())?
    };
    let frac: u64 = format!("{frac:0<8}").parse().unwrap_or(0);
    let sats = whole
        .checked_mul(100_000_000)
        .and_then(|w| w.checked_add(frac))
        .filter(|s| *s <= MAX_SATS)
        .ok_or("more than 21 million BTC")?;
    Ok(sats)
}

fn parse_num(s: &str, max: u64) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let n: u64 = s
        .parse()
        .map_err(|_| "a whole number, please".to_string())?;
    if n > max {
        return Err(format!("at most {max}"));
    }
    Ok(n)
}

/// `2026-12-18 14:03`, in UTC (the signer has no time zone data).
pub(crate) fn utc(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3600,
        secs / 60 % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts() {
        assert_eq!(parse_btc(""), Ok(0));
        assert_eq!(parse_btc("0.5"), Ok(50_000_000));
        assert_eq!(parse_btc(".00000001"), Ok(1));
        assert_eq!(parse_btc("21000000"), Ok(MAX_SATS));
        assert!(parse_btc("21000000.00000001").is_err());
        assert!(parse_btc("1.123456789").is_err());
        assert!(parse_btc("1,5").is_err());
        assert!(parse_btc(".").is_err());
        assert!(parse_btc("99999999999999999999").is_err());
        assert_eq!(btc_field(50_000_000), "0.5");
        assert_eq!(btc_field(100_000_000), "1");
        assert_eq!(btc_field(0), "");
        assert_eq!(parse_num("12", 100), Ok(12));
        assert!(parse_num("101", 100).is_err());
        assert!(parse_num("1.5", 100).is_err());
    }

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01 00:00");
        assert_eq!(utc(1_797_609_371), "2026-12-18 15:56");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00");
    }
}
