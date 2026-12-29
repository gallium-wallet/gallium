//! `--screenshot DIR`: every scenario in the first skin, and the transaction
//! review in every skin, rendered headlessly to PNG.

use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter, WindowEvent};
use slint::{Model, PhysicalSize, Rgb8Pixel};

use crate::Preview;

struct ShotPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

/// The shots' own clock (milliseconds): it moves only when a shot is taken,
/// a second at a time, so every animation (the keyboard drawer fading, the
/// device's height) has ended before the picture is drawn.
static CLOCK_MS: AtomicU64 = AtomicU64::new(0);

impl Platform for ShotPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
    fn duration_since_start(&self) -> Duration {
        Duration::from_millis(CLOCK_MS.load(Ordering::Relaxed))
    }
}

const SCALE: f32 = 2.0;

fn save(win: &MinimalSoftwareWindow, path: &Path) {
    save_sized(win, path, 400.0, 840.0)
}

fn save_sized(win: &MinimalSoftwareWindow, path: &Path, width: f32, height: f32) {
    let (w, h) = ((width * SCALE) as u32, (height * SCALE) as u32);
    win.dispatch_event(WindowEvent::ScaleFactorChanged {
        scale_factor: SCALE,
    });
    win.set_size(PhysicalSize::new(w, h));
    CLOCK_MS.fetch_add(1000, Ordering::Relaxed);
    let mut buf = vec![Rgb8Pixel::default(); (w * h) as usize];
    for _ in 0..3 {
        slint::platform::update_timers_and_animations();
        win.request_redraw();
        win.draw_if_needed(|r| {
            r.render(&mut buf, w as usize);
        });
    }
    let file = std::fs::File::create(path).expect("png");
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), w, h);
    enc.set_color(png::ColorType::Rgb);
    enc.set_depth(png::BitDepth::Eight);
    let bytes: Vec<u8> = buf.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    enc.write_header()
        .expect("header")
        .write_image_data(&bytes)
        .expect("data");
    eprintln!("wrote {}", path.display());
}

pub fn run(dir: &str) {
    let dir = Path::new(dir);
    std::fs::create_dir_all(dir).expect("dir");
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(ShotPlatform {
        window: window.clone(),
    }))
    .expect("platform");
    let p = Preview::new(false).expect("window");
    p.ui.set_drawn_shadow(true);
    let _ = slint::ComponentHandle::show(&p.ui);
    for sc in 0..p.scenario_count() {
        p.set_scenario(sc);
        save(&window, &dir.join(format!("signer-{sc}.png")));
    }
    // The transaction: destination page and hold page in every skin.
    for sk in 0..p.skin_count() {
        p.set_skin(sk);
        p.set_scenario(3);
        p.ui.set_page(2);
        save(&window, &dir.join(format!("skin-{sk}-to.png")));
        p.ui.set_page(3);
        save(&window, &dir.join(format!("skin-{sk}-change.png")));
    }
    p.set_skin(0);
    p.set_scenario(3);
    p.ui.set_page(1);
    save(&window, &dir.join("signer-amount.png"));
    p.ui.set_page(4);
    save(&window, &dir.join("signer-fee.png"));
    p.ui.set_page(5);
    save(&window, &dir.join("signer-hold.png"));
    // An address shown on request: its QR page.
    p.set_scenario(5);
    p.ui.set_page(1);
    save(&window, &dir.join("signer-qr.png"));
    // Seed entry: a word being typed (completions on screen, keyboard
    // shuffled), then a decoy.
    if let Some(i) = p.scenario_index("Seed entry") {
        p.set_scenario(i);
        p.entry_key("⇄");
        for k in ["b", "r", "a"] {
            p.entry_key(k);
        }
        save(&window, &dir.join("signer-seed-entry.png"));
        for _ in 0..12 {
            if p.entry_wants_decoy() {
                break;
            }
            p.enter_word("abandon");
        }
        save(&window, &dir.join("signer-seed-decoy.png"));
        p.entry_key("⇄");
    }
    // An old Electrum seed's hex digits: a group being typed, then what
    // was typed to compare, and the words it is kept as.
    if let Some(i) = p.scenario_index("Electrum hex") {
        p.set_scenario(i);
        for k in ["a", "c", "b"] {
            p.entry_key(k);
        }
        save(&window, &dir.join("signer-electrum-hex.png"));
    }
    if let Some(i) = p.scenario_index("Electrum hex check") {
        p.set_scenario(i);
        save(&window, &dir.join("signer-electrum-hex-check.png"));
        p.ui.set_page(1);
        save(&window, &dir.join("signer-electrum-hex-words.png"));
    }
    // Hardware devices: the Trezor One PIN grid (3 positions clicked) and
    // waiting for a device.
    if let Some(i) = p.scenario_index("Trezor PIN") {
        p.set_scenario(i);
        p.ui.set_password("745".into());
        save(&window, &dir.join("signer-trezor-pin.png"));
    }
    if let Some(i) = p.scenario_index("On device") {
        p.set_scenario(i);
        save(&window, &dir.join("signer-on-device.png"));
    }
    // A Safe 7 over Bluetooth, step by step.
    if let Some(i) = p.scenario_index("Bluetooth") {
        p.set_scenario(i);
        p.ui.set_bluetooth(true);
        for n in 0..7 {
            p.ui.set_page(n);
            save(&window, &dir.join(format!("signer-bluetooth-{n}.png")));
        }
        p.ui.set_bluetooth(false);
    }
    // Looking for a card on the NFC reader: the light on the title line.
    if let Some(i) = p.scenario_index("Card PIN") {
        p.set_scenario(i);
        for pg in 0..2 {
            p.ui.set_page(pg);
            save(&window, &dir.join(format!("signer-card-pin-{pg}.png")));
        }
    }
    if let Some(i) = p.scenario_index("Coldcard connect") {
        p.set_scenario(i);
        save(&window, &dir.join("signer-coldcard.png"));
    }
    if let Some(i) = p.scenario_index("Coldcard Q") {
        p.set_scenario(i);
        for pg in 0..5 {
            p.ui.set_page(pg);
            save(&window, &dir.join(format!("signer-coldcard-q-{pg}.png")));
        }
    }
    if let Some(i) = p.scenario_index("NFC card") {
        p.set_scenario(i);
        save(&window, &dir.join("signer-nfc.png"));
    }
    // Watch-only: an account's first address and a watched address.
    if let Some(i) = p.scenario_index("Watch") {
        p.set_scenario(i);
        save(&window, &dir.join("signer-watch-account.png"));
        p.ui.set_page(1);
        save(&window, &dir.join("signer-watch-address.png"));
    }
    // A new key (wallet of private keys): the key, for its backup.
    if let Some(i) = p.scenario_index("New key") {
        p.set_scenario(i);
        p.ui.set_page(1);
        save(&window, &dir.join("signer-new-key.png"));
    }
    // A multisig spend: which keys sign here, and how many after.
    if let Some(i) = p.scenario_index("Multisig") {
        p.set_scenario(i);
        p.ui.set_page(1);
        save(&window, &dir.join("signer-multisig.png"));
        let last = p.ui.get_pages().row_count().saturating_sub(1);
        p.ui.set_page(last as i32);
        save(&window, &dir.join("signer-multisig-hold.png"));
    }
    // Change to a key of ours that is no address of the wallet: a payment.
    if let Some(i) = p.scenario_index("Stray change") {
        p.set_scenario(i);
        p.ui.set_page(5);
        save(&window, &dir.join("signer-stray-change.png"));
    }
    // Change to an address a restored wallet would not find.
    if let Some(i) = p.scenario_index("Far change") {
        p.set_scenario(i);
        let pages = p.ui.get_pages();
        let at = (0..pages.row_count()).find(|&n| {
            pages
                .row_data(n)
                .is_some_and(|p| p.title == "CHANGE GOES FAR")
        });
        p.ui.set_page(at.unwrap_or_default() as i32);
        save(&window, &dir.join("signer-far-change.png"));
    }
    // A refusal: the broken rule.
    if let Some(i) = p.scenario_index("Policy refusal") {
        p.set_scenario(i);
        p.ui.set_page(1);
        save(&window, &dir.join("signer-policy-refusal.png"));
    }
    // Key files: a new one's password, unlocking one, one not found.
    if let Some(i) = p.scenario_index("Key file") {
        p.set_scenario(i);
        for pg in 0..4 {
            p.ui.set_page(pg);
            save(&window, &dir.join(format!("signer-key-file-{pg}.png")));
        }
    }
    // Keycard Shell: connect, sign, the densest codes, a multisig's setup
    // and address.
    if let Some(i) = p.scenario_index("Keycard Shell") {
        p.set_scenario(i);
        for pg in 0..5 {
            p.ui.set_page(pg);
            save(&window, &dir.join(format!("signer-shell-{pg}.png")));
        }
    }
    // The settings window with sample data.
    let _ = slint::ComponentHandle::hide(&p.ui);
    settings(&window, &dir.join("signer-settings.png"));
    approvals(&window, &dir.join("signer-approvals.png"));
    // The windows share one surface: another program's comes last, so it
    // cannot stay on the signer's shots.
    bluetooth(&window, dir);
}

/// `gallium-bluetooth`'s window: looking for devices, connected with a
/// packet going by, and connected in every skin.
fn bluetooth(window: &MinimalSoftwareWindow, dir: &Path) {
    use slint::{ModelRc, VecModel};
    let w = crate::BluetoothWindow::new().expect("bluetooth");
    let _ = slint::ComponentHandle::show(&w);
    let shot = |name: &str| {
        let path = dir.join(format!("bluetooth-{name}.png"));
        save_sized(window, &path, 340.0, 112.0);
    };
    let skins = crate::skins::builtin();
    w.set_skin(skins[0].to_skin());
    w.set_status("Looking for devices: 1 nearby".into());
    shot("looking");
    w.set_devices(ModelRc::new(VecModel::from(vec!["Trezor Safe 7".into()])));
    for (i, s) in skins.iter().enumerate() {
        w.set_skin(s.to_skin());
        shot(&format!("connected-{i}"));
    }
}

fn approvals(window: &MinimalSoftwareWindow, path: &Path) {
    use slint::{ModelRc, VecModel};
    let a = crate::SignerApprovals::new().expect("approvals");
    a.set_wallets(ModelRc::new(VecModel::from(vec![
        "All wallets".into(),
        "Savings".into(),
        "Spending".into(),
    ])));
    a.set_rows(ModelRc::new(VecModel::from(crate::approvals::sample())));
    a.set_selected(0);
    let _ = slint::ComponentHandle::show(&a);
    save_sized(window, path, 860.0, 560.0);
}

fn settings(window: &MinimalSoftwareWindow, path: &Path) {
    use crate::{CheckRow, SignerSettings};
    use slint::{ModelRc, VecModel};
    let s = SignerSettings::new().expect("settings");
    let checks = gallium_harden::self_check(gallium_harden::Role::Signer)
        .into_iter()
        .map(|c| CheckRow {
            name: c.name.into(),
            state: c.state as i32,
            detail: c.detail.into(),
        })
        .collect::<Vec<_>>();
    s.set_checks(ModelRc::new(VecModel::from(checks)));
    s.set_wallets(ModelRc::new(VecModel::from(vec!["Savings".into()])));
    s.set_cameras(ModelRc::new(VecModel::from(vec![
        "System default".into(),
        "FaceTime HD Camera".into(),
        "iPhone Camera".into(),
    ])));
    s.set_camera_index(2);
    s.set_devices(ModelRc::new(VecModel::from(
        [
            ("Passport", true),
            ("Keycard Shell", true),
            ("Keycard (NFC card, no screen)", true),
            ("BitBox02", true),
            ("Trezor", false),
            ("Ledger", true),
            ("Coldcard", true),
            ("TAPSIGNER (NFC card, no screen)", true),
            ("Tangem (NFC card, no screen)", true),
            ("Camera (reads QR codes, e.g. Passport's)", true),
            (
                "NFC (card readers: TAPSIGNER, SATSCARD, Tangem, Keycard)",
                false,
            ),
        ]
        .map(|(name, on)| crate::DeviceRow {
            name: name.into(),
            on,
        })
        .to_vec(),
    )));
    s.set_no_mixing(true);
    s.set_max_daily("1".into());
    s.set_max_fee_rate("500".into());
    s.set_max_fee_percent("10".into());
    s.set_status("Saved in the wallet file.".into());
    let _ = slint::ComponentHandle::show(&s);
    save_sized(window, path, 520.0, 720.0);
}
