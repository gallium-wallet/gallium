//! `--screenshot DIR`: renders every window with the software renderer and
//! writes PNGs, so the layout can be checked without a display.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter, WindowEvent};
use slint::{PhysicalSize, Rgb8Pixel};

use crate::app::App;

struct ShotPlatform {
    windows: Rc<RefCell<Vec<Rc<MinimalSoftwareWindow>>>>,
    start: Instant,
}

impl Platform for ShotPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let w = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        self.windows.borrow_mut().push(w.clone());
        Ok(w)
    }

    fn duration_since_start(&self) -> Duration {
        self.start.elapsed()
    }
}

const SCALE: f32 = 2.0;

/// The window as pixels, and their width and height.
fn draw(win: &MinimalSoftwareWindow, size: (u32, u32)) -> (Vec<Rgb8Pixel>, u32, u32) {
    let (w, h) = (
        (size.0 as f32 * SCALE) as u32,
        (size.1 as f32 * SCALE) as u32,
    );
    win.dispatch_event(WindowEvent::ScaleFactorChanged {
        scale_factor: SCALE,
    });
    win.set_size(PhysicalSize::new(w, h));
    let mut buf = vec![Rgb8Pixel::default(); (w * h) as usize];
    // Let layouts and animations settle.
    for _ in 0..3 {
        slint::platform::update_timers_and_animations();
        win.request_redraw();
        win.draw_if_needed(|r| {
            r.render(&mut buf, w as usize);
        });
    }
    (buf, w, h)
}

fn save(win: &MinimalSoftwareWindow, size: (u32, u32), path: &Path) {
    let (buf, w, h) = draw(win, size);
    let file = std::fs::File::create(path).expect("create png");
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), w, h);
    enc.set_color(png::ColorType::Rgb);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().expect("png header");
    let bytes: Vec<u8> = buf.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    writer.write_image_data(&bytes).expect("png data");
    eprintln!("wrote {}", path.display());
}

/// Closes an open popup (the ☰ menu) as Escape does, so later shots of
/// the same window do not show it.
fn escape(win: &MinimalSoftwareWindow) {
    let key: slint::SharedString = slint::platform::Key::Escape.into();
    win.dispatch_event(WindowEvent::KeyPressed { text: key.clone() });
    win.dispatch_event(WindowEvent::KeyReleased { text: key });
}

pub fn run(dir: &str) {
    let dir = Path::new(dir);
    std::fs::create_dir_all(dir).expect("output dir");
    crate::fmt::SCREENSHOTS.store(true, std::sync::atomic::Ordering::Relaxed);
    let windows = Rc::new(RefCell::new(Vec::new()));
    slint::platform::set_platform(Box::new(ShotPlatform {
        windows: windows.clone(),
        start: Instant::now(),
    }))
    .expect("platform");

    let (app, _ui, _timer) = crate::app::start(true, true).expect("start");
    // Window 0: main; dialogs follow.
    let main = || windows.borrow()[0].clone();
    let main_size = (1240, 780);

    app.borrow_mut().shot_scenario();

    for (tab, name) in [
        (0, "history"),
        (3, "addresses"),
        (4, "coins"),
        (5, "compartments"),
    ] {
        app.borrow_mut().shot_tab(tab);
        save(&main(), main_size, &dir.join(format!("{name}.png")));
    }
    app.borrow_mut().shot_coins_selected();
    save(&main(), main_size, &dir.join("coins-selected.png"));
    for (n, name) in [(1, "address"), (3, "addresses-selected")] {
        app.borrow_mut().shot_addr_selected(n);
        save(&main(), main_size, &dir.join(format!("{name}.png")));
    }
    app.borrow_mut().shot_tab(0);
    app.borrow().shot_history_pending(true);
    save(&main(), (960, 560), &dir.join("history-pending.png"));
    app.borrow().shot_history_pending(false);
    app.borrow_mut().shot_tab(5);
    app.borrow().shot_app_menu();
    save(&main(), main_size, &dir.join("app-menu.png"));
    escape(&main());
    app.borrow_mut().shot_tab(0);
    app.borrow_mut().shot_tab(2);
    app.borrow_mut().shot_receive();
    save(&main(), main_size, &dir.join("receive.png"));
    app.borrow().shot_receive_vault(true);
    save(&main(), (960, 780), &dir.join("receive-vault.png"));
    app.borrow().shot_receive_vault(false);
    app.borrow_mut().shot_receive_gap();
    save(&main(), main_size, &dir.join("receive-gap.png"));
    app.borrow_mut().shot_tab(1);
    let to = app.borrow_mut().shot_send();
    app.borrow_mut().shot_send_unusable();
    save(&main(), main_size, &dir.join("send.png"));

    let real = to.clone();
    let before = windows.borrow().len();
    app.borrow_mut().shot_send_many(&real);
    app.borrow_mut().shot_send_unusable();
    save(&main(), main_size, &dir.join("send-many.png"));
    app.borrow_mut().shot_send_one(&to);
    for (view, name) in ["picker", "picker-addresses", "picker-mixing"]
        .into_iter()
        .enumerate()
    {
        app.borrow_mut().shot_picker(view as i32);
        if let Some(w) = windows.borrow().get(before) {
            save(w, (940, 700), &dir.join(format!("{name}.png")));
        }
    }

    let before = windows.borrow().len();
    app.borrow_mut().shot_review(to);
    if let Some(w) = windows.borrow().get(before) {
        save(w, (980, 700), &dir.join("review.png"));
        app.borrow_mut().shot_review_failed();
        save(w, (980, 700), &dir.join("review-failed.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_tx_file();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (620, 420), &dir.join("tx-file.png"));
        app.borrow_mut().shot_tx_file_signed();
        save(w, (620, 420), &dir.join("tx-file-signed.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_load();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (620, 400), &dir.join("load-transaction.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_tx();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (980, 700), &dir.join("tx.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_tx_in();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (980, 700), &dir.join("tx-in.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_explorer();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (1280, 800), &dir.join("explorer.png"));
        app.borrow_mut().shot_explorer_step(true, 0);
        save(w, (1280, 800), &dir.join("explorer-back.png"));
        app.borrow_mut().shot_explorer_step(true, 0);
        save(w, (1280, 800), &dir.join("explorer-before.png"));
        save(w, (700, 480), &dir.join("explorer-small.png"));
        save(w, (1280, 800), &dir.join("explorer-before.png"));
        app.borrow_mut().shot_explorer_all();
        save(w, (1280, 800), &dir.join("explorer-tree.png"));
        app.borrow_mut().shot_explorer_address();
        save(w, (1280, 800), &dir.join("explorer-address.png"));
        app.borrow_mut().shot_explorer_ask();
        save(w, (1280, 800), &dir.join("explorer-reset.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_explorer_known();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (1280, 640), &dir.join("explorer-known.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_watch_address();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (720, 260), &dir.join("watch-address.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_bump_tx();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (980, 660), &dir.join("tx-unconfirmed.png"));
    }
    for mode in ["rbf", "cancel", "cpfp"] {
        let before = windows.borrow().len();
        app.borrow_mut().shot_bump(mode);
        if let Some(w) = windows.borrow().get(before) {
            save(w, (640, 420), &dir.join(format!("bump-{mode}.png")));
        } else {
            eprintln!("shots: no transaction for bump-{mode}");
        }
    }
    app.borrow_mut().shot_tab(0);
    app.borrow_mut().shot_lies();
    save(&main(), main_size, &dir.join("history-alerts.png"));
    let before = windows.borrow().len();
    app.borrow_mut().shot_alerts();
    if let Some(w) = windows.borrow().get(before) {
        save(w, (900, 520), &dir.join("alerts.png"));
    }
    let before = windows.borrow().len();
    app.borrow_mut().shot_settings();
    if let Some(w) = windows.borrow().get(before) {
        for (page, name) in [
            "general",
            "transactions",
            "servers",
            "devices",
            "privacy",
            "intelligence",
        ]
        .into_iter()
        .enumerate()
        {
            app.borrow_mut().shot_settings_page(page as i32);
            save(w, (860, 620), &dir.join(format!("settings-{name}.png")));
        }
    }

    for (f, name, size) in [
        (
            App::shot_new_wallet as fn(&mut App),
            "new-wallet.png",
            (560, 330),
        ),
        (App::shot_watch, "watch.png", (720, 520)),
        (App::shot_test_backup, "test-backup.png", (640, 520)),
        (App::shot_cert, "certificate.png", (640, 520)),
        (App::shot_certs, "certificates.png", (900, 420)),
        (App::shot_cert_view, "certificate-view.png", (720, 900)),
        (App::shot_addr_txs, "address-txs.png", (860, 460)),
        (App::shot_label, "label.png", (460, 200)),
        (App::shot_compartment, "compartment.png", (520, 330)),
        (App::shot_assign, "assign.png", (480, 260)),
    ] {
        let before = windows.borrow().len();
        f(&mut app.borrow_mut());
        if let Some(w) = windows.borrow().get(before) {
            save(w, size, &dir.join(name));
        }
    }

    for (i, (name, ..)) in App::WIZARD_SHOTS.iter().enumerate() {
        let before = windows.borrow().len();
        app.borrow_mut().shot_wizard(i);
        if let Some(w) = windows.borrow().get(before) {
            // The rows of an imported vault, and the page a vault ends on, are
            // long: shown whole.
            let size = if *name == "import-ms-keys" {
                (920, 800)
            } else if *name == "new-ms-restore" {
                (920, 1150)
            } else {
                (920, 600)
            };
            save(w, size, &dir.join(format!("{name}.png")));
        }
    }

    app.borrow_mut().shot_many_wallets();
    save(&main(), main_size, &dir.join("wallets.png"));
    app.borrow_mut().shot_start_tab();
    save(&main(), main_size, &dir.join("start-tab.png"));
    app.borrow_mut().shot_leave_start_tab();

    let before = windows.borrow().len();
    app.borrow_mut().shot_dialogs();
    let ws = windows.borrow();
    if let Some(w) = ws.get(before) {
        for (page, name) in [
            "overview",
            "backup",
            "accounts",
            "export",
            "details",
            "export-electrum",
            "export-coldcard",
            "export-pay",
        ]
        .into_iter()
        .enumerate()
        {
            app.borrow_mut().shot_info_page(page as i32);
            // How to pay from there comes last on its page.
            let height = if name == "export-pay" { 2080 } else { 720 };
            save(w, (880, height), &dir.join(format!("info-{name}.png")));
        }
        for (page, name) in [(11, "backup"), (12, "accounts"), (15, "electrum")] {
            app.borrow_mut().shot_info_page(page);
            save(w, (880, 720), &dir.join(format!("info-device-{name}.png")));
        }
    }
    if let Some(w) = ws.get(before + 1) {
        save(w, (680, 460), &dir.join("message.png"));
    }
    // Resized much larger than it needs: the form stays at the top.
    if let Some(w) = ws.get(before + 2) {
        save(w, (1100, 820), &dir.join("import-keys.png"));
    }
    if let Some(w) = ws.get(before + 3) {
        save(w, (400, 400), &dir.join("about.png"));
    }
    if let Some(w) = ws.get(before + 4) {
        save(w, (640, 440), &dir.join("signing-test.png"));
    }
    if let Some(w) = ws.get(before + 5) {
        save(w, (820, 540), &dir.join("shortcuts.png"));
    }
    drop(ws);
    app.borrow_mut().shot_start();
    save(&main(), main_size, &dir.join("start.png"));
    app.borrow().shot_app_menu();
    save(&main(), main_size, &dir.join("app-menu-start.png"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WalletUi;
    use slint::ComponentHandle;

    /// The balance line lies on the grid it is read by, at every size: a
    /// line at the top of the axis is on its top line.
    #[test]
    fn the_balance_line_is_on_its_grid() {
        let windows = Rc::new(RefCell::new(Vec::new()));
        slint::platform::set_platform(Box::new(ShotPlatform {
            windows: windows.clone(),
            start: Instant::now(),
        }))
        .unwrap();
        let ui = crate::MainWindow::new().unwrap();
        ui.set_wallets(slint::ModelRc::new(slint::VecModel::from(vec![
            crate::WalletTab::default(),
        ])));
        let g = ui.global::<WalletUi>();
        let tick = |pos: f32| crate::ChartTick {
            pos,
            label: "1".into(),
        };
        g.set_chart_y_ticks(slint::ModelRc::new(slint::VecModel::from(vec![
            tick(0.0),
            tick(1.0),
        ])));
        g.set_chart_points(slint::ModelRc::new(slint::VecModel::from(vec![
            crate::ChartPoint::default(),
        ])));
        // At the top of the axis for the first half, then at the bottom.
        g.set_chart_path("M 0 0 L 500 0 L 500 100 L 1000 100".into());
        g.set_chart_area("M 0 0 L 500 0 L 500 100 L 1000 100 L 0 100 Z".into());
        g.set_chart_end(1.0);
        ui.show().unwrap();
        for size in [(960, 560), (1240, 780), (2200, 900)] {
            let (buf, w, _) = draw(&windows.borrow()[0], size);
            let w = w as usize;
            let rows: Vec<&[Rgb8Pixel]> = buf.chunks(w).collect();
            // The line: blue, and longer than anything else of that colour.
            let blue = |p: &Rgb8Pixel| p.b > 150 && p.r < 100;
            let run = |row: &[Rgb8Pixel]| row.iter().filter(|p| blue(p)).count() > w / 5;
            let lines: Vec<usize> = (0..rows.len()).filter(|y| run(rows[*y])).collect();
            let (top, bottom) = (lines[0], *lines.last().unwrap());
            assert!(bottom - top > 150, "{size:?}: {top} to {bottom}");
            // Where the line is at the bottom, the grid's top line is bare.
            let right = (0..w).rfind(|x| blue(&rows[bottom - 1][*x])).unwrap();
            let left = (0..w).find(|x| blue(&rows[top + 1][*x])).unwrap();
            let x = left + (right - left) * 3 / 4;
            let paper = rows[(top + bottom) / 2][x];
            let grid = (top - 16..bottom - 16)
                .find(|y| rows[*y][x] != paper)
                .expect("a grid line");
            assert!(
                grid.abs_diff(top) <= 4,
                "{size:?}: grid at {grid}, line at {top}"
            );
        }
    }
}
