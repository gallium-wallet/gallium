//! `gallium-bluetooth`: the only Gallium program that uses Bluetooth. The
//! app starts it when the signer needs a wireless hardware wallet and
//! passes messages between the two (`gallium_pipe::radio`): packets come
//! and go here as they are, encrypted between the signer and the device.
//!
//! It connects only to the types of device in its table (`table.rs`), and
//! knows no wallet protocol. It keeps nothing. On macOS its sandbox allows
//! Bluetooth and nothing else, or that and drawing its window if it shows
//! one (the signer's Settings); without the sandbox it does not run.

use gallium_harden::{Role, State};

#[cfg(target_os = "macos")]
mod ble;
#[cfg(target_os = "macos")]
mod table;
#[cfg(target_os = "macos")]
mod window;

#[cfg(target_os = "macos")]
slint::include_modules!();

const USAGE: &str = "\
Gallium Bluetooth: started by Gallium when a wireless hardware wallet is used

USAGE:
    gallium-bluetooth --self-check    show what the OS enforces
";

fn main() {
    let mut args = std::env::args().skip(1);
    let arg = args.next();
    // `--window SKIN` after either.
    let (window, ok) = match (args.next().as_deref(), args.next(), args.next()) {
        (None, ..) => (None, true),
        (Some("--window"), skin @ Some(_), None) => (skin, true),
        _ => (None, false),
    };
    let role = match window {
        Some(_) => Role::BluetoothWindow,
        None => Role::Bluetooth,
    };
    if !ok || !matches!(arg.as_deref(), Some("--pipe" | "--self-check")) {
        eprint!("{USAGE}");
        std::process::exit(2);
    }
    gallium_harden::lock_down(role);
    if arg.as_deref() == Some("--self-check") {
        let checks = gallium_harden::self_check(role);
        print!("{}", gallium_harden::report_text(&checks));
        let off = checks.iter().any(|c| c.state == State::Off);
        std::process::exit(i32::from(off));
    }
    if cfg!(any(target_os = "macos", target_os = "linux")) && !gallium_harden::sandboxed() {
        eprintln!("gallium-bluetooth: no sandbox: not running");
        std::process::exit(1);
    }
    run(window);
}

#[cfg(target_os = "macos")]
fn run(window: Option<String>) {
    let (kill, work) = ble::start();
    match window {
        Some(skin) => window::run(&skin, kill, work),
        None => work(window::Show::default()),
    }
}

/// No Bluetooth on this system yet: says so to every request.
#[cfg(not(target_os = "macos"))]
fn run(_window: Option<String>) {
    use gallium_pipe::Incoming;
    use gallium_pipe::radio::{FromRadio, Status, ToRadio, serve};
    let (tx, rx) = std::sync::mpsc::channel();
    let out = serve(std::io::stdin(), std::io::stdout(), move |m| {
        let _ = tx.send(m);
    });
    for m in rx {
        match m {
            Incoming::Msg(ToRadio::Scan { .. }) => {
                out.send(FromRadio::Status {
                    status: Status::Unavailable,
                });
            }
            Incoming::Msg(ToRadio::Connect { link, .. }) => {
                out.send(FromRadio::Ended {
                    link,
                    why: gallium_pipe::radio::Text::tame("no Bluetooth here"),
                });
            }
            Incoming::Msg(ToRadio::Off) | Incoming::End(_) => break,
            Incoming::Msg(_) => {}
        }
    }
    out.flush(std::time::Duration::from_secs(1));
}
