#![cfg_attr(windows, windows_subsystem = "windows")]

slint::include_modules!();

#[cfg(test)]
mod a11y;
#[cfg(target_os = "linux")]
mod activate;
mod app;
mod chart;
mod fmt;
mod lookup;
mod models;
mod notify;
mod qr;
mod sending;
mod settings;
#[cfg(feature = "screenshot")]
mod shot;
mod signer;

/// Memory is zeroed when it is freed, whoever allocated it.
#[global_allocator]
static ALLOC: gallium_harden::Wiping = gallium_harden::Wiping::new();

#[cfg(feature = "demo")]
const USAGE: &str = "\
Gallium — Bitcoin wallet (milestone 0)

USAGE:
    gallium [--demo [--ledger-emulator PORT]]

OPTIONS:
    --demo    demo wallets on a simulated chain: real keys and signatures,
              nothing broadcast; a new demo wallet gets a few coins
    --ledger-emulator PORT
              with --demo: the signer talks to the Speculos Ledger
              emulator on 127.0.0.1:PORT instead of USB Ledgers
              (make ledger-emulator); its wallets are demo wallets
    --help    show this text
";

#[cfg(not(feature = "demo"))]
const USAGE: &str = "\
Gallium — Bitcoin wallet (milestone 0)

USAGE:
    gallium

OPTIONS:
    --help    show this text
";

fn fail(why: &str) {
    gallium_harden::fail("Gallium", why);
}

/// What the command line asks for.
#[derive(Default)]
struct Options {
    demo: bool,
    ledger_emulator: Option<u16>,
}

/// Reads the command line; `None`: nothing more to do (`--help`, or the
/// screenshots are written). Without demo mode no option lets the program
/// go on, hence the allowed lints.
#[cfg_attr(not(feature = "demo"), allow(unused_mut, clippy::never_loop))]
fn options() -> Option<Options> {
    let mut o = Options::default();
    let mut args = std::env::args().skip(1);
    #[allow(clippy::while_let_on_iterator)] // `--screenshot` takes the next argument
    while let Some(a) = args.next() {
        match a.as_str() {
            #[cfg(feature = "demo")]
            "--demo" => o.demo = true,
            #[cfg(feature = "demo")]
            "--ledger-emulator" => match args.next().and_then(|p| p.parse::<u16>().ok()) {
                Some(p) => o.ledger_emulator = Some(p),
                None => {
                    fail(&format!("--ledger-emulator needs a port\n\n{USAGE}"));
                    std::process::exit(2);
                }
            },
            #[cfg(feature = "screenshot")]
            "--screenshot" => {
                shot::run(&args.next().unwrap_or_else(|| "shots".into()));
                return None;
            }
            "-h" | "--help" => {
                gallium_harden::say("Gallium", USAGE);
                return None;
            }
            other => {
                fail(&format!("unknown option {other}\n\n{USAGE}"));
                std::process::exit(2);
            }
        }
    }
    Some(o)
}

fn main() {
    // Without a console nobody sees a panic either. Those of other threads
    // do not end the program.
    #[cfg(windows)]
    std::panic::set_hook(Box::new(|p| {
        if std::thread::current().name() == Some("main") {
            fail(&format!("Gallium stopped: {p}"));
        }
    }));
    let Some(o) = options() else {
        return;
    };
    if let Some(p) = o.ledger_emulator {
        if !o.demo {
            fail(&format!(
                "--ledger-emulator works only with --demo\n\n{USAGE}"
            ));
            std::process::exit(2);
        }
        let _ = signer::LEDGER_EMULATOR.set(p);
    }
    gallium_harden::lock_down(gallium_harden::Role::App);
    if let Err(e) = app::run(o.demo) {
        fail(&format!("Gallium could not start: {e}"));
        std::process::exit(1);
    }
}
