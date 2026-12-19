#![cfg_attr(windows, windows_subsystem = "windows")]

slint::include_modules!();

mod app;
mod chart;
mod fmt;
mod lookup;
mod models;
mod qr;
mod settings;
#[cfg(feature = "screenshot")]
mod shot;
mod signer;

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
              (./build.sh ledger-emulator); its wallets are demo wallets
    --help    show this text
";

fn main() {
    let mut demo = false;
    let mut ledger_emulator = None;
    let mut args = std::env::args().skip(1);
    #[allow(clippy::while_let_on_iterator)] // `--screenshot` takes the next argument
    while let Some(a) = args.next() {
        match a.as_str() {
            "--demo" => demo = true,
            "--ledger-emulator" => match args.next().and_then(|p| p.parse::<u16>().ok()) {
                Some(p) => ledger_emulator = Some(p),
                None => {
                    eprintln!("--ledger-emulator needs a port\n\n{USAGE}");
                    std::process::exit(2);
                }
            },
            #[cfg(feature = "screenshot")]
            "--screenshot" => {
                shot::run(&args.next().unwrap_or_else(|| "shots".into()));
                return;
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            other => {
                eprintln!("unknown option {other}\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    }
    if let Some(p) = ledger_emulator {
        if !demo {
            eprintln!("--ledger-emulator works only with --demo\n\n{USAGE}");
            std::process::exit(2);
        }
        let _ = signer::LEDGER_EMULATOR.set(p);
    }
    gallium_harden::lock_down(gallium_harden::Role::App);
    if let Err(e) = app::run(demo) {
        eprintln!("gallium: {e}");
        std::process::exit(1);
    }
}
