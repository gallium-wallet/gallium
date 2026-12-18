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
Illidium — Bitcoin wallet (milestone 0)

USAGE:
    illidium [--demo]

OPTIONS:
    --demo    open a demo wallet and the demo controls: real keys and
              signatures on a simulated chain; nothing leaves this computer
    --help    show this text
";

fn main() {
    let mut demo = false;
    let mut args = std::env::args().skip(1);
    #[allow(clippy::while_let_on_iterator)] // `--screenshot` takes the next argument
    while let Some(a) = args.next() {
        match a.as_str() {
            "--demo" => demo = true,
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
    illidium_harden::lock_down(illidium_harden::Role::App);
    if let Err(e) = app::run(demo) {
        eprintln!("illidium: {e}");
        std::process::exit(1);
    }
}
