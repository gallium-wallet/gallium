//! `gallium-launcher`: what starts when Gallium is opened. It starts the
//! app, and the signer and `gallium-bluetooth` when the app asks for them
//! (`gallium_harden::launch`), and connects them with pipes of which it
//! keeps no end. It has no window and no network code, reads one letter at
//! a time from the app and nothing from the others.
//!
//! The app asks with a letter only: which program is started, and with what
//! arguments, is decided here. When the app ends, the others do.
//!
//! Opening Gallium again brings the app to the front.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;

use gallium_harden::launch::{App, Program, Slot};

#[cfg(all(unix, not(target_os = "macos")))]
mod again;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(feature = "demo")]
const USAGE: &str = "\
Gallium — Bitcoin wallet

USAGE:
    gallium-launcher [--demo [--ledger-emulator PORT]]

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
Gallium — Bitcoin wallet

USAGE:
    gallium-launcher

OPTIONS:
    --help    show this text
";

/// What the command line asks for.
#[derive(Default, Debug, PartialEq)]
struct Options {
    demo: bool,
    ledger_emulator: Option<u16>,
}

/// Reads the command line; `Ok(None)`: show the usage. Without demo mode no
/// option lets the program go on, hence the allowed lints.
#[cfg_attr(not(feature = "demo"), allow(unused_mut, clippy::never_loop))]
fn options(mut args: impl Iterator<Item = String>) -> Result<Option<Options>, String> {
    let mut o = Options::default();
    #[allow(clippy::while_let_on_iterator)] // `--ledger-emulator` takes the next argument
    while let Some(a) = args.next() {
        match a.as_str() {
            #[cfg(feature = "demo")]
            "--demo" => o.demo = true,
            #[cfg(feature = "demo")]
            "--ledger-emulator" => match args.next().and_then(|p| p.parse().ok()) {
                Some(p) => o.ledger_emulator = Some(p),
                None => return Err("--ledger-emulator needs a port".into()),
            },
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown option {other}")),
        }
    }
    if o.ledger_emulator.is_some() && !o.demo {
        return Err("--ledger-emulator works only with --demo".into());
    }
    Ok(Some(o))
}

/// Where one of our programs is: in its `bundle` inside the app bundle on
/// macOS, next to this executable elsewhere. Debug builds may override it
/// with the variable `var`.
fn locate(program: &str, bundle: &str, var: &str) -> Result<PathBuf, String> {
    if cfg!(debug_assertions)
        && let Some(p) = std::env::var_os(var)
    {
        return Ok(p.into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Where the file is, not a link to it.
    #[cfg(unix)]
    let exe = exe.canonicalize().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("no directory for this executable")?;
    let name = format!("{program}{}", std::env::consts::EXE_SUFFIX);
    let mut candidates = Vec::new();
    if cfg!(target_os = "macos") {
        candidates.push(
            dir.join("../Helpers")
                .join(bundle)
                .join("Contents/MacOS")
                .join(&name),
        );
    }
    candidates.push(dir.join(&name));
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} not found next to {}", exe.display()))
}

/// Starts the app and serves it until it ends; its exit code. `started` is
/// given the app once it runs.
fn run(o: &Options, started: impl FnOnce(&App)) -> Result<i32, String> {
    let exe = locate("gallium", "Gallium.app", "GALLIUM_APP")?;
    let mut args = vec!["--launched"];
    if o.demo {
        args.push("--demo");
    }
    let mut app = App::start(&exe, &args).map_err(|e| format!("{}: {e}", exe.display()))?;
    started(&app);

    let pid = app.pid().to_string();
    let port = o.ledger_emulator.map(|p| p.to_string());
    let mut signer_args = vec!["--pipe"];
    // Whom it gives the keyboard back to.
    if cfg!(target_os = "macos") {
        signer_args.extend(["--app", &pid]);
    }
    if let Some(p) = &port {
        signer_args.extend(["--ledger-emulator", p]);
    }
    let (mut signer, mut bluetooth) = (Slot::default(), Slot::default());
    while let Some(p) = app.asked() {
        let (slot, args, found) = match p {
            Program::Signer => (
                &mut signer,
                &signer_args[..],
                locate("gallium-signer", "Gallium Signer.app", "GALLIUM_SIGNER"),
            ),
            Program::Bluetooth => (
                &mut bluetooth,
                &["--pipe"][..],
                locate(
                    "gallium-bluetooth",
                    "Gallium Bluetooth.app",
                    "GALLIUM_BLUETOOTH",
                ),
            ),
        };
        let r = found
            .map_err(std::io::Error::other)
            .and_then(|exe| slot.start(&exe, args));
        if let Err(e) = app.give(p, r) {
            eprintln!("gallium-launcher: {e}");
        }
    }
    signer.finish();
    bluetooth.finish();
    Ok(app.wait())
}

fn fail(why: &str) -> ! {
    gallium_harden::fail("Gallium", why);
    std::process::exit(1);
}

fn main() {
    let o = match options(std::env::args().skip(1)) {
        Ok(Some(o)) => o,
        Ok(None) => return gallium_harden::say("Gallium", USAGE),
        Err(e) => {
            gallium_harden::fail("Gallium", &format!("{e}\n\n{USAGE}"));
            std::process::exit(2);
        }
    };
    // Before anything is opened, and before any thread.
    gallium_harden::spawn::close_inherited();
    gallium_harden::lock_down(gallium_harden::Role::Launcher);

    #[cfg(target_os = "macos")]
    macos::serve(move |started| run(&o, started));

    #[cfg(not(target_os = "macos"))]
    {
        // Demo wallets can be open beside the real ones.
        let name = if o.demo {
            "gallium-launcher-demo"
        } else {
            "gallium-launcher"
        };
        #[cfg(windows)]
        if !gallium_harden::first(name) {
            if let Ok(exe) = locate("gallium", "", "GALLIUM_APP") {
                gallium_harden::bring_front("Gallium", &exe);
            }
            return;
        }
        #[cfg(windows)]
        let started = |app: &App| gallium_harden::allow_front(app.pid());
        #[cfg(unix)]
        let first = match again::first(name) {
            again::Place::Taken => return,
            again::Place::Ours(l) => l,
        };
        #[cfg(unix)]
        let started = move |app: &App| {
            if let Some(l) = first {
                l.serve(app.front());
            }
        };
        match run(&o, started) {
            Ok(code) => std::process::exit(code),
            Err(e) => fail(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(args: &[&str]) -> Result<Option<Options>, String> {
        options(args.iter().map(|a| a.to_string()))
    }

    #[test]
    fn command_line() {
        assert_eq!(read(&[]), Ok(Some(Options::default())));
        assert_eq!(read(&["--help"]), Ok(None));
        assert!(read(&["--launched"]).is_err());
        assert!(read(&["--ledger-emulator", "9999"]).is_err());
        assert!(read(&["wallet"]).is_err());
        if cfg!(feature = "demo") {
            let o = read(&["--demo", "--ledger-emulator", "9999"])
                .unwrap()
                .unwrap();
            assert!(o.demo && o.ledger_emulator == Some(9999));
            assert!(read(&["--demo", "--ledger-emulator", "x"]).is_err());
        } else {
            assert!(read(&["--demo"]).is_err());
        }
    }
}
