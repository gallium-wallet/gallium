#![cfg_attr(windows, windows_subsystem = "windows")]

slint::include_modules!();

#[cfg(test)]
mod a11y;
mod app;
mod chart;
mod fmt;
mod lookup;
mod models;
mod notify;
mod qr;
mod sending;
mod settings;
mod setupfiles;
#[cfg(feature = "screenshot")]
mod shot;
mod signer;
mod txfiles;

/// Memory is zeroed when it is freed, whoever allocated it.
#[global_allocator]
static ALLOC: gallium_harden::Wiping = gallium_harden::Wiping::new();

fn fail(why: &str) {
    gallium_harden::fail("Gallium", why);
}

/// Opened by itself, not by the launcher: opens that instead, which knows
/// the options and starts this program again.
fn open_launcher() -> ! {
    let r = std::env::current_exe().and_then(|exe| {
        // On macOS this program is in a bundle inside the launcher's:
        // Gallium.app/Contents/Helpers/Gallium.app/Contents/MacOS/gallium.
        #[cfg(unix)]
        let exe = exe.canonicalize()?;
        let name = format!("gallium-launcher{}", std::env::consts::EXE_SUFFIX);
        let launcher = [exe.parent(), exe.ancestors().nth(5)]
            .into_iter()
            .zip(["", "MacOS"])
            .filter_map(|(dir, sub)| Some(dir?.join(sub).join(&name)))
            .find(|p| p.is_file())
            .ok_or_else(|| std::io::Error::other(format!("{name} not found next to it")))?;
        let mut c = std::process::Command::new(launcher);
        c.args(std::env::args_os().skip(1));
        // In place of this one, so that a terminal waits for it. On macOS
        // this process is known to the system as the app by now.
        #[cfg(target_os = "linux")]
        return Err::<(), _>(std::os::unix::process::CommandExt::exec(&mut c));
        #[cfg(not(target_os = "linux"))]
        c.spawn().map(drop)
    });
    if let Err(e) = r {
        fail(&format!("Gallium could not start: gallium-launcher: {e}"));
        std::process::exit(1);
    }
    std::process::exit(0);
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(feature = "screenshot")]
    if args.first().is_some_and(|a| a == "--screenshot") {
        return shot::run(args.get(1).map_or("shots", String::as_str));
    }
    // Prints what macOS holds the app to (packaging/build/sign-macos.sh).
    #[cfg(target_os = "macos")]
    if args == ["--self-check"] {
        gallium_harden::lock_down(gallium_harden::Role::App);
        let checks = gallium_harden::self_check(gallium_harden::Role::App);
        print!("{}", gallium_harden::report_text(&checks));
        return;
    }
    // As the launcher starts it: `--launched`, in demo builds with `--demo`.
    if args.first().is_none_or(|a| a != "--launched") {
        open_launcher();
    }
    let demo = cfg!(feature = "demo") && args.iter().any(|a| a == "--demo");
    gallium_harden::lock_down(gallium_harden::Role::App);
    match gallium_harden::launch::Link::from_stdin(app::opened_again) {
        Ok(l) => {
            let _ = signer::LAUNCHER.set(l);
        }
        Err(e) => {
            fail(&format!("Gallium could not start: the launcher: {e}"));
            std::process::exit(1);
        }
    }
    if let Err(e) = app::run(demo) {
        fail(&format!("Gallium could not start: {e}"));
        std::process::exit(1);
    }
}
