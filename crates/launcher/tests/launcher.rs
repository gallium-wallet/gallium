//! The real launcher with a stand-in app, this same program: it is started
//! as the app is, asks for the others and reports with its exit code. The
//! signer and the Bluetooth program are scripts that send back their
//! arguments and then what they are sent. (Debug builds take the programs
//! from variables, hence no test harness and not in a release build.)

#[cfg(all(target_os = "linux", debug_assertions))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "--launched") {
        linux::app();
    } else {
        linux::run();
    }
}

#[cfg(not(all(target_os = "linux", debug_assertions)))]
fn main() {}

#[cfg(all(target_os = "linux", debug_assertions))]
mod linux {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::mpsc::channel;
    use std::time::Duration;

    use gallium_harden::launch::{Link, Program};

    const CODE: i32 = 7;

    /// As `gallium` does it.
    pub fn app() {
        let (tx, again) = channel();
        let link = Link::from_stdin(move |t| drop(tx.send(t))).expect("the link");
        // Its stdin is empty now: nothing it starts gets the link.
        assert_eq!(std::io::stdin().read(&mut [0; 8]).expect("stdin"), 0);
        for (p, args) in [
            (Program::Signer, "--pipe"),
            (Program::Bluetooth, "--pipe"),
            (Program::Signer, "--pipe"),
        ] {
            let mut s = link.ask(p).expect("started");
            s.pipes.stdin.write_all(b"hello\n").expect("its stdin");
            let mut lines = BufReader::new(s.pipes.stdout).lines();
            let mut line = || lines.next().expect("a line").expect("its stdout");
            assert_eq!(line(), args);
            // Nothing of whoever opened Gallium.
            assert_eq!(line(), "stray: 0");
            assert_eq!(line(), "hello");
        }
        // Opened again, by itself and through the app: no second one.
        for _ in 0..2 {
            let launcher = std::env::var("LAUNCHER").expect("LAUNCHER");
            let ended = Command::new(launcher)
                .env("XDG_ACTIVATION_TOKEN", "token-1")
                .status()
                .expect("a second launcher");
            assert!(ended.success());
            let token = again.recv_timeout(Duration::from_secs(5));
            assert_eq!(token, Ok(Some("token-1".into())));
        }
        std::process::exit(CODE);
    }

    pub fn run() {
        let launcher = env!("CARGO_BIN_EXE_gallium-launcher");
        let dir = std::env::temp_dir().join(format!("gallium-launch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a folder");
        let program = dir.join("program");
        let script = "#!/bin/sh\necho \"$*\"\necho stray: $(ls -l /proc/$$/fd | grep -c /etc/passwd)\nexec cat\n";
        std::fs::write(&program, script).expect("the script");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("mode");

        // Opened with a file of somebody else's, number 9.
        let ended = Command::new("sh")
            .args(["-c", "exec \"$LAUNCHER\" 9</etc/passwd"])
            .env("LAUNCHER", launcher)
            .env("XDG_RUNTIME_DIR", &dir)
            .env(
                "GALLIUM_APP",
                std::env::current_exe().expect("this program"),
            )
            .env("GALLIUM_SIGNER", &program)
            .env("GALLIUM_BLUETOOTH", &program)
            .stdin(Stdio::null())
            .status()
            .expect("the launcher");
        assert_eq!(ended.code(), Some(CODE), "the app failed: see above");
        // Nothing left running.
        let script = program.display().to_string();
        for p in std::fs::read_dir("/proc").expect("/proc").flatten() {
            let line = std::fs::read(Path::new(&p.path()).join("cmdline")).unwrap_or_default();
            assert!(!String::from_utf8_lossy(&line).contains(&script));
        }
        let _ = std::fs::remove_dir_all(dir);
        println!("test the_real_launcher ... ok");
    }
}
