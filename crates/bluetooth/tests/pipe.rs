//! The program itself, as the launcher starts it, where it has no Bluetooth
//! (on macOS it would use the radio; with a made-up BlueZ: `bluez.rs`).
#![cfg(target_os = "linux")]

use std::path::Path;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use gallium_harden::spawn::Process;
use gallium_pipe::radio::{Radio, begin};
use gallium_pipe::{Call, Client, Incoming, Outbox, Reply, Request, VERSION, serve};

const EXE: &str = env!("CARGO_BIN_EXE_gallium-bluetooth");

/// A signer's end and an app's, over OS pipes, with the real program; what
/// else the signer reads is in the receiver.
fn session() -> (Arc<Radio>, Client, Receiver<Incoming<Call>>) {
    let (sr, aw) = std::io::pipe().unwrap();
    let (ar, sw) = std::io::pipe().unwrap();
    let outbox: Arc<OnceLock<Outbox<Reply>>> = Arc::default();
    let radio = Arc::new(Radio::new({
        let ob = outbox.clone();
        move |msg| ob.get().is_some_and(|o| o.send(Reply::Radio { msg }))
    }));
    radio.allow(true);
    let (tx, rx) = channel();
    let r = radio.clone();
    let out = serve(sr, sw, move |m| match m {
        Incoming::Msg(Call {
            req: Request::Radio { msg },
            ..
        }) => r.deliver(msg),
        m => drop(tx.send(m)),
    });
    let _ = outbox.set(out);
    let mut client = Client::with_radio(ar, aw, |w| {
        let (program, pipes) = Process::spawn_own(Path::new(EXE), &["--pipe"])?;
        begin(pipes, Box::new(program), w)
    });
    client.hello("test").unwrap();
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(5)),
        Ok(Incoming::Msg(Call {
            req: Request::Hello {
                version: VERSION,
                ..
            },
            ..
        }))
    ));
    (radio, client, rx)
}

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Started by the first scan, says there is no Bluetooth, and started
/// again after it was turned off.
#[test]
fn started_when_needed() {
    let (radio, _client, _rx) = session();
    for _ in 0..2 {
        assert_eq!(radio.problem(), None);
        radio.scan().unwrap();
        until("an answer", || radio.problem().is_some());
        assert_eq!(
            radio.problem().unwrap(),
            "this computer has no Bluetooth Gallium can use"
        );
        radio.off();
    }
}

#[test]
fn locked_down() {
    let out = std::process::Command::new(EXE)
        .arg("--self-check")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("on       Network"), "{text}");
    assert!(text.contains("on       Other programs"), "{text}");
    // Skipped where the kernel has no Landlock it uses.
    if text.contains("on       Landlock") {
        assert!(text.contains("on       Files: Reads no home"), "{text}");
    }
    // Anything else on the command line does not run it.
    for bad in [
        &[][..],
        &["--pipe", "--window"],
        &["--self-check", "Paper"],
        &["--pipe", "--window", "Paper", "more"],
        &["--window", "Paper"],
    ] {
        let out = std::process::Command::new(EXE).args(bad).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
    }
}
