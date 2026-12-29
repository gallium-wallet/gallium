use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::frame::{read_frame_max, write_frame};
use crate::{Call, Client, Reply, serve as serve_signer};

const WAIT: Duration = Duration::from_secs(5);

fn json<T: Serialize>(m: &T) -> String {
    serde_json::to_string(m).unwrap()
}

fn packet(n: u8) -> Packet {
    Packet::new(&[n; 244]).unwrap()
}

/// The signer's end alone, with what it sends.
fn radio() -> (Arc<Radio>, Receiver<ToRadio>) {
    let (tx, rx) = channel();
    let r = Arc::new(Radio::new(move |m| tx.send(m).is_ok()));
    r.allow(true);
    (r, rx)
}

fn found(scan: u32, device: u32) -> FromRadio {
    FromRadio::Found {
        scan,
        device,
        kind: Text::tame("trezor"),
        name: Text::tame("Trezor Safe 7"),
        says: Says::default(),
    }
}

/// Scans, finds device 0 and connects to it.
fn linked(r: &Arc<Radio>, rx: &Receiver<ToRadio>) -> (RadioLink, u32) {
    r.scan().unwrap();
    let Ok(ToRadio::Scan { scan }) = rx.recv_timeout(WAIT) else {
        panic!("a scan")
    };
    r.deliver(found(scan, 0));
    let r2 = r.clone();
    let t = thread::spawn(move || r2.connect(0, WAIT, &|| false, &|_, _| false).unwrap());
    let Ok(ToRadio::Connect {
        link, device: 0, ..
    }) = rx.recv_timeout(WAIT)
    else {
        panic!("a connection")
    };
    r.deliver(FromRadio::Linked { link });
    (t.join().unwrap(), link)
}

#[test]
fn packets_and_texts_are_bounded() {
    assert!(Packet::new(&[]).is_none() && Packet::new(&[0; MAX_PACKET + 1]).is_none());
    let p = packet(0xab);
    assert_eq!(serde_json::from_str::<Packet>(&json(&p)).unwrap(), p);
    for bad in ["", "a", "zz", &"00".repeat(MAX_PACKET + 1)] {
        assert!(
            serde_json::from_str::<Packet>(&json(&bad)).is_err(),
            "{bad}"
        );
    }
    assert_eq!(Text::tame("a\nb\u{202e}c").as_str(), "a?b?c");
    assert_eq!(Text::tame(&"x".repeat(500)).as_str().len(), MAX_TEXT);
    for bad in ["a\nb", "\u{202e}", &"x".repeat(MAX_TEXT + 1)] {
        assert!(serde_json::from_str::<Text>(&json(&bad)).is_err(), "{bad}");
    }
    // The longest message fits a frame; a longer frame is refused.
    let m = ToRadio::Send {
        link: u32::MAX,
        data: Packet::new(&[0xff; MAX_PACKET]).unwrap(),
    };
    let mut v = Vec::new();
    write_frame(&mut v, &m).unwrap();
    let back: Option<ToRadio> = read_frame_max(&mut &v[..], MAX_RADIO_FRAME).unwrap();
    assert_eq!(back, Some(m));
    let long = ((MAX_RADIO_FRAME + 1) as u32).to_be_bytes();
    assert!(read_frame_max::<_, ToRadio>(&mut &long[..], MAX_RADIO_FRAME).is_err());
}

#[test]
fn packets_both_ways_until_it_ends() {
    let (r, rx) = radio();
    let (l, link) = linked(&r, &rx);
    l.write(packet(1).bytes()).unwrap();
    assert_eq!(
        rx.recv().unwrap(),
        ToRadio::Send {
            link,
            data: packet(1)
        }
    );
    assert!(l.write(&[]).is_err());
    assert_eq!(l.read(Duration::ZERO).unwrap(), None);
    for n in [2, 3] {
        r.deliver(FromRadio::Packet {
            link,
            data: packet(n),
        });
    }
    // Another connection's is not ours.
    r.deliver(FromRadio::Packet {
        link: link + 1,
        data: packet(9),
    });
    r.deliver(FromRadio::Ended {
        link,
        why: Text::tame("out of reach"),
    });
    // What came before the end is still read, in order.
    for n in [2, 3] {
        assert_eq!(l.read(WAIT).unwrap().unwrap(), packet(n).bytes());
    }
    assert_eq!(l.read(WAIT).unwrap_err(), "out of reach");
    assert_eq!(l.write(packet(4).bytes()).unwrap_err(), "out of reach");
    // Over already: nothing to disconnect.
    drop(l);
    assert!(rx.try_recv().is_err());
    // Dropped while up, it is disconnected.
    let (l, link) = linked(&r, &rx);
    drop(l);
    assert_eq!(rx.recv().unwrap(), ToRadio::Disconnect { link });
}

#[test]
fn a_flood_ends_the_connection() {
    let (r, rx) = radio();
    let (l, link) = linked(&r, &rx);
    for _ in 0..=MAX_WAITING {
        r.deliver(FromRadio::Packet {
            link,
            data: packet(0),
        });
    }
    assert_eq!(rx.recv().unwrap(), ToRadio::Disconnect { link });
    for _ in 0..MAX_WAITING {
        l.read(Duration::ZERO).unwrap().unwrap();
    }
    assert!(l.read(Duration::ZERO).unwrap_err().contains("too much"));
    for d in 0..2 * MAX_FOUND as u32 {
        r.deliver(found(2, d));
        r.deliver(found(1, d));
    }
    assert!(r.found().len() <= MAX_FOUND);
}

#[test]
fn only_the_last_scan_counts() {
    let (r, rx) = radio();
    r.scan().unwrap();
    r.deliver(found(1, 0));
    assert_eq!(r.found().len(), 1);
    // The same device under a new name: still one.
    r.deliver(found(1, 0));
    assert_eq!(r.found().len(), 1);
    r.scan().unwrap();
    r.deliver(found(1, 0));
    assert!(r.found().is_empty());
    assert!(r.connect(0, WAIT, &|| false, &|_, _| false).is_err());
    r.deliver(found(2, 0));
    // Given up by the user, or not answered: disconnected.
    for (limit, cancel) in [(WAIT, true), (Duration::ZERO, false)] {
        assert!(r.connect(0, limit, &|| cancel, &|_, _| false).is_err());
    }
    let sent: Vec<ToRadio> = rx.try_iter().collect();
    assert_eq!(
        sent[2..],
        [
            ToRadio::Connect {
                scan: 2,
                device: 0,
                link: 1
            },
            ToRadio::Disconnect { link: 1 },
            ToRadio::Connect {
                scan: 2,
                device: 0,
                link: 2
            },
            ToRadio::Disconnect { link: 2 },
        ]
    );
}

/// The code goes to the user, their yes back, with the code it is for; not
/// what they say of a code that no longer counts.
#[test]
fn a_pairing_code_is_compared() {
    assert!(Code::new(1_000_000).is_none());
    assert!(serde_json::from_str::<Code>("1000000").is_err());
    let code = |n| Code::new(n).unwrap();
    assert_eq!(code(12_345).to_string(), "012 345");
    let (r, rx) = radio();
    r.scan().unwrap();
    r.deliver(found(1, 0));
    let (r2, r3) = (r.clone(), r.clone());
    let t = thread::spawn(move || {
        r2.connect(0, WAIT, &|| false, &|c, moot| {
            if c == code(7) {
                // Replaced by another while they look.
                r3.deliver(FromRadio::Compare {
                    link: 1,
                    code: code(8),
                });
                assert!(moot());
                return false;
            }
            assert!(c == code(8) && !moot());
            true
        })
        .map(drop)
    });
    let next = || rx.recv_timeout(WAIT).unwrap();
    while !matches!(next(), ToRadio::Connect { link: 1, .. }) {}
    // Another connection's is not ours.
    for (link, n) in [(9, 9), (1, 7)] {
        r.deliver(FromRadio::Compare {
            link,
            code: code(n),
        });
    }
    assert_eq!(
        next(),
        ToRadio::Same {
            link: 1,
            code: code(8)
        }
    );
    r.deliver(FromRadio::Linked { link: 1 });
    t.join().unwrap().unwrap();
}

/// Someone done with an old scan does not end a newer one's.
#[test]
fn released_by_its_last_user() {
    let (r, rx) = radio();
    let old = r.scan().unwrap();
    let new = r.scan().unwrap();
    r.deliver(found(new, 0));
    r.release(old);
    assert_eq!(r.found().len(), 1);
    r.release(new);
    assert!(r.found().is_empty());
    assert_eq!(rx.try_iter().last(), Some(ToRadio::Off));
}

#[test]
fn turned_off_nothing_goes_either_way() {
    let (r, rx) = radio();
    let (l, link) = linked(&r, &rx);
    r.allow(false);
    assert_eq!(rx.recv().unwrap(), ToRadio::Off);
    assert!(l.read(WAIT).is_err() && l.write(packet(0).bytes()).is_err());
    assert!(r.scan().is_err() && r.connect(0, WAIT, &|| false, &|_, _| false).is_err());
    assert!(r.problem().unwrap().contains("Settings"));
    r.deliver(FromRadio::Status {
        status: Status::Denied,
    });
    r.deliver(FromRadio::Packet {
        link,
        data: packet(0),
    });
    r.allow(false);
    drop(l);
    assert!(rx.try_recv().is_err(), "nothing asked while off");
    r.allow(true);
    assert_eq!(r.problem(), None);
    // On, but not used yet: reports nobody asked for are dropped.
    r.deliver(FromRadio::Status {
        status: Status::Denied,
    });
    assert_eq!(r.problem(), None);
}

// ------------------------------------------------- through the app

/// What the stand-in for `gallium-bluetooth` did, as the test sees it.
struct Program {
    /// Its window's skin.
    window: Option<String>,
    asked: Receiver<Incoming<ToRadio>>,
    out: Outbox<FromRadio>,
    /// Dropped when the app ends the program.
    ended: Receiver<()>,
}

/// The signer's end and the app, over OS pipes; every program the app
/// starts arrives in the receiver.
fn through_the_app() -> (Arc<Radio>, Client, Receiver<Program>) {
    let (sr, aw) = io::pipe().unwrap();
    let (ar, sw) = io::pipe().unwrap();
    let (reply_tx, reply_rx) = channel::<ToRadio>();
    let radio = Arc::new(Radio::new(move |m| reply_tx.send(m).is_ok()));
    radio.allow(true);
    let r = radio.clone();
    let out = serve_signer(sr, sw, move |m| {
        if let Incoming::Msg(Call {
            req: Request::Radio { msg },
            ..
        }) = m
        {
            r.deliver(msg);
        }
    });
    thread::spawn(move || {
        for msg in reply_rx {
            out.send(Reply::Radio { msg });
        }
    });
    let (started, programs) = channel();
    let mut client = Client::with_radio(ar, aw, move |window| {
        let (pr, w) = io::pipe()?;
        let (r, pw) = io::pipe()?;
        let (tx, asked) = channel();
        let out = serve(pr, pw, move |m| drop(tx.send(m)));
        let (guard, ended) = channel::<()>();
        let window = window.map(str::to_string);
        let _ = started.send(Program {
            window,
            asked,
            out,
            ended,
        });
        Ok((Box::new(r), Box::new(w), Box::new(guard)))
    });
    client.hello("test").unwrap();
    (radio, client, programs)
}

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < WAIT, "{what}");
        thread::sleep(Duration::from_millis(2));
    }
}

impl Program {
    fn next(&self) -> ToRadio {
        match self.asked.recv_timeout(WAIT) {
            Ok(Incoming::Msg(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    fn is_ended(&self) {
        let r = self.ended.recv_timeout(WAIT);
        assert_eq!(r, Err(std::sync::mpsc::RecvTimeoutError::Disconnected));
    }
}

#[test]
fn relayed_and_restarted() {
    let (radio, mut client, programs) = through_the_app();
    radio.scan().unwrap();
    let p = programs.recv_timeout(WAIT).unwrap();
    assert_eq!(p.next(), ToRadio::Scan { scan: 1 });
    p.out.send(found(1, 0));
    until("found", || !radio.found().is_empty());
    // The app's own calls go on between the radio's.
    assert!(client.send(Request::Ping { nonce: 1 }).is_some());
    let r2 = radio.clone();
    let t = thread::spawn(move || r2.connect(0, WAIT, &|| false, &|_, _| false).unwrap());
    let ToRadio::Connect { link, .. } = p.next() else {
        panic!("a connection")
    };
    p.out.send(FromRadio::Linked { link });
    let l = t.join().unwrap();
    l.write(packet(7).bytes()).unwrap();
    assert_eq!(
        p.next(),
        ToRadio::Send {
            link,
            data: packet(7)
        }
    );
    p.out.send(FromRadio::Packet {
        link,
        data: packet(8),
    });
    assert_eq!(l.read(WAIT).unwrap().unwrap(), packet(8).bytes());

    // It stops: the signer hears of it, the next scan starts another.
    let Program {
        asked, out, ended, ..
    } = p;
    drop((asked, out));
    assert!(l.read(WAIT).is_err());
    assert!(radio.problem().is_some());
    drop((l, ended));
    radio.scan().unwrap();
    let p = programs.recv_timeout(WAIT).unwrap();
    assert_eq!(p.next(), ToRadio::Scan { scan: 2 });
    // Not needed any more: ended by the app.
    radio.off();
    p.is_ended();
    // The session ends, and with it the program.
    radio.scan().unwrap();
    let p = programs.recv_timeout(WAIT).unwrap();
    client.close();
    drop(client);
    drop(radio);
    drop(programs);
    let _ = p.next();
}

/// The window is told of before the program starts; closed there,
/// everything ends and says so until the next scan.
#[test]
fn closed_in_its_window() {
    let (radio, _client, programs) = through_the_app();
    radio.scan().unwrap();
    let p = programs.recv_timeout(WAIT).unwrap();
    assert_eq!(p.window, None);
    radio.off();
    radio.window(Some("Paper"));
    radio.scan().unwrap();
    let p = programs.recv_timeout(WAIT).unwrap();
    assert_eq!(p.window.as_deref(), Some("Paper"));
    assert_eq!(p.next(), ToRadio::Scan { scan: 2 });
    p.out.send(found(2, 0));
    until("found", || !radio.found().is_empty());
    let r2 = radio.clone();
    let t = thread::spawn(move || r2.connect(0, WAIT, &|| false, &|_, _| false).unwrap());
    let ToRadio::Connect { link, .. } = p.next() else {
        panic!("a connection")
    };
    p.out.send(FromRadio::Linked { link });
    let l = t.join().unwrap();
    p.out.send(FromRadio::Closed);
    drop(p);
    assert_eq!(l.read(WAIT).unwrap_err(), CLOSED);
    assert!(radio.closed() && radio.found().is_empty());
    until("gone", || lock(&radio.inner).gone.is_some());
    assert_eq!(radio.problem().unwrap(), CLOSED);
    drop(l);
    radio.scan().unwrap();
    assert!(!radio.closed());
    assert_eq!(radio.problem(), None);
}

#[test]
fn a_program_that_breaks_the_rules_is_ended() {
    for bad in [
        &b"\0\0\0\x02{}"[..],
        &(MAX_RADIO_FRAME as u32 + 1).to_be_bytes(),
        b"garbage on stdout",
    ] {
        let (out_tx, seen) = channel();
        let (r, w) = io::pipe().unwrap();
        let (er, ew) = channel::<()>();
        let mut give = Some((r, er));
        let signer = Caller::new(spawn_writer(Lines(out_tx)));
        let mut relay = Relay::new(signer, move |_| {
            let (r, guard) = give.take().ok_or_else(|| io::Error::other("twice"))?;
            Ok((Box::new(r), Box::new(io::sink()), Box::new(guard)))
        });
        relay.handle(ToRadio::Disconnect { link: 1 });
        relay.handle(ToRadio::Scan { scan: 1 });
        { w }.write_all(bad).unwrap();
        let gone: Vec<u8> = seen.recv_timeout(WAIT).unwrap();
        assert!(String::from_utf8_lossy(&gone).contains("gone"));
        assert_eq!(
            ew.recv_timeout(WAIT),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
        // It could not be started again: said too.
        relay.handle(ToRadio::Scan { scan: 2 });
        let gone = seen.recv_timeout(WAIT).unwrap();
        assert!(String::from_utf8_lossy(&gone).contains("twice"));
    }
}

/// Each frame written, as it was.
struct Lines(std::sync::mpsc::Sender<Vec<u8>>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let _ = self.0.send(b.to_vec());
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
