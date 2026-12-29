use std::io::{Cursor, Write};
use std::sync::mpsc::channel;
use std::time::Duration;

use super::frame::{MAX_FRAME, read_frame, write_frame, write_frame_max};
use super::*;

const WAIT: Duration = Duration::from_secs(5);

fn bytes<T: Serialize>(m: &T) -> Vec<u8> {
    let mut v = Vec::new();
    write_frame(&mut v, m).unwrap();
    v
}

fn raw(body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

fn call(id: u64, req: Request) -> Call {
    Call { id, req }
}

fn hello(id: u64) -> Call {
    call(
        id,
        Request::Hello {
            version: VERSION,
            app: "Gallium 0.0.1".into(),
        },
    )
}

/// Calls compare by their JSON form (wallet data has no `PartialEq`).
fn json<T: Serialize>(m: &T) -> String {
    serde_json::to_string(m).unwrap()
}

// ------------------------------------------------------------ framing

#[test]
fn frames_round_trip() {
    let mut v = bytes(&hello(1));
    v.extend(bytes(&call(2, Request::Ping { nonce: 7 })));
    let mut r = Cursor::new(v);
    let a: Call = read_frame(&mut r).unwrap().unwrap();
    assert_eq!(json(&a), json(&hello(1)));
    let b: Call = read_frame(&mut r).unwrap().unwrap();
    assert_eq!(json(&b), json(&call(2, Request::Ping { nonce: 7 })));
    // End of stream between frames: a clean close.
    assert!(read_frame::<_, Call>(&mut r).unwrap().is_none());
}

#[test]
fn wire_format_is_stable() {
    assert_eq!(
        &bytes(&call(3, Request::Ping { nonce: 9 }))[4..],
        br#"{"id":3,"req":{"ping":{"nonce":9}}}"#
    );
    assert_eq!(
        &bytes(&call(4, Request::Show))[4..],
        br#"{"id":4,"req":"show"}"#
    );
    assert_eq!(
        &bytes(&call(
            5,
            Request::OpenWallet {
                file: "a.gallium".into(),
                quiet: false,
            }
        ))[4..],
        br#"{"id":5,"req":{"open_wallet":{"file":"a.gallium"}}}"#
    );
    assert_eq!(
        &bytes(&Reply::Event {
            event: Event::Closing
        })[4..],
        br#"{"event":{"event":"closing"}}"#
    );
}

#[test]
fn truncated_frames_are_errors() {
    let full = bytes(&hello(1));
    // Inside the length, and inside the body.
    for cut in [2, full.len() - 1] {
        let mut r = Cursor::new(full[..cut].to_vec());
        assert!(read_frame::<_, Call>(&mut r).is_err(), "cut at {cut}");
    }
}

#[test]
fn oversized_length_is_rejected() {
    let mut r = Cursor::new(((MAX_FRAME + 1) as u32).to_be_bytes().to_vec());
    let e = read_frame::<_, Call>(&mut r).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    let mut r = Cursor::new(u32::MAX.to_be_bytes().to_vec());
    assert!(read_frame::<_, Call>(&mut r).is_err());
}

#[test]
fn a_large_claimed_length_without_data_is_just_eof() {
    // Claims the most allowed, sends 3 bytes: an error, without reserving
    // the whole size.
    let mut v = (MAX_FRAME as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b"{\"i");
    let e = read_frame::<_, Call>(&mut Cursor::new(v)).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn oversized_message_is_not_written() {
    let big = call(
        1,
        Request::Hello {
            version: VERSION,
            app: "x".repeat(1000),
        },
    );
    let mut v = Vec::new();
    assert!(write_frame_max(&mut v, &big, 999).is_err());
    assert!(v.is_empty());
}

#[test]
fn malformed_bodies_are_rejected() {
    for body in [
        &b"not json"[..],
        br#"{"id":1,"req":{"ping":{"nonce":1}}} trailing"#,
        br#"{"id":1,"req":{"ping":{"nonce":1,"extra":2}}}"#,
        br#"{"id":1,"req":{"ping":{"nonce":1}},"extra":2}"#,
        br#"{"id":1,"req":{"sign_everything":{}}}"#,
        br#"{"id":1,"req":{"open_wallet":{"file":"a","path":"/etc"}}}"#,
        br#"{"id":-1,"req":"show"}"#,
        br#"{"req":"show"}"#,
        b"",
    ] {
        let mut r = Cursor::new(raw(body));
        assert!(
            read_frame::<_, Call>(&mut r).is_err(),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

// ------------------------------------------------------------ gate

#[test]
fn gate_wants_hello_first() {
    let mut g = Gate::default();
    let r = g.admit(&call(1, Request::Ping { nonce: 1 })).unwrap_err();
    assert_eq!(r.code, ErrorCode::Protocol);
    assert_eq!(r.id, 1);
}

#[test]
fn gate_checks_version_and_name() {
    let mut g = Gate::default();
    let r = g
        .admit(&call(
            1,
            Request::Hello {
                version: VERSION + 1,
                app: "Gallium".into(),
            },
        ))
        .unwrap_err();
    assert_eq!(r.code, ErrorCode::Version);
    for app in ["", "a\nb", "\u{1b}[2J", &"x".repeat(MAX_NAME + 1)] {
        let mut g = Gate::default();
        let r = g
            .admit(&call(
                1,
                Request::Hello {
                    version: VERSION,
                    app: app.into(),
                },
            ))
            .unwrap_err();
        assert_eq!(r.code, ErrorCode::Protocol, "{app:?}");
    }
}

#[test]
fn gate_admits_a_normal_session() {
    let mut g = Gate::default();
    g.admit(&hello(1)).unwrap();
    g.admit(&call(2, Request::Ping { nonce: 1 })).unwrap();
    g.admit(&call(10, Request::Show)).unwrap();
}

#[test]
fn gate_refuses_second_hello_and_old_ids() {
    let mut g = Gate::default();
    g.admit(&hello(1)).unwrap();
    assert_eq!(g.admit(&hello(2)).unwrap_err().code, ErrorCode::Protocol);
    let mut g = Gate::default();
    g.admit(&hello(5)).unwrap();
    for id in [5, 4] {
        assert_eq!(
            g.admit(&call(id, Request::Show)).unwrap_err().code,
            ErrorCode::Protocol
        );
    }
}

#[test]
fn gate_refuses_odd_tokens() {
    let front = |t: &str| {
        let mut g = Gate::default();
        g.admit(&hello(1)).unwrap();
        g.admit(&call(
            2,
            Request::Front {
                token: Some(t.into()),
            },
        ))
    };
    front("gnome-shell/Files/12-3-host_TIME45").unwrap();
    front(&"a".repeat(MAX_TOKEN)).unwrap();
    let long = "a".repeat(MAX_TOKEN + 1);
    for t in ["", "a\0b", "a\nb", "é", long.as_str()] {
        assert_eq!(front(t).unwrap_err().code, ErrorCode::Protocol);
    }
    let mut g = Gate::default();
    g.admit(&hello(1)).unwrap();
    g.admit(&call(2, Request::Front { token: None })).unwrap();
}

// ------------------------------------------------------------ sessions

/// A signer stand-in over OS pipes: `serve` forwards calls to a thread
/// that answers them, the way the real signer forwards to its UI thread.
/// Returns the client and every call/end that thread saw.
fn fake_signer() -> (Client, std::sync::mpsc::Receiver<Incoming<Call>>) {
    let (to_signer_r, to_signer_w) = io::pipe().unwrap();
    let (from_signer_r, from_signer_w) = io::pipe().unwrap();
    let (fwd_tx, fwd_rx) = channel();
    let out = serve(to_signer_r, from_signer_w, move |m| {
        let _ = fwd_tx.send(m);
    });
    let (seen_tx, seen_rx) = channel();
    std::thread::spawn(move || {
        for m in fwd_rx {
            if let Incoming::Msg(c) = &m {
                let res = match &c.req {
                    Request::Hello { .. } => Response::Hello {
                        version: VERSION,
                        signer: "fake".into(),
                    },
                    Request::Ping { nonce } => Response::Pong { nonce: *nonce },
                    Request::Show => Response::Shown,
                    _ => Response::Error {
                        code: ErrorCode::Failed,
                        message: "not in the fake".into(),
                    },
                };
                out.send(Reply::Response { id: c.id, res });
            }
            let end = matches!(m, Incoming::End(_));
            let _ = seen_tx.send(m);
            if end {
                // Like the signer quitting: drops `out`, closing its stdout.
                return;
            }
        }
    });
    (Client::new(from_signer_r, to_signer_w), seen_rx)
}

fn next(c: &Client) -> Incoming<Reply> {
    c.recv_timeout(WAIT).expect("a reply in time")
}

fn response(c: &Client) -> (u64, Response) {
    match next(c) {
        Incoming::Msg(Reply::Response { id, res }) => (id, res),
        other => panic!("{other:?}"),
    }
}

#[test]
fn hello_ping_show_then_clean_close() {
    let (mut c, seen) = fake_signer();
    let h = c.hello("Gallium test").unwrap();
    assert!(matches!(
        response(&c),
        (id, Response::Hello { version: VERSION, signer }) if id == h && signer == "fake"
    ));
    let p = c.send(Request::Ping { nonce: 42 }).unwrap();
    assert!(matches!(response(&c), (id, Response::Pong { nonce: 42 }) if id == p));
    let s = c.send(Request::Show).unwrap();
    assert!(matches!(response(&c), (id, Response::Shown) if id == s));
    // Closing our end: the signer sees a clean end of stream.
    c.close();
    let mut calls = 0;
    loop {
        match seen.recv_timeout(WAIT).unwrap() {
            Incoming::Msg(_) => calls += 1,
            Incoming::End(why) => {
                assert_eq!(why, None);
                break;
            }
        }
    }
    assert_eq!(calls, 3);
    assert!(c.send(Request::Show).is_none());
}

#[test]
fn rule_breaking_call_ends_the_session() {
    let (mut c, seen) = fake_signer();
    let p = c.send(Request::Ping { nonce: 1 }).unwrap();
    assert!(matches!(
        response(&c),
        (id, Response::Error { code: ErrorCode::Protocol, .. }) if id == p
    ));
    // The signer's handler never saw the call, only the end.
    assert!(matches!(
        seen.recv_timeout(WAIT).unwrap(),
        Incoming::End(Some(_))
    ));
    // Later calls are not read; the stream from the signer ends.
    let _ = c.send(Request::Show);
    assert!(matches!(next(&c), Incoming::End(_)));
}

#[test]
fn garbage_from_the_signer_ends_the_session() {
    let (r, mut w) = io::pipe().unwrap();
    let (_sr, sw) = io::pipe().unwrap();
    let c = Client::new(r, sw);
    // A stray line on the signer's stdout.
    w.write_all(b"hello from a print!\n").unwrap();
    assert!(matches!(next(&c), Incoming::End(Some(_))));
}

#[test]
fn signer_exit_is_seen_as_end() {
    let (r, w) = io::pipe().unwrap();
    let (_sr, sw) = io::pipe().unwrap();
    let c = Client::new(r, sw);
    drop(w);
    assert!(matches!(next(&c), Incoming::End(None)));
}
