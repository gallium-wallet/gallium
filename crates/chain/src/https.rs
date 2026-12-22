//! One HTTPS GET for what is not Electrum (Tangem's card certificates):
//! direct or through a SOCKS5 proxy (Tor), the server's certificate
//! checked against the Web PKI only (no certificate the user trusted by
//! hand, unlike Electrum servers), the reply bounded and read strictly.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::net::{Proxy, direct, ring_provider, socks5};

/// Longest reply read, headers and body.
pub const MAX_REPLY: usize = 64 * 1024;
/// Longest header block.
const MAX_HEAD: usize = 8 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);

/// A reply: its status code and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// `GET https://host/path` with `headers` (names and values printable
/// ASCII), through `proxy` if given (`isolation` keeps its Tor circuit
/// apart).
pub fn get(
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    proxy: Option<&Proxy>,
    isolation: &str,
) -> Result<Reply, String> {
    let printable = |s: &str| !s.is_empty() && s.bytes().all(|b| (0x20..0x7F).contains(&b));
    if !printable(host) || !path.starts_with('/') || !printable(path) {
        return Err("bad request".into());
    }
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        if !printable(k) || k.contains(':') || !printable(v) {
            return Err("bad request header".into());
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    let sock = match proxy {
        Some(p) => socks5(p, host, 443, isolation)?,
        None => direct(host, 443)?,
    };
    sock.set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = ClientConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("TLS: {e}"))?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| format!("TLS: {e}"))?;
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(req.as_bytes())
        .and_then(|()| tls.flush())
        .map_err(|e| format!("{host}: {e}"))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_REPLY {
                    return Err(format!("{host} sent too much"));
                }
            }
            // Servers often close without TLS's goodbye: the reply's own
            // length decides whether it is whole.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("{host}: {e}")),
        }
    }
    parse(&raw).map_err(|e| format!("{host}: {e}"))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A whole HTTP/1.x reply: status line, headers, then a body of its
/// `Content-Length`, in chunks, or up to the end.
pub fn parse(raw: &[u8]) -> Result<Reply, String> {
    if raw.len() > MAX_REPLY {
        return Err("reply too long".into());
    }
    let end = find(&raw[..raw.len().min(MAX_HEAD + 4)], b"\r\n\r\n").ok_or("no reply header")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "reply header not text")?;
    let rest = &raw[end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err("not an HTTP reply".into());
    }
    let status: u16 = parts
        .next()
        .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|c| c.parse().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or("bad status")?;
    let mut length = None;
    let mut chunked = false;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or("bad header line")?;
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            let n: usize = v.parse().map_err(|_| "bad Content-Length")?;
            if length.replace(n).is_some_and(|m| m != n) {
                return Err("two Content-Lengths".into());
            }
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            if !v.eq_ignore_ascii_case("chunked") {
                return Err("unknown Transfer-Encoding".into());
            }
            chunked = true;
        }
    }
    let body = if chunked {
        dechunk(rest)?
    } else if let Some(n) = length {
        rest.get(..n).ok_or("reply cut short")?.to_vec()
    } else {
        rest.to_vec()
    };
    Ok(Reply { status, body })
}

/// A chunked body: hex sizes (extensions ignored), each chunk followed by
/// CRLF, ending with a size of 0.
fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let eol = find(&rest[..rest.len().min(64)], b"\r\n").ok_or("bad chunk size")?;
        let line = std::str::from_utf8(&rest[..eol]).map_err(|_| "bad chunk size")?;
        let hex = line.split(';').next().unwrap_or_default().trim();
        let n = usize::from_str_radix(hex, 16).map_err(|_| "bad chunk size")?;
        rest = &rest[eol + 2..];
        if n == 0 {
            return Ok(body);
        }
        if n > MAX_REPLY || rest.len() < n + 2 || &rest[n..n + 2] != b"\r\n" {
            return Err("bad chunk".into());
        }
        body.extend_from_slice(&rest[..n]);
        rest = &rest[n + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies() {
        let r = parse(b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"a\":\"b\"}    extra").unwrap();
        assert_eq!((r.status, &r.body[..]), (404, &b"{\"a\":\"b\"}    "[..]));
        let r = parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n").unwrap();
        assert_eq!((r.status, &r.body[..]), (200, &b"Wikipedia"[..]));
        let r = parse(b"HTTP/1.0 200 OK\r\n\r\nuntil the end").unwrap();
        assert_eq!(r.body, b"until the end");
        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 000 OK\r\n\r\n",
            b"HTTP/1.1 600 OK\r\n\r\n",
            b"HTTP/2 200 OK\r\n\r\n",
            b"SSH-2.0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWikiXX",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n",
            b"HTTP/1.1 200 OK",
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn requests_refused() {
        assert!(get("example.com", "/x", &[("a", "b\r\nEvil: 1")], None, "").is_err());
        assert!(get("example.com", "x", &[], None, "").is_err());
        assert!(get("exa mple\n.com", "/x", &[], None, "").is_err());
        assert!(get("example.com", "/x", &[("a:b", "c")], None, "").is_err());
    }
}
