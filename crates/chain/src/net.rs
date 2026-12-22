//! Connections to a server: direct or through a SOCKS5 proxy (Tor), plain
//! or TLS.
//!
//! - SOCKS5: the host name goes to the proxy unresolved (no DNS leak;
//!   `.onion` works). Without configured credentials, random ones are
//!   offered: Tor then gives each client (each wallet) its own circuit, so
//!   the wallets cannot be linked by exit or server; proxies that need no
//!   login just pick "none".
//! - TLS (rustls, Mozilla's roots): a certificate a CA vouches for is
//!   accepted. Any other one (most Electrum servers use self-signed ones,
//!   or an expired one) is accepted only as the user decided, in the
//!   `CertStore` the target carries (see `certs`); one not decided on
//!   fails the connection and waits there for the user.
//!
//! What the server says is checked anyway (see `electrum.rs`): TLS and Tor
//! are for privacy and against tampering in transit, not for trust.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore,
    SignatureScheme,
};

pub use crate::certs::CertStore;
use crate::certs::{CertInfo, CertProblem, Verdict};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Tor may take a while to build a circuit (onion services especially).
const PROXY_TIMEOUT: Duration = Duration::from_secs(60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a TLS reader holds the connection before letting a writer in.
const TLS_POLL: Duration = Duration::from_millis(20);

/// A SOCKS5 proxy, from "host:port" or "user:password@host:port".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    pub auth: Option<(String, String)>,
}

impl Proxy {
    /// Empty text: no proxy.
    pub fn parse(s: &str) -> Result<Option<Proxy>, String> {
        let s = s.trim();
        if s.is_empty() {
            return Ok(None);
        }
        let s = s
            .strip_prefix("socks5://")
            .or_else(|| s.strip_prefix("socks5h://"))
            .unwrap_or(s);
        let (auth, addr) = match s.rsplit_once('@') {
            Some((a, rest)) => {
                let (u, p) = a
                    .split_once(':')
                    .ok_or("proxy login: user:password@host:port")?;
                if u.is_empty() || u.len() > 255 || p.len() > 255 {
                    return Err("proxy user name and password: 1 to 255 characters".into());
                }
                (Some((u.to_string(), p.to_string())), rest)
            }
            None => (None, s),
        };
        let (host, port) = split_host_port(addr).ok_or("proxy: host:port, e.g. 127.0.0.1:9050")?;
        Ok(Some(Proxy { host, port, auth }))
    }
}

impl std::fmt::Display for Proxy {
    /// Without the password.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match &self.auth {
            Some((u, _)) => write!(f, "{u}@{}:{}", self.host, self.port),
            None => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

/// "host:port", "[v6]:port".
fn split_host_port(s: &str) -> Option<(String, u16)> {
    let (h, p) = s.rsplit_once(':')?;
    let h = h
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(h);
    if h.is_empty() || h.contains(char::is_whitespace) {
        return None;
    }
    Some((h.to_string(), p.parse().ok()?))
}

pub fn is_onion(host: &str) -> bool {
    host.trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".onion")
}

/// Where and how to connect.
#[derive(Clone, Debug)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// The user's decisions on certificates no CA vouches for (shared by
    /// all connections).
    pub certs: Arc<CertStore>,
    pub proxy: Option<Proxy>,
    /// SOCKS credentials when the proxy has none configured (Tor circuit
    /// isolation); one per client.
    pub isolation: String,
}

/// An open connection: a reader for the reader thread, a writer, and a
/// handle to close both.
pub struct Conn {
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    pub sock: TcpStream,
    /// Shown in the status line, e.g. "TLS, trusted certificate · via Tor".
    pub summary: String,
}

/// Why `connect` failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnError {
    /// The certificate needs the user's decision (it waits in the store).
    Undecided,
    /// The user rejected the certificate.
    Rejected,
    Other(String),
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ConnError::Undecided => {
                write!(
                    f,
                    "the server's TLS certificate is not verified: waiting for your decision"
                )
            }
            ConnError::Rejected => write!(f, "you rejected the server's TLS certificate"),
            ConnError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl From<String> for ConnError {
    fn from(e: String) -> Self {
        ConnError::Other(e)
    }
}

impl From<&str> for ConnError {
    fn from(e: &str) -> Self {
        ConnError::Other(e.into())
    }
}

impl Conn {
    pub fn close(&self) {
        let _ = self.sock.shutdown(Shutdown::Both);
    }
}

pub fn connect(t: &Target) -> Result<Conn, ConnError> {
    let sock = match &t.proxy {
        Some(p) => socks5(p, &t.host, t.port, &t.isolation)?,
        None if is_onion(&t.host) => {
            return Err(format!(
                "{} is a Tor onion service: set the SOCKS5 proxy (Tor) in Settings",
                t.host
            )
            .into());
        }
        None => direct(&t.host, t.port)?,
    };
    sock.set_nodelay(true).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    let via = match &t.proxy {
        Some(p) => format!(" · via proxy {p}"),
        None => String::new(),
    };
    if !t.tls {
        let summary = if is_onion(&t.host) {
            format!("onion service (Tor encrypts){via}")
        } else {
            format!("plain TCP{via}")
        };
        return Ok(Conn {
            reader: Box::new(sock.try_clone().map_err(|e| e.to_string())?),
            writer: Box::new(sock.try_clone().map_err(|e| e.to_string())?),
            sock,
            summary,
        });
    }
    let (tls, seen) = tls_handshake(t, sock.try_clone().map_err(|e| e.to_string())?)?;
    let summary = match seen {
        Some(Seen { ca_valid: true }) => format!("TLS{via}"),
        Some(Seen { ca_valid: false }) => format!("TLS, certificate you trusted{via}"),
        None => return Err("TLS: no certificate".into()),
    };
    sock.set_read_timeout(Some(TLS_POLL))
        .map_err(|e| e.to_string())?;
    let shared = Arc::new(Mutex::new(tls));
    Ok(Conn {
        reader: Box::new(TlsReader(shared.clone())),
        writer: Box::new(TlsWriter(shared)),
        sock,
        summary,
    })
}

pub(crate) fn direct(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .collect();
    let mut last = String::from("no address");
    for a in addrs {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// SOCKS5 CONNECT (RFC 1928, login per RFC 1929); the host name is sent
/// to the proxy as is.
pub fn socks5(p: &Proxy, host: &str, port: u16, isolation: &str) -> Result<TcpStream, String> {
    let fail = |e: io::Error| format!("proxy {p}: {e}");
    let mut s = direct(&p.host, p.port).map_err(|e| format!("proxy {p}: {e}"))?;
    s.set_read_timeout(Some(PROXY_TIMEOUT)).map_err(fail)?;
    s.set_write_timeout(Some(PROXY_TIMEOUT)).map_err(fail)?;
    let (user, pass) = match &p.auth {
        Some((u, pw)) => (u.as_str(), pw.as_str()),
        None => (isolation, isolation),
    };
    // Offer "no login" only when none is configured.
    let methods: &[u8] = if p.auth.is_some() { &[2] } else { &[0, 2] };
    let mut hello = vec![5, methods.len() as u8];
    hello.extend_from_slice(methods);
    s.write_all(&hello).map_err(fail)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).map_err(fail)?;
    if r[0] != 5 {
        return Err(format!("{p} is not a SOCKS5 proxy"));
    }
    match r[1] {
        0 if p.auth.is_none() => {}
        2 => {
            let mut m = vec![1, user.len() as u8];
            m.extend_from_slice(user.as_bytes());
            m.push(pass.len() as u8);
            m.extend_from_slice(pass.as_bytes());
            s.write_all(&m).map_err(fail)?;
            s.read_exact(&mut r).map_err(fail)?;
            if r[1] != 0 {
                return Err(format!("proxy {p} refused the login"));
            }
        }
        _ => return Err(format!("proxy {p} wants a login method we do not offer")),
    }
    let mut req = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            req.push(1);
            req.extend_from_slice(&a.octets());
        }
        Ok(IpAddr::V6(a)) => {
            req.push(4);
            req.extend_from_slice(&a.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err("host name too long".into());
            }
            req.push(3);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(fail)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(fail)?;
    if head[1] != 0 {
        let why = match head[1] {
            1 => "general failure",
            2 => "not allowed by its rules",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "timed out",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(format!("proxy {p} could not reach {host}:{port}: {why}"));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(fail)?;
            l[0] as usize
        }
        _ => return Err(format!("proxy {p}: bad answer")),
    } + 2;
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).map_err(fail)?;
    s.set_read_timeout(None).map_err(fail)?;
    Ok(s)
}

// ---- TLS

pub struct Tls {
    conn: ClientConnection,
    sock: TcpStream,
}

#[derive(Clone, Debug, Default)]
struct Seen {
    ca_valid: bool,
}

pub fn fingerprint(der: &[u8]) -> String {
    sha256::Hash::hash(der)
        .to_byte_array()
        .to_lower_hex_string()
}

/// What the CA check's refusal means for the user.
fn ca_problem(e: &rustls::Error) -> CertProblem {
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            CertificateError::UnknownIssuer => CertProblem::UnknownIssuer,
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                CertProblem::Expired
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                CertProblem::NotYetValid
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                CertProblem::OtherName
            }
            other => CertProblem::Invalid(format!("{other:?}")),
        },
        other => CertProblem::Invalid(other.to_string()),
    }
}

/// Accepts what a CA vouches for, else what the user trusted (see
/// `certs`); anything else fails the handshake and waits in the store.
/// Handshake signatures are always checked against the certificate's key.
#[derive(Debug)]
struct Verifier {
    webpki: Arc<WebPkiServerVerifier>,
    /// "host:port", as decisions are kept.
    server: String,
    certs: Arc<CertStore>,
    provider: Arc<CryptoProvider>,
    seen: Arc<Mutex<Option<Seen>>>,
    verdict: Arc<Mutex<Option<Verdict>>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ca = self
            .webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now);
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(Seen {
                ca_valid: ca.is_ok(),
            });
        }
        let Err(e) = ca else {
            return Ok(ServerCertVerified::assertion());
        };
        let info = CertInfo::read(
            &self.server,
            end_entity.as_ref(),
            fingerprint(end_entity.as_ref()),
            Some(ca_problem(&e)),
            now.as_secs(),
        );
        let verdict = self.certs.check(info);
        if let Ok(mut v) = self.verdict.lock() {
            *v = Some(verdict);
        }
        match verdict {
            Verdict::Accept => Ok(ServerCertVerified::assertion()),
            Verdict::Ask | Verdict::Rejected => Err(rustls::Error::General(UNDECIDED.into())),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// rustls marks *ring* deprecated for lacking post-quantum key exchange.
/// Kept: it cross-compiles with our zig toolchain (aws-lc does not, easily),
/// and what crosses this link is checked anyway; revisit with aws-lc.
#[allow(deprecated)]
pub fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

const UNDECIDED: &str = "certificate not accepted";

fn tls_handshake(t: &Target, mut sock: TcpStream) -> Result<(Tls, Option<Seen>), ConnError> {
    let provider = Arc::new(ring_provider());
    let roots = Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let webpki = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| e.to_string())?;
    let seen = Arc::new(Mutex::new(None));
    let verdict = Arc::new(Mutex::new(None));
    let verifier = Verifier {
        webpki,
        server: format!("{}:{}", t.host, t.port),
        certs: t.certs.clone(),
        provider: provider.clone(),
        seen: seen.clone(),
        verdict: verdict.clone(),
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let name = ServerName::try_from(t.host.clone()).map_err(|e| format!("TLS: {e}"))?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            return Err(match verdict.lock().ok().and_then(|v| *v) {
                Some(Verdict::Ask) => ConnError::Undecided,
                Some(Verdict::Rejected) => ConnError::Rejected,
                _ => format!("TLS: {e}").into(),
            });
        }
    }
    let seen = seen.lock().ok().and_then(|s| s.clone());
    Ok((Tls { conn, sock }, seen))
}

/// Reads with the connection locked for at most [`TLS_POLL`] at a time.
struct TlsReader(Arc<Mutex<Tls>>);

impl Read for TlsReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut g = self.0.lock().map_err(|_| io::Error::other("poisoned"))?;
            let Tls { conn, sock } = &mut *g;
            match conn.reader().read(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                r => return r,
            }
            match conn.read_tls(sock) {
                Ok(0) => return Ok(0),
                Ok(_) => {
                    conn.process_new_packets().map_err(io::Error::other)?;
                    while conn.wants_write() {
                        conn.write_tls(sock)?;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    drop(g);
                    std::thread::yield_now();
                }
                Err(e) => return Err(e),
            }
        }
    }
}

struct TlsWriter(Arc<Mutex<Tls>>);

impl Write for TlsWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut g = self.0.lock().map_err(|_| io::Error::other("poisoned"))?;
        let Tls { conn, sock } = &mut *g;
        conn.writer().write_all(buf)?;
        while conn.wants_write() {
            conn.write_tls(sock)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;

    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    use super::*;

    /// A TLS server with a fresh self-signed certificate that answers each
    /// line with "pong". Returns its port and the certificate's hash.
    fn tls_server() -> (u16, String) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        tls_server_with(ck.cert, ck.key_pair)
    }

    /// The same with a self-signed certificate that expired in 2001.
    fn expired_tls_server() -> (u16, String) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        tls_server_with(cert, key)
    }

    fn tls_server_with(cert: rcgen::Certificate, key: rcgen::KeyPair) -> (u16, String) {
        let der = cert.der().clone();
        let fp = fingerprint(&der);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(ring_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap(),
        );
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for sock in l.incoming() {
                let Ok(sock) = sock else { return };
                let config = config.clone();
                thread::spawn(move || {
                    let conn = ServerConnection::new(config).unwrap();
                    let mut s = BufReader::new(StreamOwned::new(conn, sock));
                    let mut line = String::new();
                    while s.read_line(&mut line).is_ok_and(|n| n > 0) {
                        if s.get_mut().write_all(b"pong\n").is_err() {
                            return;
                        }
                        let _ = s.get_mut().flush();
                        line.clear();
                    }
                });
            }
        });
        (port, fp)
    }

    fn target(port: u16, tls: bool, certs: &Arc<CertStore>) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port,
            tls,
            certs: certs.clone(),
            proxy: None,
            isolation: "x".into(),
        }
    }

    fn ping(c: Conn) -> String {
        let Conn {
            reader, mut writer, ..
        } = c;
        writer.write_all(b"ping\n").unwrap();
        let mut line = String::new();
        BufReader::new(reader).read_line(&mut line).unwrap();
        line
    }

    #[test]
    fn unverified_certificates_wait_for_a_decision() {
        use crate::certs::{CertProblem, Decision};
        let (port, fp) = tls_server();
        let server = format!("127.0.0.1:{port}");
        let certs = CertStore::new();
        // Not accepted silently: the connection fails and the certificate
        // waits, with what the user needs to decide.
        let e = connect(&target(port, true, &certs)).err().unwrap();
        assert_eq!(e, ConnError::Undecided);
        let p = certs.pending();
        assert_eq!(p.len(), 1);
        assert_eq!(
            (p[0].server.as_str(), p[0].fingerprint.as_str()),
            (server.as_str(), fp.as_str())
        );
        assert_eq!(p[0].problems, vec![CertProblem::SelfSigned]);
        assert!(
            p[0].subject.contains("CN=") && p[0].subject == p[0].issuer,
            "{p:?}"
        );
        assert!(p[0].not_before < p[0].not_after && !p[0].was_trusted);
        // Trusted: accepted, and said so.
        certs.decide(&server, &fp, Some(Decision::Trust { expired_ok: false }));
        let c = connect(&target(port, true, &certs)).unwrap();
        assert_eq!(c.summary, "TLS, certificate you trusted");
        assert_eq!(ping(c), "pong\n");
        // Rejected: refused, and not asked about again.
        certs.decide(&server, &fp, Some(Decision::Reject));
        let e = connect(&target(port, true, &certs)).err().unwrap();
        assert_eq!(e, ConnError::Rejected);
        assert!(certs.pending().is_empty());
        // Trust is per certificate: another server's (another key) asks.
        let (other, _) = tls_server();
        let e = connect(&target(other, true, &certs)).err().unwrap();
        assert_eq!(e, ConnError::Undecided);
    }

    #[test]
    fn expired_certificates_are_asked_about_again() {
        use crate::certs::{CertProblem, Decision};
        let (port, fp) = expired_tls_server();
        let server = format!("127.0.0.1:{port}");
        let certs = CertStore::new();
        assert_eq!(
            connect(&target(port, true, &certs)).err(),
            Some(ConnError::Undecided)
        );
        let p = certs.pending();
        assert_eq!(
            p[0].problems,
            vec![CertProblem::SelfSigned, CertProblem::Expired]
        );
        // Trusted while it was in date (as if): expired now, asked again.
        certs.decide(&server, &fp, Some(Decision::Trust { expired_ok: false }));
        assert_eq!(
            connect(&target(port, true, &certs)).err(),
            Some(ConnError::Undecided)
        );
        assert!(certs.pending()[0].was_trusted);
        // Trusted knowing it expired: accepted.
        certs.decide(&server, &fp, Some(Decision::Trust { expired_ok: true }));
        assert!(connect(&target(port, true, &certs)).is_ok());
    }

    /// A SOCKS5 proxy that wants a login, checks the request (host name
    /// unresolved) and then connects to `upstream`.
    fn socks_proxy(upstream: u16, want_user: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut b = [0u8; 2];
            c.read_exact(&mut b).unwrap();
            let mut m = vec![0u8; b[1] as usize];
            c.read_exact(&mut m).unwrap();
            assert!(m.contains(&2));
            c.write_all(&[5, 2]).unwrap();
            c.read_exact(&mut b).unwrap();
            let mut user = vec![0u8; b[1] as usize];
            c.read_exact(&mut user).unwrap();
            let mut l1 = [0u8; 1];
            c.read_exact(&mut l1).unwrap();
            let mut pass = vec![0u8; l1[0] as usize];
            c.read_exact(&mut pass).unwrap();
            assert_eq!(user, want_user.as_bytes());
            c.write_all(&[1, 0]).unwrap();
            let mut head = [0u8; 5];
            c.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3], "a host name, not an address");
            let mut host = vec![0u8; head[4] as usize + 2];
            c.read_exact(&mut host).unwrap();
            assert_eq!(&host[..host.len() - 2], b"electrum.example.onion");
            let mut up = TcpStream::connect(("127.0.0.1", upstream)).unwrap();
            c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            let mut c2 = c.try_clone().unwrap();
            let mut up2 = up.try_clone().unwrap();
            thread::spawn(move || io::copy(&mut c2, &mut up2));
            let _ = io::copy(&mut up, &mut c);
        });
        port
    }

    #[test]
    fn tls_through_a_socks5_proxy() {
        let (upstream, fp) = tls_server();
        // No login configured: the client's isolation token is offered.
        let proxy = socks_proxy(upstream, "wallet-1");
        let t = Target {
            host: "electrum.example.onion".into(),
            port: 50002,
            tls: true,
            certs: {
                let c = CertStore::new();
                c.decide(
                    "electrum.example.onion:50002",
                    &fp,
                    Some(crate::certs::Decision::Trust { expired_ok: false }),
                );
                c
            },
            proxy: Proxy::parse(&format!("127.0.0.1:{proxy}")).unwrap(),
            isolation: "wallet-1".into(),
        };
        let c = connect(&t).unwrap();
        assert!(c.summary.contains("via proxy"), "{}", c.summary);
        assert_eq!(ping(c), "pong\n");
        // Without the proxy an onion address is not even tried.
        let e = connect(&Target { proxy: None, ..t }).err().unwrap();
        assert!(e.to_string().contains("Tor"), "{e}");
    }

    #[test]
    fn proxy_parsing() {
        assert_eq!(Proxy::parse("").unwrap(), None);
        let p = Proxy::parse("127.0.0.1:9050").unwrap().unwrap();
        assert_eq!((p.host.as_str(), p.port, p.auth), ("127.0.0.1", 9050, None));
        let p = Proxy::parse("socks5h://me:pw@[::1]:1080").unwrap().unwrap();
        assert_eq!(p.host, "::1");
        assert_eq!(p.auth, Some(("me".into(), "pw".into())));
        assert_eq!(p.to_string(), "me@::1:1080");
        assert!(Proxy::parse("localhost").is_err());
        assert!(Proxy::parse("me@host:1").is_err());
        assert!(is_onion("abc.onion"));
        assert!(!is_onion("onion.example.com"));
    }
}
