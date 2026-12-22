//! Server certificates no CA vouches for: what is known about them, and
//! what the user decided.
//!
//! A TLS certificate that a CA vouches for (and that is in date) is
//! accepted. Any other one, self-signed, from an unknown issuer, issued
//! for another name, expired or not yet valid, is never accepted silently:
//! the connection fails, the certificate waits in the store for the user
//! (`pending`), and the user trusts or rejects it, for this session or for
//! good (`decide`). Connections that failed for it retry once a decision
//! changes (`generation`). A trusted certificate that has expired since is
//! asked about again, unless it was trusted while already expired.
//!
//! One store is shared by every connection of the app (each `Target`
//! holds it), so one decision covers all wallets using that server. It
//! keeps only decisions; saving the lasting ones is the app's.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use x509_cert::Certificate;
use x509_cert::der::Decode;

/// Why a certificate is not accepted without asking.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CertProblem {
    /// Issued by itself (issuer = subject): usual for Electrum servers.
    SelfSigned,
    /// Signed by an issuer that is not a known CA.
    UnknownIssuer,
    /// Past its expiry date.
    Expired,
    /// Before its start date.
    NotYetValid,
    /// Valid, but for another host name.
    OtherName,
    /// Anything else the CA check refused, as rustls says it.
    Invalid(String),
}

impl fmt::Display for CertProblem {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            CertProblem::SelfSigned => {
                write!(f, "self-signed: no certificate authority vouches for it")
            }
            CertProblem::UnknownIssuer => write!(f, "issued by an unknown certificate authority"),
            CertProblem::Expired => write!(f, "expired"),
            CertProblem::NotYetValid => write!(f, "not valid yet"),
            CertProblem::OtherName => write!(f, "issued for another server name"),
            CertProblem::Invalid(e) => write!(f, "refused by the certificate check: {e}"),
        }
    }
}

/// A certificate a server presented, as shown to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// "host:port".
    pub server: String,
    /// SHA-256 of the certificate (DER), lowercase hex.
    pub fingerprint: String,
    pub problems: Vec<CertProblem>,
    /// Distinguished names (RFC 4514); empty if the certificate could not
    /// be read.
    pub subject: String,
    pub issuer: String,
    /// Unix seconds.
    pub not_before: Option<u64>,
    pub not_after: Option<u64>,
    /// Trusted before: asked about again because it has expired since.
    pub was_trusted: bool,
}

/// The longest name shown (in characters); a certificate can hold far
/// longer ones.
pub const MAX_NAME: usize = 256;

/// A name from the certificate as it may be shown: the server chose it, so
/// control characters (line breaks that could fake lines of the dialog,
/// terminal escapes) become `?`, and it is cut at `MAX_NAME` characters.
fn shown(name: &str) -> String {
    let mut out: String = name
        .chars()
        .take(MAX_NAME)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if name.chars().nth(MAX_NAME).is_some() {
        out.push('…');
    }
    out
}

impl CertInfo {
    /// What `der` says, for `server`; `ca` is the CA check's refusal.
    pub fn read(
        server: &str,
        der: &[u8],
        fingerprint: String,
        ca: Option<CertProblem>,
        now: u64,
    ) -> CertInfo {
        let cert = Certificate::from_der(der).ok();
        let tbs = cert.as_ref().map(|c| &c.tbs_certificate);
        let subject = tbs
            .map(|t| shown(&t.subject.to_string()))
            .unwrap_or_default();
        let issuer = tbs
            .map(|t| shown(&t.issuer.to_string()))
            .unwrap_or_default();
        let not_before = tbs.map(|t| t.validity.not_before.to_unix_duration().as_secs());
        let not_after = tbs.map(|t| t.validity.not_after.to_unix_duration().as_secs());
        let mut problems = Vec::new();
        // The CA check stops at its first problem (dates before the
        // issuer): self-signing and the dates are checked here too.
        let self_signed = cert.is_some() && subject == issuer;
        match ca {
            Some(CertProblem::UnknownIssuer) if self_signed => {}
            Some(p) => problems.push(p),
            None => {}
        }
        if self_signed {
            problems.push(CertProblem::SelfSigned);
        }
        if not_after.is_some_and(|t| t < now) {
            problems.push(CertProblem::Expired);
        }
        if not_before.is_some_and(|t| t > now) {
            problems.push(CertProblem::NotYetValid);
        }
        problems.sort();
        problems.dedup();
        CertInfo {
            server: server.to_string(),
            fingerprint,
            problems,
            subject,
            issuer,
            not_before,
            not_after,
            was_trusted: false,
        }
    }

    pub fn expired(&self) -> bool {
        self.problems.contains(&CertProblem::Expired)
    }
}

/// What the user decided about one certificate of one server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Accepted; `expired_ok`: also once past its expiry date (it was
    /// trusted while already expired).
    Trust {
        expired_ok: bool,
    },
    Reject,
}

/// What the TLS check makes of a certificate the CA check refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// Waiting for the user (now in `pending`).
    Ask,
    Rejected,
}

type Key = (String, String);

#[derive(Debug, Default)]
struct Inner {
    decisions: BTreeMap<Key, Decision>,
    /// Waiting for a decision, in the order they came.
    pending: Vec<CertInfo>,
    /// Bumped by every decision.
    generation: u64,
}

/// The decisions of this session (and those the app loaded), shared by
/// every connection.
#[derive(Debug, Default)]
pub struct CertStore(Mutex<Inner>);

impl CertStore {
    pub fn new() -> Arc<CertStore> {
        Arc::new(CertStore::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sets (or, with `None`, forgets) the decision on `fingerprint` of
    /// `server`; it no longer waits, and connections waiting retry.
    pub fn decide(&self, server: &str, fingerprint: &str, d: Option<Decision>) {
        let mut g = self.lock();
        let key = (server.to_string(), fingerprint.to_string());
        match d {
            Some(d) => g.decisions.insert(key, d),
            None => g.decisions.remove(&key),
        };
        g.pending
            .retain(|c| !(c.server == server && c.fingerprint == fingerprint));
        g.generation += 1;
    }

    pub fn decision(&self, server: &str, fingerprint: &str) -> Option<Decision> {
        self.lock()
            .decisions
            .get(&(server.to_string(), fingerprint.to_string()))
            .copied()
    }

    /// Certificates waiting for the user, oldest first.
    pub fn pending(&self) -> Vec<CertInfo> {
        self.lock().pending.clone()
    }

    /// Changes with every decision.
    pub fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// The verdict on `info` (a certificate the CA check refused); one to
    /// ask about is kept in `pending`, once.
    pub fn check(&self, mut info: CertInfo) -> Verdict {
        let mut g = self.lock();
        let key = (info.server.clone(), info.fingerprint.clone());
        match g.decisions.get(&key) {
            Some(Decision::Reject) => return Verdict::Rejected,
            Some(Decision::Trust { expired_ok }) if *expired_ok || !info.expired() => {
                return Verdict::Accept;
            }
            Some(Decision::Trust { .. }) => info.was_trusted = true,
            None => {}
        }
        if let Some(p) = g
            .pending
            .iter_mut()
            .find(|c| c.server == info.server && c.fingerprint == info.fingerprint)
        {
            *p = info;
        } else {
            g.pending.push(info);
        }
        Verdict::Ask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(server: &str, fp: &str, problems: Vec<CertProblem>) -> CertInfo {
        CertInfo {
            server: server.into(),
            fingerprint: fp.into(),
            problems,
            subject: "CN=x".into(),
            issuer: "CN=x".into(),
            not_before: Some(0),
            not_after: Some(1),
            was_trusted: false,
        }
    }

    /// What a server puts in its names is shown tamed: no control
    /// characters, at most `MAX_NAME` characters.
    #[test]
    fn names_are_shown_safely() {
        assert_eq!(shown("CN=a\nCN=b\u{1b}[2J"), "CN=a?CN=b?[2J");
        let long = "x".repeat(MAX_NAME * 4);
        let s = shown(&long);
        assert_eq!(s.chars().count(), MAX_NAME + 1);
        assert!(s.ends_with('…'));
        assert_eq!(shown("CN=ok"), "CN=ok");
    }

    /// Bytes that are no certificate: still a question, with nothing read.
    #[test]
    fn unreadable_certificates() {
        let i = CertInfo::read(
            "a:1",
            b"not der",
            "aa".into(),
            Some(CertProblem::UnknownIssuer),
            5,
        );
        assert!(i.subject.is_empty() && i.not_after.is_none());
        assert_eq!(i.problems, vec![CertProblem::UnknownIssuer]);
    }

    #[test]
    fn decisions() {
        let s = CertStore::new();
        let a = info("a:1", "aa", vec![CertProblem::SelfSigned]);
        // Unknown: asked about, once however often it is seen.
        assert_eq!(s.check(a.clone()), Verdict::Ask);
        assert_eq!(s.check(a.clone()), Verdict::Ask);
        assert_eq!(s.pending(), vec![a.clone()]);
        let g = s.generation();
        // Trusted: accepted, no longer waiting, and connections are told.
        s.decide("a:1", "aa", Some(Decision::Trust { expired_ok: false }));
        assert!(s.pending().is_empty() && s.generation() != g);
        assert_eq!(s.check(a.clone()), Verdict::Accept);
        // The same certificate on another server is another question.
        assert_eq!(s.check(info("b:1", "aa", vec![])), Verdict::Ask);
        // Expired since it was trusted: asked again, said so.
        let old = info(
            "a:1",
            "aa",
            vec![CertProblem::SelfSigned, CertProblem::Expired],
        );
        assert_eq!(s.check(old), Verdict::Ask);
        assert!(
            s.pending()
                .iter()
                .any(|c| c.server == "a:1" && c.was_trusted)
        );
        // Trusted while expired: accepted expired.
        s.decide("a:1", "aa", Some(Decision::Trust { expired_ok: true }));
        let old = info("a:1", "aa", vec![CertProblem::Expired]);
        assert_eq!(s.check(old.clone()), Verdict::Accept);
        // Rejected: refused without asking; forgotten: asked again.
        s.decide("a:1", "aa", Some(Decision::Reject));
        assert_eq!(s.check(old.clone()), Verdict::Rejected);
        s.decide("a:1", "aa", None);
        assert_eq!(s.check(old), Verdict::Ask);
    }
}
