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
    /// The certificate itself (DER), for `details` and PEM; empty if it
    /// was longer than `MAX_DER`.
    pub der: Vec<u8>,
}

/// The longest certificate kept to show in full.
pub const MAX_DER: usize = 64 * 1024;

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
            der: if der.len() <= MAX_DER {
                der.to_vec()
            } else {
                Vec::new()
            },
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

/// One line of a certificate shown in full: a heading (`key` only) or a
/// field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detail {
    pub heading: bool,
    pub key: String,
    pub value: String,
}

/// The longest value shown (in characters); public keys and signatures
/// are cut there.
pub const MAX_VALUE: usize = 1024;
/// The most extensions or name parts shown.
pub const MAX_ITEMS: usize = 64;

/// `name` as `shown`, with a longer cut for values.
fn value(v: &str) -> String {
    let mut out: String = v
        .chars()
        .take(MAX_VALUE)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if v.chars().nth(MAX_VALUE).is_some() {
        out.push('…');
    }
    out
}

/// Bytes as uppercase hex pairs joined by ':', as browsers show them.
fn colon_hex(b: &[u8]) -> String {
    let max = MAX_VALUE / 3;
    let mut s = b
        .iter()
        .take(max)
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    if b.len() > max {
        s.push('…');
    }
    s
}

fn oid_name(oid: &x509_cert::der::oid::ObjectIdentifier) -> String {
    match x509_cert::der::oid::db::DB.by_oid(oid) {
        Some(n) => format!("{n} ({oid})"),
        None => oid.to_string(),
    }
}

/// The certificate `der` field by field, as a browser's viewer shows it:
/// every name, date, key and extension; names and values tamed like
/// `CertInfo`'s (no control characters, cut), at most `MAX_ITEMS` of each
/// list. Bytes that are no certificate give one line saying so.
pub fn details(der: &[u8]) -> Vec<Detail> {
    use bitcoin::hashes::{Hash, sha1, sha256};
    use x509_cert::der::Decode;
    use x509_cert::der::oid::AssociatedOid;
    use x509_cert::ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName,
        SubjectKeyIdentifier, name::GeneralName,
    };

    let mut out = Vec::new();
    let head = |out: &mut Vec<Detail>, k: &str| {
        out.push(Detail {
            heading: true,
            key: k.into(),
            value: String::new(),
        })
    };
    let field = |out: &mut Vec<Detail>, k: &str, v: String| {
        out.push(Detail {
            heading: false,
            key: shown(k),
            value: value(&v),
        })
    };
    let Ok(cert) = Certificate::from_der(der) else {
        head(&mut out, "Certificate");
        field(
            &mut out,
            "Contents",
            format!("not readable ({} bytes)", der.len()),
        );
        return out;
    };
    let t = &cert.tbs_certificate;
    let names = |out: &mut Vec<Detail>, title: &str, n: &x509_cert::name::Name| {
        head(out, title);
        let mut count = 0;
        for rdn in n.0.iter() {
            for atv in rdn.0.iter() {
                count += 1;
                if count > MAX_ITEMS {
                    continue;
                }
                let s = atv.to_string();
                let (k, v) = s.split_once('=').unwrap_or(("", s.as_str()));
                field(out, k, v.to_string());
            }
        }
        if count > MAX_ITEMS {
            field(out, "…", format!("{} more", count - MAX_ITEMS));
        }
    };
    names(&mut out, "Subject", &t.subject);
    names(&mut out, "Issuer", &t.issuer);

    head(&mut out, "Validity");
    field(&mut out, "Not before", t.validity.not_before.to_string());
    field(&mut out, "Not after", t.validity.not_after.to_string());

    head(&mut out, "Certificate");
    field(&mut out, "Version", format!("{:?}", t.version));
    field(
        &mut out,
        "Serial number",
        colon_hex(t.serial_number.as_bytes()),
    );
    field(
        &mut out,
        "Signature algorithm",
        oid_name(&cert.signature_algorithm.oid),
    );

    head(&mut out, "Public key");
    let spki = &t.subject_public_key_info;
    field(&mut out, "Algorithm", oid_name(&spki.algorithm.oid));
    if let Some(p) = &spki.algorithm.parameters
        && let Ok(curve) = p.decode_as::<x509_cert::der::oid::ObjectIdentifier>()
    {
        field(&mut out, "Curve", oid_name(&curve));
    }
    let key = spki.subject_public_key.raw_bytes();
    if spki.algorithm.oid.to_string() == "1.2.840.113549.1.1.1" {
        // RSA: SEQUENCE { modulus, exponent }.
        use x509_cert::der::{Reader, SliceReader, asn1::UintRef};
        let rsa = SliceReader::new(key).ok().and_then(|mut r| {
            r.sequence(|r| Ok((UintRef::decode(r)?, UintRef::decode(r)?)))
                .ok()
        });
        if let Some((n, e)) = rsa {
            let bytes = n.as_bytes();
            let bits = bytes.len() * 8 - bytes.first().map_or(0, |b| b.leading_zeros() as usize);
            field(&mut out, "Key size", format!("{bits} bits"));
            field(&mut out, "Exponent", colon_hex(e.as_bytes()));
        }
    }
    field(&mut out, "Public key", colon_hex(key));

    if let Some(exts) = &t.extensions {
        head(&mut out, "Extensions");
        for (i, x) in exts.iter().enumerate() {
            if i == MAX_ITEMS {
                field(&mut out, "…", format!("{} more", exts.len() - MAX_ITEMS));
                break;
            }
            let b = x.extn_value.as_bytes();
            let oid = x.extn_id;
            let text = if oid == SubjectAltName::OID {
                SubjectAltName::from_der(b).ok().map(|n| {
                    n.0.iter()
                        .take(MAX_ITEMS)
                        .map(|g| match g {
                            GeneralName::DnsName(d) => format!("DNS: {}", d.as_str()),
                            GeneralName::Rfc822Name(d) => format!("Email: {}", d.as_str()),
                            GeneralName::UniformResourceIdentifier(d) => {
                                format!("URI: {}", d.as_str())
                            }
                            GeneralName::IpAddress(o) => match o.as_bytes() {
                                [a, b, c, d] => format!("IP: {a}.{b}.{c}.{d}"),
                                b if b.len() == 16 => {
                                    let mut a = [0u8; 16];
                                    a.copy_from_slice(b);
                                    format!("IP: {}", std::net::Ipv6Addr::from(a))
                                }
                                b => format!("IP: {}", colon_hex(b)),
                            },
                            GeneralName::DirectoryName(n) => format!("Name: {n}"),
                            _ => "other name".into(),
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
            } else if oid == BasicConstraints::OID {
                BasicConstraints::from_der(b).ok().map(|c| {
                    let mut s = format!("CA: {}", if c.ca { "yes" } else { "no" });
                    if let Some(n) = c.path_len_constraint {
                        s += &format!(", path length {n}");
                    }
                    s
                })
            } else if oid == KeyUsage::OID {
                KeyUsage::from_der(b).ok().map(|k| {
                    k.0.into_iter()
                        .map(|f| format!("{f:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
            } else if oid == ExtendedKeyUsage::OID {
                ExtendedKeyUsage::from_der(b).ok().map(|e| {
                    e.0.iter()
                        .take(MAX_ITEMS)
                        .map(oid_name)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
            } else if oid == SubjectKeyIdentifier::OID {
                SubjectKeyIdentifier::from_der(b)
                    .ok()
                    .map(|k| colon_hex(k.0.as_bytes()))
            } else if oid == AuthorityKeyIdentifier::OID {
                AuthorityKeyIdentifier::from_der(b).ok().map(|a| {
                    a.key_identifier
                        .map(|k| colon_hex(k.as_bytes()))
                        .unwrap_or_else(|| "no key id".into())
                })
            } else {
                None
            };
            let name = match x509_cert::der::oid::db::DB.by_oid(&oid) {
                Some(n) => n.to_string(),
                None => oid.to_string(),
            };
            let key = if x.critical {
                format!("{name} (critical)")
            } else {
                name
            };
            field(
                &mut out,
                &key,
                text.unwrap_or_else(|| format!("{} bytes: {}", b.len(), colon_hex(b))),
            );
        }
    }

    head(&mut out, "Signature");
    field(
        &mut out,
        "Algorithm",
        oid_name(&cert.signature_algorithm.oid),
    );
    field(&mut out, "Value", colon_hex(cert.signature.raw_bytes()));

    head(&mut out, "Fingerprints");
    field(
        &mut out,
        "SHA-256",
        colon_hex(sha256::Hash::hash(der).as_byte_array()),
    );
    field(
        &mut out,
        "SHA-1",
        colon_hex(sha1::Hash::hash(der).as_byte_array()),
    );
    out
}

/// `der` as PEM text ("-----BEGIN CERTIFICATE-----", base64 in lines of
/// 64).
pub fn pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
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
            der: Vec::new(),
        }
    }

    /// A certificate shown in full: names, the server's addresses, the
    /// key, and fingerprints that match the one decisions are kept by.
    #[test]
    fn details_of_a_certificate() {
        let ck = rcgen::generate_simple_self_signed(vec![
            "electrum.example.org".into(),
            "10.0.0.5".into(),
        ])
        .unwrap();
        let der = ck.cert.der().to_vec();
        let d = details(&der);
        let get = |k: &str| {
            d.iter()
                .find(|x| !x.heading && x.key == k)
                .map(|x| x.value.clone())
        };
        for h in [
            "Subject",
            "Issuer",
            "Validity",
            "Public key",
            "Extensions",
            "Fingerprints",
        ] {
            assert!(d.iter().any(|x| x.heading && x.key == h), "{h}: {d:?}");
        }
        let san = d
            .iter()
            .find(|x| x.key.starts_with("subjectAltName") || x.value.contains("DNS:"))
            .unwrap();
        assert!(san.value.contains("DNS: electrum.example.org"), "{san:?}");
        assert!(san.value.contains("IP: 10.0.0.5"), "{san:?}");
        let sha = get("SHA-256").unwrap().replace(':', "").to_lowercase();
        assert_eq!(sha, crate::net::fingerprint(&der));
        assert!(
            get("Algorithm").unwrap().contains("1.2.840.10045.2.1"),
            "{d:?}"
        );
        // PEM: the same bytes, in lines of 64.
        let p = pem(&der);
        assert!(p.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(p.lines().all(|l| l.len() <= 64));
        use base64::Engine;
        let body: String = p.lines().filter(|l| !l.starts_with("-----")).collect();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .unwrap(),
            der
        );
        // Not a certificate: said so, nothing else.
        let bad = details(b"junk");
        assert_eq!(bad.len(), 2);
        assert!(bad[1].value.contains("not readable"));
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
