//! Server certificates no CA vouches for (or expired ones): the dialog
//! that asks about each, and the window listing the decisions (see
//! `gallium_chain::certs`). Decisions go into the store every connection
//! shares; lasting ones also into the settings.

use std::cell::RefCell;
use std::rc::Weak;
use std::sync::Arc;

use bitcoin::hex::{DisplayHex, FromHex};
use gallium_chain::certs::{CertInfo, CertStore, Decision};
use slint::{ComponentHandle, ModelRc, VecModel};

use super::App;
use crate::fmt;
use crate::settings::{KnownCert, Settings};
use crate::{CertDetail, CertDialog, CertRow, CertViewDialog, CertsDialog, Field};

/// The store for a session, loaded with the lasting decisions.
pub(super) fn store(settings: &Settings) -> Arc<CertStore> {
    let s = CertStore::new();
    for c in &settings.certs {
        s.decide(&c.server, &c.fingerprint, Some(lasting(c)));
    }
    s
}

fn lasting(c: &KnownCert) -> Decision {
    if c.trusted {
        Decision::Trust {
            expired_ok: c.expired_ok,
        }
    } else {
        Decision::Reject
    }
}

/// A SHA-256 in groups of eight, for comparing by eye.
fn grouped(hex: &str) -> String {
    hex.as_bytes()
        .chunks(8)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn when(t: Option<u64>) -> String {
    match t {
        Some(t) if t > 0 => fmt::date(t),
        _ => "not known".into(),
    }
}

fn field(key: &str, value: String) -> Field {
    Field {
        key: key.into(),
        value: value.into(),
    }
}

/// "Self-signed: …; expired." with a capital first letter.
fn problems(info: &CertInfo) -> String {
    let text = info
        .problems
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let mut c = text.chars();
    match c.next() {
        Some(f) => format!("{}{}.", f.to_uppercase(), c.as_str()),
        None => "Not verified.".into(),
    }
}

impl App {
    /// Shows the oldest certificate waiting for a decision, if the dialog
    /// is not already showing one still waiting.
    pub(super) fn ask_certs(&mut self) {
        let pending = self.certs.pending();
        if let Some((d, shown)) = &self.cert_dialog {
            if pending
                .iter()
                .any(|c| c.server == shown.server && c.fingerprint == shown.fingerprint)
            {
                d.set_waiting(pending.len().saturating_sub(1) as i32);
                return;
            }
            // Decided in the list window meanwhile.
            let _ = d.hide();
            self.cert_dialog = None;
        }
        let Some(info) = pending.first().cloned() else {
            return;
        };
        let d = CertDialog::new().expect("dialog");
        escape_hides!(d);
        d.set_server(info.server.as_str().into());
        d.set_problems(problems(&info).into());
        if info.was_trusted {
            d.set_warning(
                format!(
                    "You trusted this certificate before. It expired on {}.",
                    when(info.not_after)
                )
                .into(),
            );
        }
        let mut until = when(info.not_after);
        if info.expired() {
            until.push_str(" (expired)");
        }
        d.set_fields(ModelRc::new(VecModel::from(vec![
            field("Subject", info.subject.clone()),
            field("Issuer", info.issuer.clone()),
            field("Valid from", when(info.not_before)),
            field("Valid until", until),
            field("SHA-256", grouped(&info.fingerprint)),
        ])));
        d.set_waiting(pending.len().saturating_sub(1) as i32);
        d.on_view(with_app!(self.me, |a| {
            if let Some((_, info)) = &a.cert_dialog {
                let info = info.clone();
                a.view_cert(&info);
            }
        }));
        d.on_trust_once(with_app!(self.me, |a| a.decide_cert(true, false)));
        d.on_trust_forever(with_app!(self.me, |a| a.decide_cert(true, true)));
        d.on_reject_once(with_app!(self.me, |a| a.decide_cert(false, false)));
        d.on_reject_forever(with_app!(self.me, |a| a.decide_cert(false, true)));
        // Closing the window decides nothing: it comes back at the next
        // check, as the connection still waits.
        let _ = d.show();
        self.cert_dialog = Some((d, info));
    }

    /// The user's answer about the certificate in the dialog.
    fn decide_cert(&mut self, trust: bool, lasting: bool) {
        let Some((d, info)) = self.cert_dialog.take() else {
            return;
        };
        let _ = d.hide();
        // Trusted while expired: it stays accepted past its date.
        let decision = if trust {
            Decision::Trust {
                expired_ok: info.expired(),
            }
        } else {
            Decision::Reject
        };
        self.certs
            .decide(&info.server, &info.fingerprint, Some(decision));
        if lasting {
            self.keep_cert(&info, decision);
        }
        self.cert_seen
            .retain(|c| !(c.server == info.server && c.fingerprint == info.fingerprint));
        self.cert_seen.push(info);
        self.fill_certs();
        self.ask_certs();
    }

    /// Saves a lasting decision, with what was shown.
    fn keep_cert(&mut self, info: &CertInfo, d: Decision) {
        let (trusted, expired_ok) = match d {
            Decision::Trust { expired_ok } => (true, expired_ok),
            Decision::Reject => (false, false),
        };
        let k = KnownCert {
            server: info.server.clone(),
            fingerprint: info.fingerprint.clone(),
            trusted,
            expired_ok,
            subject: info.subject.clone(),
            issuer: info.issuer.clone(),
            not_after: info.not_after.unwrap_or(0),
            decided: gallium_chain::electrum::now(),
            der: info.der.to_lower_hex_string(),
        };
        let certs = &mut self.settings.certs;
        match certs
            .iter_mut()
            .find(|c| c.server == k.server && c.fingerprint == k.fingerprint)
        {
            Some(c) => *c = k,
            None => certs.push(k),
        }
        let _ = self.settings.save();
    }

    /// The certificate in full, in a window of its own.
    fn view_cert(&mut self, info: &CertInfo) {
        let d = match self.cert_view.take() {
            Some(d) => d,
            None => {
                let d = CertViewDialog::new().expect("dialog");
                let weak = d.as_weak();
                d.on_dismiss(move || {
                    if let Some(d) = weak.upgrade() {
                        let _ = d.hide();
                    }
                });
                d
            }
        };
        let rows: Vec<CertDetail> = if info.der.is_empty() {
            vec![
                CertDetail {
                    heading: true,
                    key: "Certificate".into(),
                    value: "".into(),
                },
                CertDetail {
                    heading: false,
                    key: "SHA-256".into(),
                    value: grouped(&info.fingerprint).into(),
                },
                CertDetail {
                    heading: false,
                    key: "Contents".into(),
                    value: "not kept (decided by an earlier version); shown in full when the server sends it again and you forget and decide anew".into(),
                },
            ]
        } else {
            gallium_chain::certs::details(&info.der)
                .into_iter()
                .map(|x| CertDetail {
                    heading: x.heading,
                    key: x.key.into(),
                    value: x.value.into(),
                })
                .collect()
        };
        d.set_server(info.server.as_str().into());
        d.set_rows(ModelRc::new(VecModel::from(rows)));
        d.set_has_pem(!info.der.is_empty());
        let pem = gallium_chain::certs::pem(&info.der);
        d.on_copy_pem(with_app!(self.me, |a| a.copy(&pem)));
        let _ = d.show();
        self.cert_view = Some(d);
    }

    pub(super) fn open_certs(&mut self) {
        if self.certs_dialog.is_none() {
            let d = CertsDialog::new().expect("dialog");
            escape_hides!(d);
            d.on_trust(with_app!(self.me, |a, i: i32| a.cert_row(i, Some(true))));
            d.on_reject(with_app!(self.me, |a, i: i32| a.cert_row(i, Some(false))));
            d.on_forget(with_app!(self.me, |a, i: i32| a.cert_row(i, None)));
            d.on_view(with_app!(self.me, |a, i: i32| {
                let c = usize::try_from(i)
                    .ok()
                    .and_then(|i| a.cert_list().into_iter().nth(i));
                if let Some(c) = c {
                    a.view_cert(&c);
                }
            }));
            d.on_copy(with_app!(self.me, |a, text: slint::SharedString| {
                a.copy(text.as_str());
            }));
            self.certs_dialog = Some(d);
        }
        self.fill_certs();
        if let Some(d) = &self.certs_dialog {
            let _ = d.show();
        }
    }

    /// The rows of the list: lasting decisions, then this session's.
    fn cert_list(&self) -> Vec<CertInfo> {
        let mut v: Vec<CertInfo> = self
            .settings
            .certs
            .iter()
            .map(|c| CertInfo {
                server: c.server.clone(),
                fingerprint: c.fingerprint.clone(),
                problems: Vec::new(),
                subject: c.subject.clone(),
                issuer: c.issuer.clone(),
                not_before: None,
                not_after: (c.not_after > 0).then_some(c.not_after),
                was_trusted: false,
                // Only what fits: anything longer was not written by us.
                der: Some(&c.der)
                    .filter(|h| h.len() <= 2 * gallium_chain::certs::MAX_DER)
                    .and_then(|h| Vec::<u8>::from_hex(h).ok())
                    .unwrap_or_default(),
            })
            .collect();
        for c in &self.cert_seen {
            if !v
                .iter()
                .any(|k| k.server == c.server && k.fingerprint == c.fingerprint)
            {
                v.push(c.clone());
            }
        }
        v
    }

    fn fill_certs(&mut self) {
        let Some(d) = &self.certs_dialog else {
            return;
        };
        let rows: Vec<CertRow> = self
            .cert_list()
            .iter()
            .filter_map(|c| {
                let now = self.certs.decision(&c.server, &c.fingerprint)?;
                let kept = self
                    .settings
                    .known_cert(&c.server, &c.fingerprint)
                    .map(lasting);
                let trusted = matches!(now, Decision::Trust { .. });
                let mut status = if trusted { "Trusted" } else { "Rejected" }.to_string();
                if kept != Some(now) {
                    status.push_str(" this session");
                }
                Some(CertRow {
                    server: c.server.as_str().into(),
                    status: status.into(),
                    trusted,
                    until: when(c.not_after).into(),
                    subject: if c.subject.is_empty() {
                        "(pinned by an earlier version)".into()
                    } else {
                        c.subject.as_str().into()
                    },
                    short: fmt::short(&c.fingerprint).into(),
                    fingerprint: c.fingerprint.as_str().into(),
                })
            })
            .collect();
        d.set_rows(ModelRc::new(VecModel::from(rows)));
        d.set_selected(-1);
    }

    /// Trusts (`Some(true)`), rejects or forgets (`None`) row `i`; the
    /// first two last.
    fn cert_row(&mut self, i: i32, trust: Option<bool>) {
        let Some(c) = usize::try_from(i)
            .ok()
            .and_then(|i| self.cert_list().into_iter().nth(i))
        else {
            return;
        };
        match trust {
            Some(trust) => {
                let expired = c
                    .not_after
                    .is_some_and(|t| t < gallium_chain::electrum::now());
                let d = if trust {
                    Decision::Trust {
                        expired_ok: expired,
                    }
                } else {
                    Decision::Reject
                };
                self.certs.decide(&c.server, &c.fingerprint, Some(d));
                self.keep_cert(&c, d);
            }
            None => {
                self.certs.decide(&c.server, &c.fingerprint, None);
                self.settings
                    .certs
                    .retain(|k| !(k.server == c.server && k.fingerprint == c.fingerprint));
                self.cert_seen
                    .retain(|k| !(k.server == c.server && k.fingerprint == c.fingerprint));
                let _ = self.settings.save();
            }
        }
        self.fill_certs();
    }
}

/// For `make shots`.
#[cfg(feature = "screenshot")]
impl App {
    /// The question about an expired certificate trusted before.
    pub fn shot_cert(&mut self) {
        let info = CertInfo {
            server: "electrum.example.org:50002".into(),
            fingerprint: "3f9a".repeat(16),
            problems: vec![
                gallium_chain::certs::CertProblem::SelfSigned,
                gallium_chain::certs::CertProblem::Expired,
            ],
            subject: "CN=electrum.example.org".into(),
            issuer: "CN=electrum.example.org".into(),
            not_before: Some(1_700_000_000),
            not_after: Some(1_760_000_000),
            was_trusted: true,
            der: Vec::new(),
        };
        self.certs = CertStore::new();
        let _ = self.certs.check(info);
        self.cert_dialog = None;
        self.ask_certs();
    }

    /// A whole certificate (`data/example-cert.der`: a throwaway
    /// self-signed one).
    pub fn shot_cert_view(&mut self) {
        let der = include_bytes!("../../data/example-cert.der");
        let info = CertInfo::read(
            "electrum.example.org:50002",
            der,
            gallium_chain::net::fingerprint(der),
            Some(gallium_chain::certs::CertProblem::UnknownIssuer),
            1_766_000_000,
        );
        self.view_cert(&info);
    }

    /// The list, with a lasting decision and one for this session.
    pub fn shot_certs(&mut self) {
        self.shot_settings_certs();
        self.open_certs();
    }

    fn shot_settings_certs(&mut self) {
        self.settings.certs = vec![KnownCert {
            server: "electrum.example.org:50002".into(),
            fingerprint: "ab".repeat(32),
            trusted: true,
            expired_ok: false,
            subject: "CN=electrum.example.org".into(),
            issuer: "CN=electrum.example.org".into(),
            not_after: 1_900_000_000,
            decided: 1_766_000_000,
            der: String::new(),
        }];
        self.certs = store(&self.settings);
        let seen = CertInfo {
            server: "fulcrum.example.net:50002".into(),
            fingerprint: "c0de".repeat(16),
            problems: Vec::new(),
            subject: "CN=fulcrum".into(),
            issuer: "CN=fulcrum".into(),
            not_before: None,
            not_after: Some(1_800_000_000),
            was_trusted: false,
            der: Vec::new(),
        };
        self.certs
            .decide(&seen.server, &seen.fingerprint, Some(Decision::Reject));
        self.cert_seen = vec![seen];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_grouped_by_eight() {
        let fp = "0123456789abcdef".repeat(4);
        let g = grouped(&fp);
        assert_eq!(g.split(' ').count(), 8);
        assert_eq!(g.replace(' ', ""), fp);
    }

    #[test]
    fn lasting_decisions_are_loaded() {
        let mut s = Settings::default();
        let k = |fp: &str, trusted| KnownCert {
            server: "a:1".into(),
            fingerprint: fp.into(),
            trusted,
            expired_ok: false,
            subject: String::new(),
            issuer: String::new(),
            not_after: 0,
            decided: 0,
            der: String::new(),
        };
        s.certs = vec![k("aa", true), k("bb", false)];
        let store = store(&s);
        assert_eq!(
            store.decision("a:1", "aa"),
            Some(Decision::Trust { expired_ok: false })
        );
        assert_eq!(store.decision("a:1", "bb"), Some(Decision::Reject));
        assert_eq!(store.decision("a:1", "cc"), None);
    }
}
