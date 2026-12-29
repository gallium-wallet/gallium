//! A TLS certificate from a server, read for the user to decide on (only
//! after the CA check refused it, before anything trusts it).
#![no_main]
use gallium_chain::certs::{CertInfo, CertProblem, MAX_ITEMS, MAX_NAME, MAX_VALUE, details, pem};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first byte picks what the CA check said, the clock is fixed.
    let Some((&pick, der)) = data.split_first() else {
        return;
    };
    let ca = match pick % 4 {
        0 => None,
        1 => Some(CertProblem::UnknownIssuer),
        2 => Some(CertProblem::Expired),
        _ => Some(CertProblem::OtherName),
    };
    let i = CertInfo::read("server:1", der, "aa".into(), ca, 1_766_000_000);
    for name in [&i.subject, &i.issuer] {
        assert!(name.chars().count() <= MAX_NAME + 1, "name too long");
        assert!(!name.chars().any(char::is_control), "control character shown");
    }
    let mut sorted = i.problems.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, i.problems, "problems listed once, in order");
    if i.problems.contains(&CertProblem::SelfSigned) {
        assert!(i.subject == i.issuer, "self-signed only when issuer is subject");
    }
    if i.subject.is_empty() && i.issuer.is_empty() {
        assert!(!i.problems.contains(&CertProblem::SelfSigned));
    }
    // Shown in full: every line tamed and bounded, and not too many.
    let d = details(der);
    assert!(!d.is_empty());
    assert!(d.len() <= 8 * MAX_ITEMS + 64, "{} lines", d.len());
    for x in &d {
        assert!(x.key.chars().count() <= MAX_NAME + 1, "key too long");
        assert!(x.value.chars().count() <= MAX_VALUE + 1, "value too long");
        for c in x.key.chars().chain(x.value.chars()) {
            assert!(!c.is_control(), "control character shown");
        }
    }
    let p = pem(der);
    assert!(p.starts_with("-----BEGIN CERTIFICATE-----\n") && p.ends_with("-----END CERTIFICATE-----\n"));
});
