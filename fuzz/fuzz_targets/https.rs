//! An HTTPS server's reply, made up (`gallium_chain::https::parse`): the
//! status line, headers and body (by length, in chunks or to the end)
//! read strictly and without a panic; a body is never longer than the
//! reply.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = gallium_chain::https::parse(data) {
        assert!(r.body.len() <= data.len());
        assert!((100..=599).contains(&r.status));
    }
});
