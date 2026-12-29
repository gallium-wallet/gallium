//! Shamir shares as typed on the signer (words joined by spaces; a line
//! per share).
#![no_main]
#[path = "../../crates/signer/src/slip39.rs"]
#[allow(dead_code)]
mod slip39;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut c = slip39::Collector::default();
    for line in text.lines().take(8) {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let Ok(s) = slip39::parse_share(&words) {
            // PBKDF2 at high iteration exponents is slow by design.
            if s.iteration_exponent > 1 {
                return;
            }
            let _ = c.add(s);
        }
    }
    if c.progress().complete() {
        let _ = c.master_secret("TREZOR");
    }
});
