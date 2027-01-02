//! A list of known addresses the user got from somewhere: any file must be
//! refused or read, without a crash or an endless search.
#![no_main]

use gallium_intel::List;
use libfuzzer_sys::fuzz_target;

const KNOWN: &str = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";

fuzz_target!(|data: &[u8]| {
    // In memory; one file per fuzzing process.
    let path = format!("/dev/shm/gallium-intel-{}.db", std::process::id());
    std::fs::write(&path, data).expect("written");
    if let Ok(l) = List::open(path.as_ref()) {
        let _ = l.find(KNOWN);
        let _ = l.find("zzz");
        let _ = l.count();
        for s in [&l.title, &l.about, &l.source, &l.license] {
            assert!(s.chars().count() <= 300 && !s.contains(char::is_control));
        }
    }
});
