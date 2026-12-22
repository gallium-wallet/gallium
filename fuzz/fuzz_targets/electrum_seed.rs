//! Electrum seed phrases as typed or pasted: the phrase on the first
//! line, the passphrase (seed extension) on the second.
#![no_main]
use gallium_core::bitcoin::Network;
use gallium_core::bitcoin::secp256k1::Secp256k1;
use gallium_core::electrum::{self, Error, SeedType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if text.len() > 1024 {
        return;
    }
    let mut lines = text.splitn(2, '\n');
    let phrase = lines.next().unwrap_or("");
    let pass = lines.next().unwrap_or("");
    let _ = electrum::normalize(phrase);
    let Some(t) = electrum::seed_type(phrase) else {
        assert!(!electrum::can_have_passphrase(phrase));
        return;
    };
    if t == SeedType::Old {
        // The key stretching (100000 SHA256 rounds) is slow by design:
        // only the decoding is fuzzed.
        let hex = electrum::old_hex(phrase).expect("an old seed has hex");
        if let Some(words) = electrum::mn_encode(&hex) {
            assert_eq!(*electrum::old_hex(&words.join(" ")).expect("words"), *hex);
        }
        return;
    }
    let secp = Secp256k1::new();
    match electrum::keys(&secp, phrase, pass, Network::Bitcoin) {
        Ok(_) => {}
        Err(Error::NoPassphrase) => assert!(!electrum::can_have_passphrase(phrase)),
        Err(e) => panic!("{t:?}: {e}"),
    }
});
