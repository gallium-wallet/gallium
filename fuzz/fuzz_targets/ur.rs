//! What a camera reads off an air-gapped device: UR codes (animated QR
//! parts) and the account exports and PSBTs inside them.
#![no_main]
use gallium_hw_qr::ur::{self, Progress, Scanner};
use libfuzzer_sys::fuzz_target;

const TYPES: [&str; 6] = [
    "crypto-account",
    "crypto-output",
    "crypto-hdkey",
    "bytes",
    "crypto-psbt",
    "account",
];

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        // A message straight from CBOR.
        let t = TYPES[(mode as usize >> 1) % TYPES.len()];
        for net in [bitcoin::Network::Bitcoin, bitcoin::Network::Testnet4] {
            if let Ok(accounts) = ur::accounts(t, rest, net) {
                assert!(!accounts.is_empty() && accounts.len() <= ur::MAX_ACCOUNTS);
            }
        }
        let _ = ur::psbt_of(t, rest);
        return;
    }
    // QR code texts, one per line, as the camera reads them.
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let mut s = Scanner::new();
    for line in text.lines().take(200) {
        if let Ok(Progress::Complete) = s.receive(line) {
            let (t, m) = s.message().expect("complete");
            assert!(m.len() <= ur::MAX_MESSAGE);
            let _ = ur::accounts(t, m, bitcoin::Network::Bitcoin);
            let _ = ur::psbt_of(t, m);
            break;
        }
    }
});
