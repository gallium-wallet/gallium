//! What a camera reads off an air-gapped device: UR and BBQr codes
//! (animated QR parts) and the account exports, multisig keys and PSBTs inside them.
#![no_main]
use gallium_hw_qr::ur::{self, Progress, Scanner};
use gallium_core::types::ScriptType;
use libfuzzer_sys::fuzz_target;

/// A multisig key read from `m` must be a BIP48 key of its script type
/// and network, its path as deep as the key.
fn multisig(t: &str, m: &[u8], net: bitcoin::Network) {
    for (st, script) in [(ScriptType::P2wshMulti, 2), (ScriptType::P2shP2wshMulti, 1)] {
        if let Ok(k) = ur::multisig_key(t, m, net, st) {
            let p: Vec<u32> = k.path.into_iter().map(|c| u32::from(*c)).collect();
            let h = 0x8000_0000;
            let coin = if net == bitcoin::Network::Bitcoin { 0 } else { 1 };
            assert_eq!(p.len(), 4);
            assert_eq!((p[0], p[1], p[3]), (h | 48, h | coin, h | script));
            assert!(p[2] >= h);
            assert_eq!(k.xpub.depth, 4);
            assert_eq!(k.xpub.network, bitcoin::NetworkKind::from(net));
        }
    }
}

const TYPES: [&str; 8] = [
    "crypto-account",
    "crypto-output",
    "crypto-hdkey",
    "bytes",
    "crypto-psbt",
    "account",
    "bbqr-json",
    "text",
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
            multisig(t, rest, net);
        }
        // The JSON inside a `bytes` code, straight.
        if let Ok(text) = std::str::from_utf8(rest) {
            for st in [ScriptType::P2wshMulti, ScriptType::P2shP2wshMulti] {
                let _ = ur::multisig_json(text, bitcoin::Network::Bitcoin, st);
            }
            // As a file from a device's memory card.
            if let Ok(a) = ur::export_accounts(&[text.into()], bitcoin::Network::Bitcoin) {
                assert!(!a.is_empty());
            }
        }
        let _ = ur::psbt_of(t, rest);
        let _ = ur::message_signature("btc-signature", rest, &[9; 16]);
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
            multisig(t, m, bitcoin::Network::Bitcoin);
            let _ = ur::psbt_of(t, m);
            let _ = ur::message_signature(t, m, &[9; 16]);
            break;
        }
    }
});
