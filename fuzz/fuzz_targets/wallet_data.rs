//! Wallet data as the signer receives it in a save (and as both sides read
//! it from a file): parsed, rebuilt, saved again.
#![no_main]
use gallium_core::persist::WalletData;
use gallium_core::wallet::Wallet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(d) = serde_json::from_slice::<WalletData>(data) else {
        return;
    };
    // Keep the derivation work bounded: huge counts are refused elsewhere
    // only by memory.
    if d.keychains
        .iter()
        .any(|k| k.derived[0] > 2_000 || k.derived[1] > 2_000)
        || d.gap_limit > 1_000
    {
        return;
    }
    for backend in ["x", "fuzz"] {
        if let Ok((w, _)) = Wallet::restore(&d, backend) {
            // As the signer does with a save's history.
            if let Some(c) = &d.cache {
                w.last_signed_change(c);
            }
            let again = w.snapshot("x");
            let _ = Wallet::restore(&again, "x").expect("a saved wallet reopens");
        }
    }
});
