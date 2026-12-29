//! A PSBT from the main app, reviewed and signed the way the signer does
//! it (single-key wallet, a 2-of-3 multisig holding two keys, and an old
//! Electrum seed's wallet), then finalized the way the app does after
//! combining.
#![no_main]
use std::sync::OnceLock;

use bitcoin::Psbt;
use gallium_core::device;
use gallium_core::multisig::Policy;
use gallium_core::secrets::Secrets;
use libfuzzer_sys::fuzz_target;

struct Keys {
    single: Secrets,
    multi: Secrets,
    old: Secrets,
    policy: Policy,
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let (_, single) = gallium_fuzz::single_wallet();
        let (policy, multi) = gallium_fuzz::multisig();
        let (_, old) = gallium_fuzz::electrum_old_wallet();
        Keys {
            single,
            multi,
            old,
            policy,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    // A file from a drive, merged into the review's PSBT.
    if let Ok(p) = device::parse_tx_file(data) {
        let mut mine = p.clone();
        for i in &mut mine.inputs {
            i.partial_sigs.clear();
            i.final_script_sig = None;
            i.final_script_witness = None;
        }
        let _ = device::merge(&mut mine, p);
    }
    let Ok(psbt) = Psbt::deserialize(data) else {
        return;
    };
    let k = keys();
    let net = bitcoin::Network::Bitcoin;
    for s in [&k.single, &k.multi, &k.old] {
        let policies = std::slice::from_ref(&k.policy);
        if device::review_with(&psbt, s, net, policies).is_ok() {
            let mut p = psbt.clone();
            let _ = device::sign(&mut p, s, net);
            let _ = device::finalize(&mut p);
        }
    }
    let mut p = psbt.clone();
    if device::finalize(&mut p) {
        let _ = p.extract_tx_unchecked_fee_rate();
    }
    let mut other = psbt.clone();
    let _ = other.combine(psbt.clone());
    // Merged as the app does: what is complete then verifies.
    let mut mine = psbt.clone();
    if device::merge(&mut mine, psbt).is_ok() {
        assert!(device::merge(&mut mine.clone(), mine).is_ok_and(|m| m.bad.is_empty()));
    }
});
