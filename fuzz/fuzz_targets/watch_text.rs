//! Pasted watch items, descriptors (multisig too), multisig imports and keys.
#![no_main]
use gallium_core::multisig;
use gallium_core::types::Chain;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for chain in [Chain::Mainnet, Chain::Testnet4] {
        let (items, _) = gallium_core::watch::parse_list(text, chain);
        let mut w = gallium_core::wallet::Wallet::watch_only("fuzz", chain);
        for it in items.iter().take(8) {
            let _ = w.add_watch(it, gallium_core::types::ScriptType::P2wpkh, 0);
        }
    }
    if let Ok(p) = multisig::parse_descriptor(text, bitcoin::Network::Bitcoin) {
        // What we write we read back.
        let again = multisig::parse_descriptor(&p.descriptor(), bitcoin::Network::Bitcoin)
            .expect("own descriptor parses");
        assert_eq!(again, p);
    }
    if let Ok(i) = multisig::parse_import(text, bitcoin::Network::Bitcoin) {
        // As the wizard takes a file from a drive.
        let again = multisig::parse_descriptor(&i.policy.descriptor(), bitcoin::Network::Bitcoin)
            .expect("an import's descriptor parses");
        assert_eq!(again, i.policy);
        assert!(i.name.is_none_or(|n| {
            !n.is_empty()
                && n.chars().count() <= multisig::MAX_NAME
                && !n.chars().any(char::is_control)
        }));
    }
    let _ = multisig::parse_key(text);
});
