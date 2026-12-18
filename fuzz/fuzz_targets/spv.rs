//! Block headers and checkpoints from a server.
#![no_main]
use illidium_chain::spv::{Checkpoint, HeaderChain, parse_headers};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Checkpoint::decode(data);
    if let Ok(hs) = parse_headers(data)
        && let Some(first) = hs.first()
    {
        let mut c = HeaderChain::new(bitcoin::Network::Bitcoin, 0, *first);
        let _ = c.extend(&hs[1..]);
        let mut t = HeaderChain::new(bitcoin::Network::Testnet, 2016, *first);
        let _ = t.extend(&hs[1..]);
    }
});
