//! What the signer, the app and `gallium-bluetooth` read of each other's
//! messages about the radio. The first byte picks the reader.
#![no_main]
use std::sync::Arc;
use std::time::Duration;

use gallium_pipe::frame::read_frame_max;
use gallium_pipe::radio::{FromRadio, MAX_FOUND, MAX_PACKET, MAX_RADIO_FRAME, Radio, ToRadio};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((which, mut r)) = data.split_first() else {
        return;
    };
    if which % 2 == 0 {
        while let Ok(Some(m)) = read_frame_max::<_, ToRadio>(&mut r, MAX_RADIO_FRAME) {
            if let ToRadio::Send { data, .. } = m {
                assert!((1..=MAX_PACKET).contains(&data.bytes().len()));
            }
        }
        return;
    }
    // The signer's end, scanning and connecting as reports come in.
    let radio = Arc::new(Radio::new(|_| true));
    radio.allow(true);
    radio.scan().expect("on");
    let mut link = None;
    while let Ok(Some(m)) = read_frame_max::<_, FromRadio>(&mut r, MAX_RADIO_FRAME) {
        // Connection 1 is made before the report that it is up is read.
        let up = matches!(m, FromRadio::Linked { .. });
        if up && link.is_none() && !radio.found().is_empty() {
            let device = radio.found()[0].device;
            let (r2, m) = (radio.clone(), m.clone());
            let first = std::cell::Cell::new(Some(m));
            // `cancelled` runs while it waits: the report arrives then.
            link = radio
                .connect(
                    device,
                    Duration::ZERO,
                    &|| match first.take() {
                        Some(m) => {
                            r2.deliver(m);
                            false
                        }
                        None => true,
                    },
                    &|_, _| true,
                )
                .ok();
            continue;
        }
        radio.deliver(m);
        let found = radio.found();
        assert!(found.len() <= MAX_FOUND);
        for f in found {
            assert!(f.name.chars().chain(f.kind.chars()).all(|c| (' '..='~').contains(&c)));
        }
        if let Some(l) = &link
            && let Ok(Some(p)) = l.read(Duration::ZERO)
        {
            assert!((1..=MAX_PACKET).contains(&p.len()));
        }
    }
});
