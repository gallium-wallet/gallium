//! What the signer reads from the main app: frames, calls, session rules.
#![no_main]
use gallium_pipe::frame::read_frame;
use gallium_pipe::{Call, Gate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut r = std::io::Cursor::new(data);
    let mut gate = Gate::default();
    while let Ok(Some(call)) = read_frame::<_, Call>(&mut r) {
        if gate.admit(&call).is_err() {
            break;
        }
    }
});
