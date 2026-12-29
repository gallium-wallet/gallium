//! What the main app reads from the signer.
#![no_main]
use gallium_pipe::Reply;
use gallium_pipe::frame::read_frame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut r = std::io::Cursor::new(data);
    while let Ok(Some(_)) = read_frame::<_, Reply>(&mut r) {}
});
