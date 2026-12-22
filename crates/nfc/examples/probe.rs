//! Calls `readers()` (a context made, readers listed, released) in a loop
//! every 200 ms, to see what PC/SC does over time.
//!
//!     probe [ROUNDS] [MS]

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let ms: u64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    for i in 0..n {
        println!("{i}: {:?}", gallium_nfc::readers());
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}
