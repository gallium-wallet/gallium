//! Waits for any card on any reader for a few seconds, printing what the
//! wait is for: the signer's wait, without a driver.
//!
//!     wait [SECONDS]

use std::time::{Duration, Instant};

fn main() {
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let end = Instant::now() + Duration::from_secs(secs);
    let r = gallium_nfc::find(
        &|| Instant::now() > end,
        &mut |w| println!("waiting: {w:?}"),
        &mut |c| Ok(Some(c.reader().to_string())),
    );
    println!("{r:?}");
}
