//! Lists the HID devices from many short-lived threads, one after another,
//! as the signer does (a thread for each call to a device). Opens none.
//! Run by hand on a Mac, where it crashed within a few rounds while the HID
//! library was used from those threads themselves.
//!
//!     threads [ROUNDS]

fn main() {
    let rounds: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(200);
    let list = |vendor, product| {
        std::thread::spawn(move || gallium_usb::list(vendor, product).expect("list"))
            .join()
            .expect("thread")
    };
    // 0, 0: every vendor and product. Then by turns each one there is, as
    // drivers ask for theirs.
    let all = list(0, 0);
    println!("{} HID interfaces", all.len());
    // Takes the memory the first thread left, as a busy program does:
    // otherwise the next thread's run loop lands in the same place, and a
    // pointer to the old one looks good.
    let taken: Vec<Vec<u8>> = (64..4096)
        .step_by(16)
        .flat_map(|size| std::iter::repeat_n(size, 64))
        .map(|size| vec![0x55; size])
        .collect();
    for d in all.iter().cycle().take(rounds) {
        assert!(!list(d.vendor, d.product).is_empty(), "still there");
    }
    drop(taken);
    println!("OK {rounds} rounds");
}
