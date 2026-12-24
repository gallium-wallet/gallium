fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Its window exists where its Bluetooth does.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        slint_build::compile("ui/bluetooth.slint").expect("UI compiles");
    }
}
