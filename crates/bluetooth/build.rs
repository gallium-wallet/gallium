include!("../../packaging/windows/icon.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../packaging/windows/icon.rs");
    windows_icon("../../packaging/windows/gallium-bluetooth.ico");
    // Its window exists where its Bluetooth does.
    let os = std::env::var("CARGO_CFG_TARGET_OS");
    if matches!(os.as_deref(), Ok("macos" | "linux" | "windows")) {
        slint_build::compile("ui/bluetooth.slint").expect("UI compiles");
    }
}
