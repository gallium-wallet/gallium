include!("../../packaging/windows/icon.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../packaging/windows/icon.rs");
    windows_icon("../../packaging/windows/gallium.ico");
}
