//! Compiles the .slint UI with the platform's own widget style
//! (GALLIUM_STYLE overrides it, e.g. for screenshots).
include!("../../packaging/windows/icon.rs");

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/icon.rs");
    windows_icon("../../packaging/windows/gallium.ico");
    println!("cargo:rerun-if-env-changed=GALLIUM_STYLE");
    let style = std::env::var("GALLIUM_STYLE").unwrap_or_else(|_| {
        match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("macos") => "cupertino",
            _ => "fluent",
        }
        .into()
    });
    // The names of the elements, for the tests (`a11y.rs`); not in releases.
    let debug = std::env::var("PROFILE").as_deref() == Ok("debug");
    let config = slint_build::CompilerConfiguration::new()
        .with_style(style)
        .with_debug_info(debug);
    slint_build::compile_with_config("ui/app.slint", config).expect("UI compiles");
}
