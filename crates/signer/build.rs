include!("../../packaging/windows/icon.rs");

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/icon.rs");
    windows_icon("../../packaging/windows/gallium-signer.ico");
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        // The names of the elements, for the tests (`a11y.rs`); not in releases.
        .with_debug_info(std::env::var("PROFILE").as_deref() == Ok("debug"));
    let ui = match std::env::var_os("CARGO_FEATURE_SCREENSHOT") {
        Some(_) => "ui/shots.slint",
        None => "ui/signer.slint",
    };
    slint_build::compile_with_config(ui, config).expect("UI compiles");
}
