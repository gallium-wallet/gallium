fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    let ui = match std::env::var_os("CARGO_FEATURE_SCREENSHOT") {
        Some(_) => "ui/shots.slint",
        None => "ui/signer.slint",
    };
    slint_build::compile_with_config(ui, config).expect("UI compiles");
}
