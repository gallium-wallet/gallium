//! Compiles the .slint UI with the platform's own widget style
//! (ILLIDIUM_STYLE overrides it, e.g. for screenshots).
fn main() {
    println!("cargo:rerun-if-env-changed=ILLIDIUM_STYLE");
    let style = std::env::var("ILLIDIUM_STYLE").unwrap_or_else(|_| {
        match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("macos") => "cupertino",
            _ => "fluent",
        }
        .into()
    });
    let config = slint_build::CompilerConfiguration::new().with_style(style);
    slint_build::compile_with_config("ui/app.slint", config).expect("UI compiles");
}
