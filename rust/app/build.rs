//! Build script: the Windows (MSVC) window asks for administrator rights at start (UAC prompt),
//! like the console launcher. Without the manifest the linker would mark it as `asInvoker`.

fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && env == "msvc" {
        println!("cargo:rustc-link-arg-bin=avscan-app=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=avscan-app=/MANIFESTUAC:level='requireAdministrator'");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
