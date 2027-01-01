fn main() {
    println!("cargo:rerun-if-env-changed=OXRIFT_CUSTOM_VERSION");
    let version = std::env::var("OXRIFT_CUSTOM_VERSION")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            std::env::var("CARGO_PKG_VERSION").expect("Cargo sets CARGO_PKG_VERSION")
        });
    let version = version.trim();
    println!("cargo:rustc-env=OXRIFT_VERSION={version}");
}
