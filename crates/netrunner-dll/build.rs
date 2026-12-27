fn main() {
    println!("cargo:rerun-if-changed=version.def");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
        let def_path = std::path::Path::new(&manifest_dir).join("version.def");
        println!("cargo:rustc-cdylib-link-arg={}", def_path.display());
    }
}
