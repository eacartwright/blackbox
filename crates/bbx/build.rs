// Embed the Blackbox icon in bbx.exe (Explorer, setup, uninstall entry).
fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml"); // version info (package.metadata.winresource)
    println!("cargo:rerun-if-changed=../../assets/blackbox.ico");
    println!("cargo:rerun-if-changed=bbx.manifest");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/blackbox.ico");
        // Modern controls and crisp text for the Settings window.
        res.set_manifest_file("bbx.manifest");
        res.compile().expect("embedding the icon resource");
    }
}
