//! Embeds the Splinter icon and version info into splinter.exe on Windows targets.

fn main() {
    println!("cargo:rerun-if-changed=../../assets/splinter.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/splinter.ico")
        .set("ProductName", "Splinter")
        .set(
            "FileDescription",
            "Splinter - open-source DPI circumvention",
        );
    if let Err(e) = res.compile() {
        // A missing resource compiler should not break the build; the exe just has no icon.
        println!("cargo:warning=could not embed the Windows icon: {e}");
    }
}
