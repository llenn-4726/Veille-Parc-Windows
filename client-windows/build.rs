// Embeds the Veille-Parc icon and version details in the Windows executable.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resource = winresource::WindowsResource::new();
        resource
            .set_icon("../src-tauri/icons/icon.ico")
            .set("ProductName", "Veille-Parc Client")
            .set("FileDescription", "Veille-Parc Client");
        resource.compile().expect("cannot embed the Windows icon");
    }
}
