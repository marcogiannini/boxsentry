fn main() {
    // Icona dell'eseguibile su Windows.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/boxsentry.ico");
        res.set("ProductName", "BoxSentry");
        res.set("FileDescription", "BoxSentry - controllo sicurezza e privacy");
        if let Err(e) = res.compile() {
            println!("cargo:warning=icona non impostata: {e}");
        }
    }
}
