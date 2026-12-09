// Nasconde la finestra del terminale su Windows nelle build di release.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

// Carica le traduzioni da `locales/` (inglese come lingua di riserva).
rust_i18n::i18n!("locales", fallback = "en");

mod app;
mod checks;
mod config;
mod i18n;
mod model;
mod report;
mod style;
mod updater;
mod util;

use model::Finding;

fn main() -> eframe::Result {
    updater::cleanup_old();
    let config = config::Config::load();
    i18n::init();
    if let Some(lang) = &config.language {
        i18n::set(lang);
    }

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--cli" || a == "--report") {
        cli(&args);
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("BoxSentry")
            .with_app_id("boxsentry")
            .with_inner_size([1060.0, 740.0])
            .with_min_inner_size([780.0, 560.0])
            .with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../assets/boxsentry.png")).unwrap_or_default()),
        ..Default::default()
    };
    eframe::run_native("BoxSentry", options, Box::new(move |cc| Ok(Box::new(app::BoxSentryApp::new(cc, config)))))
}

/// Modalità a riga di comando:
/// * `boxsentry --cli` stampa il rapporto nel terminale;
/// * `boxsentry --report file.html` salva il report HTML.
fn cli(args: &[String]) {
    let all: Vec<Finding> = [checks::system::scan(), checks::browser::scan(), checks::network::scan()].into_iter().flatten().collect();
    let mut refs: Vec<&Finding> = all.iter().collect();
    refs.sort_by_key(|f| std::cmp::Reverse(f.severity));
    if let Some(pos) = args.iter().position(|a| a == "--report") {
        let path = args.get(pos + 1).cloned().unwrap_or_else(report::file_name);
        match std::fs::write(&path, report::html(&refs)) {
            Ok(()) => println!("{}", tr!("ui.report.saved", path = path)),
            Err(e) => eprintln!("{}", tr!("ui.report.error", error = e)),
        }
    } else {
        print!("{}", report::text(&refs));
    }
}
