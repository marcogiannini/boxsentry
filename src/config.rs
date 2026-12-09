//! Impostazioni salvate sul computer (lingua scelta e chiave LeakCheck facoltativa).
//! Percorso: cartella di configurazione dell'utente / boxsentry / config.json,
//! oppure accanto all'eseguibile nella versione portabile.

use std::path::PathBuf;

use serde_json::{Value, json};

#[derive(Default, Clone)]
pub struct Config {
    /// Lingua scelta a mano; `None` = lingua del sistema.
    pub language: Option<String>,
    /// Chiave API LeakCheck Pro per la ricerca dei numeri di telefono.
    pub leakcheck_key: String,
}

/// Versione portabile: se accanto all'eseguibile c'è il file `portable`,
/// le impostazioni vengono salvate lì e non nella cartella dell'utente.
fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    dir.join("portable").is_file().then(|| dir.to_path_buf())
}

fn path() -> Option<PathBuf> {
    if let Some(dir) = portable_dir() {
        return Some(dir.join("boxsentry-config.json"));
    }
    dirs::config_dir().map(|d| d.join("boxsentry").join("config.json"))
}

impl Config {
    pub fn load() -> Self {
        let Some(v) = path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok()) else {
            return Self::default();
        };
        Self {
            language: v["language"].as_str().map(String::from),
            leakcheck_key: v["leakcheck_key"].as_str().unwrap_or("").to_string(),
        }
    }

    pub fn save(&self) {
        let Some(p) = path() else { return };
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let v = json!({ "language": self.language, "leakcheck_key": self.leakcheck_key });
        if std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap_or_default()).is_ok() {
            restrict_permissions(&p);
        }
    }
}

/// Il file contiene la chiave API: su Linux e macOS lo rendiamo leggibile solo dall'utente.
fn restrict_permissions(_p: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(_p, std::fs::Permissions::from_mode(0o600));
    }
}
