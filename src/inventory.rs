//! Cosa è cambiato sul computer: si ricordano programmi all'avvio, estensioni dei browser,
//! porte in ascolto e certificati radice, con la data in cui sono comparsi. Le novità degli
//! ultimi giorni vengono segnalate: è il modo più semplice per accorgersi di un programma
//! indesiderato che si è installato da solo.
//!
//! Il file (`inventory.json`) resta sul computer, nella cartella dei dati di BoxSentry. La
//! prima volta si registra lo stato attuale senza segnalare nulla.

use std::sync::Mutex;

use serde_json::{Map, Value, json};

use crate::model::{Category, Finding, Severity};
use crate::tr;

/// Per quanti giorni una novità resta segnalata.
pub const RECENT_DAYS: i64 = 7;

/// Le aree vengono controllate in parallelo: il file si aggiorna una alla volta.
static LOCK: Mutex<()> = Mutex::new(());

fn path() -> Option<std::path::PathBuf> {
    crate::config::data_dir().map(|d| d.join("inventory.json"))
}

/// Aggiorna l'elenco `kind` e restituisce le voci comparse negli ultimi [`RECENT_DAYS`] giorni.
pub fn track(kind: &str, current: &[String]) -> Vec<String> {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(p) = path() else { return vec![] };
    let mut v: Value = std::fs::read_to_string(&p).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| json!({}));
    let fresh = track_in(&mut v, kind, current, chrono::Utc::now().timestamp());
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap_or_default());
    fresh
}

/// Logica di [`track`] sui dati già letti (`now` in secondi Unix).
pub(crate) fn track_in(v: &mut Value, kind: &str, current: &[String], now: i64) -> Vec<String> {
    if !v.is_object() {
        *v = json!({});
    }
    let first_time = v.get(kind).is_none();
    let old: Map<String, Value> = v[kind].as_object().cloned().unwrap_or_default();
    let mut new = Map::new();
    for item in current {
        // 0 = già presente alla prima scansione (data sconosciuta).
        let seen = if first_time { 0 } else { old.get(item).and_then(Value::as_i64).unwrap_or(now) };
        new.insert(item.clone(), json!(seen));
    }
    v[kind] = Value::Object(new.clone());
    let mut fresh: Vec<String> = new.iter().filter(|(_, t)| t.as_i64().is_some_and(|t| t > 0 && now - t <= RECENT_DAYS * 86_400)).map(|(k, _)| k.clone()).collect();
    fresh.sort();
    fresh
}

/// Segnalazione delle novità di un elenco: `kind` è anche la chiave dei testi
/// (`changes.<kind>.title` al plurale, `changes.<kind>.a1`).
pub fn finding(kind: &str, current: &[String], category: Category, severity: Severity) -> Option<Finding> {
    let fresh = track(kind, current);
    if fresh.is_empty() {
        return None;
    }
    let n = fresh.len();
    let list: Vec<String> = fresh.iter().take(20).map(|i| format!("• {i}")).collect();
    let mut detail = tr!("changes.detail", days = RECENT_DAYS);
    detail.push('\n');
    detail.push_str(&list.join("\n"));
    Some(
        Finding::new(category, severity, tr!(crate::i18n::plural(&format!("changes.{kind}.title"), n), n = n))
            .detail(detail)
            .advice(tr!(format!("changes.{kind}.a1")))
            .advice(tr!("changes.a_known")),
    )
}

/// Svuota l'elenco (con lo storico delle scansioni).
pub fn clear() {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = path() {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn novita() {
        let mut v = json!({});
        let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Prima scansione: nessuna novità.
        assert!(track_in(&mut v, "startup", &s(&["Dropbox", "Steam"]), 1_000_000).is_empty());
        // Compare un programma nuovo.
        assert_eq!(track_in(&mut v, "startup", &s(&["Dropbox", "Steam", "Updater"]), 1_000_100), s(&["Updater"]));
        // Resta segnalato per qualche giorno, poi non più.
        assert_eq!(track_in(&mut v, "startup", &s(&["Dropbox", "Updater"]), 1_000_000 + 86_400), s(&["Updater"]));
        assert!(track_in(&mut v, "startup", &s(&["Dropbox", "Updater"]), 1_000_000 + 9 * 86_400).is_empty());
        // Un altro elenco parte da zero.
        assert!(track_in(&mut v, "ports", &s(&["22"]), 2_000_000).is_empty());
        assert_eq!(track_in(&mut v, "ports", &s(&["22", "8080"]), 2_000_001), s(&["8080"]));
    }
}
