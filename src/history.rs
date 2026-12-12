//! Storico delle scansioni complete: data, punteggio, conteggi e problemi trovati.
//! Serve a mostrare cosa è migliorato e cosa è nuovo rispetto alla volta precedente.
//! Il file (`history.json`) resta sul computer, nella cartella dei dati di BoxSentry.

use serde_json::{Value, json};

use crate::model::{Finding, Severity, score};

/// Scansioni conservate al massimo.
const MAX_ENTRIES: usize = 60;

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// Data e ora locali, "AAAA-MM-GG HH:MM".
    pub date: String,
    pub score: u32,
    /// Problemi gravi, da sistemare, suggerimenti, controlli superati.
    pub counts: [usize; 4],
    /// Titoli dei problemi (gravi e da sistemare).
    pub problems: Vec<String>,
    /// Lingua dei titoli: il confronto ha senso solo nella stessa lingua.
    pub lang: String,
    /// Scansione automatica (pianificata).
    pub auto: bool,
}

impl Entry {
    pub fn from_findings(findings: &[&Finding], auto: bool) -> Self {
        let n = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
        let mut problems: Vec<String> = findings.iter().filter(|f| f.severity >= Severity::Warning).map(|f| f.title.clone()).collect();
        problems.sort();
        problems.dedup();
        Self {
            date: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
            score: score(findings),
            counts: [n(Severity::Critical), n(Severity::Warning), n(Severity::Info), n(Severity::Ok)],
            problems,
            lang: crate::i18n::current(),
            auto,
        }
    }

    fn to_json(&self) -> Value {
        json!({ "date": self.date, "score": self.score, "counts": self.counts, "problems": self.problems, "lang": self.lang, "auto": self.auto })
    }

    fn from_json(v: &Value) -> Option<Self> {
        let c: Vec<usize> = v["counts"].as_array()?.iter().filter_map(|x| x.as_u64().map(|n| n as usize)).collect();
        Some(Self {
            date: v["date"].as_str()?.to_string(),
            score: v["score"].as_u64()? as u32,
            counts: [*c.first()?, *c.get(1)?, *c.get(2)?, *c.get(3)?],
            problems: v["problems"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(String::from)).collect(),
            lang: v["lang"].as_str().unwrap_or("").to_string(),
            auto: v["auto"].as_bool().unwrap_or(false),
        })
    }

    /// Data in formato "GG/MM/AAAA HH:MM".
    pub fn date_local(&self) -> String {
        chrono::NaiveDateTime::parse_from_str(&self.date, "%Y-%m-%d %H:%M").map(|d| d.format("%d/%m/%Y %H:%M").to_string()).unwrap_or_else(|_| self.date.clone())
    }
}

fn path() -> Option<std::path::PathBuf> {
    crate::config::data_dir().map(|d| d.join("history.json"))
}

pub fn load() -> Vec<Entry> {
    let Some(text) = path().and_then(|p| std::fs::read_to_string(p).ok()) else { return vec![] };
    let v: Value = serde_json::from_str(&text).unwrap_or_default();
    v["scans"].as_array().into_iter().flatten().filter_map(Entry::from_json).collect()
}

fn save(list: &[Entry]) {
    let Some(p) = path() else { return };
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let v = json!({ "scans": list.iter().map(Entry::to_json).collect::<Vec<_>>() });
    let _ = std::fs::write(p, serde_json::to_string_pretty(&v).unwrap_or_default());
}

/// Aggiunge una scansione e restituisce quella precedente (se c'era).
pub fn append(entry: Entry) -> Option<Entry> {
    let mut list = load();
    let prev = list.last().cloned();
    list.push(entry);
    let skip = list.len().saturating_sub(MAX_ENTRIES);
    save(&list[skip..]);
    prev
}

pub fn clear() {
    if let Some(p) = path() {
        let _ = std::fs::remove_file(p);
    }
}

/// Differenze tra due scansioni: (problemi risolti, problemi nuovi). Vuote se le lingue
/// sono diverse, perché i titoli non si possono confrontare.
pub fn diff(prev: &Entry, cur: &Entry) -> (Vec<String>, Vec<String>) {
    if prev.lang != cur.lang {
        return (vec![], vec![]);
    }
    let resolved = prev.problems.iter().filter(|p| !cur.problems.contains(p)).cloned().collect();
    let new = cur.problems.iter().filter(|p| !prev.problems.contains(p)).cloned().collect();
    (resolved, new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Category;

    #[test]
    fn confronto_e_salvataggio() {
        let a = Finding::new(Category::System, Severity::Warning, "Firewall spento");
        let b = Finding::new(Category::Access, Severity::Critical, "Password in chiaro");
        let c = Finding::new(Category::Browser, Severity::Ok, "Firefox aggiornato");
        let prev = Entry::from_findings(&[&a, &c], false);
        let cur = Entry::from_findings(&[&b, &c], true);
        assert_eq!(prev.score, 95);
        assert_eq!(cur.counts, [1, 0, 0, 1]);
        let (resolved, new) = diff(&prev, &cur);
        assert_eq!(resolved, vec!["Firewall spento".to_string()]);
        assert_eq!(new, vec!["Password in chiaro".to_string()]);
        assert_eq!(Entry::from_json(&cur.to_json()), Some(cur.clone()));
        let other = Entry { lang: "xx".into(), ..cur.clone() };
        assert_eq!(diff(&prev, &other), (vec![], vec![]));
    }
}
