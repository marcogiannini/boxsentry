//! Strumenti di sicurezza open source già installati sul computer: se ci sono, BoxSentry li usa.
//! - ClamAV: controlla che le firme siano aggiornate e analizza la cartella Download.
//! - Lynis (Linux e macOS): mostra l'indice di robustezza e gli avvisi principali.

use std::path::Path;
use std::process::Command;

use crate::model::{Category, Finding, Severity};
use crate::tr;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

fn find_exe(name: &str) -> Option<std::path::PathBuf> {
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    // Percorsi d'installazione comuni non sempre presenti nel PATH.
    dirs.extend(["/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin", r"C:\Program Files\ClamAV"].map(std::path::PathBuf::from));
    dirs.into_iter().map(|d| d.join(&exe)).find(|p| p.is_file())
}

pub fn scan() -> Vec<Finding> {
    std::thread::scope(|s| {
        let clam = s.spawn(clamav);
        let lynis = s.spawn(lynis);
        let mut out = clam.join().unwrap_or_default();
        out.extend(lynis.join().unwrap_or_default());
        out
    })
}

// ---------------------------------------------------------------------------
// ClamAV
// ---------------------------------------------------------------------------

/// Data delle firme da `clamscan --version`: "ClamAV 1.4.1/27480/Mon Dec  8 09:22:02 2026".
pub(crate) fn clam_db_date(version: &str) -> Option<chrono::NaiveDate> {
    let date = version.trim().splitn(3, '/').nth(2)?;
    let date: Vec<&str> = date.split_whitespace().collect();
    // [giorno settimana, mese, giorno, ora, anno]
    let s = format!("{} {} {}", date.get(2)?, date.get(1)?, date.get(4)?);
    chrono::NaiveDate::parse_from_str(&s, "%d %b %Y").ok()
}

/// File infetti dall'output di clamscan: "percorso: Firma FOUND".
pub(crate) fn clam_found(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|l| l.trim_end().ends_with(" FOUND"))
        .map(|l| l.trim_end().trim_end_matches(" FOUND").to_string())
        .collect()
}

fn clamav() -> Vec<Finding> {
    let Some(clamscan) = find_exe("clamscan") else { return vec![] };
    let mut out = Vec::new();
    let version = crate::util::run(&clamscan.to_string_lossy(), &["--version"]).unwrap_or_default();
    match clam_db_date(&version) {
        Some(d) if (chrono::Local::now().date_naive() - d).num_days() > 7 => out.push(
            f(Severity::Warning, tr!("clam.old.title"))
                .detail(tr!("clam.old.detail", date = d.format("%d/%m/%Y").to_string()))
                .advice(tr!(if cfg!(windows) { "clam.old.a_win" } else { "clam.old.a_unix" })),
        ),
        Some(d) => out.push(f(Severity::Ok, tr!("clam.ok")).detail(tr!("clam.ok.detail", date = d.format("%d/%m/%Y").to_string()))),
        None => {}
    }

    // Analisi della cartella Download: è lì che arrivano allegati e programmi scaricati.
    let Some(dl) = dirs::download_dir().filter(|d| d.is_dir()) else { return out };
    let dl_s = dl.to_string_lossy().to_string();
    // Con il servizio clamd attivo l'analisi è molto più veloce.
    let daemon = find_exe("clamdscan").and_then(|p| {
        let o = Command::new(p).args(["--fdpass", "--no-summary", "--infected", &dl_s]).output().ok()?;
        // Codice 2 = errore (per esempio clamd non in esecuzione).
        (o.status.code() != Some(2)).then(|| String::from_utf8_lossy(&o.stdout).to_string())
    });
    let result = daemon.or_else(|| {
        let o = Command::new(&clamscan)
            .args(["-r", "--no-summary", "--infected", "--max-filesize=100M", "--max-scansize=300M", "--max-dir-recursion=3", &dl_s])
            .output()
            .ok()?;
        (o.status.code() != Some(2)).then(|| String::from_utf8_lossy(&o.stdout).to_string())
    });
    if let Some(text) = result {
        let found = clam_found(&text);
        out.push(if found.is_empty() {
            f(Severity::Ok, tr!("clam.clean", dir = dl_s))
        } else {
            f(Severity::Critical, tr!(crate::i18n::plural("clam.found.title", found.len()), n = found.len()))
                .detail(found.iter().map(|x| format!("• {x}")).collect::<Vec<_>>().join("\n"))
                .advice(tr!("clam.found.a1"))
                .advice(tr!("clam.found.a2"))
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Lynis
// ---------------------------------------------------------------------------

/// Riassunto del report di Lynis: indice di robustezza, avvisi e numero di suggerimenti.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct LynisReport {
    pub index: Option<u32>,
    pub warnings: Vec<String>,
    pub suggestions: usize,
}

pub(crate) fn parse_lynis(report: &str) -> LynisReport {
    let mut r = LynisReport::default();
    for line in report.lines() {
        if let Some(v) = line.strip_prefix("hardening_index=") {
            r.index = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("warning[]=") {
            // "TEST-ID|messaggio|dettagli|soluzione|"
            let mut parts = v.split('|');
            let id = parts.next().unwrap_or("");
            let msg = parts.next().unwrap_or("");
            r.warnings.push(format!("{msg} ({id})"));
        } else if line.starts_with("suggestion[]=") {
            r.suggestions += 1;
        }
    }
    r
}

#[cfg_attr(windows, allow(unreachable_code))]
fn lynis() -> Vec<Finding> {
    if cfg!(windows) {
        return vec![];
    }
    let Some(lynis) = find_exe("lynis") else { return vec![] };
    let report = std::env::temp_dir().join(format!("boxsentry-lynis-{}.dat", std::process::id()));
    let ok = Command::new(&lynis)
        .args(["audit", "system", "--quick", "--quiet", "--no-colors", "--no-log", "--report-file"])
        .arg(&report)
        .output()
        .is_ok();
    let text = std::fs::read_to_string(&report).unwrap_or_default();
    let _ = std::fs::remove_file(Path::new(&report));
    if !ok || text.is_empty() {
        return vec![];
    }
    let r = parse_lynis(&text);
    let Some(index) = r.index else { return vec![] };
    let sev = if !r.warnings.is_empty() { Severity::Warning } else { Severity::Info };
    let mut detail = tr!("lynis.detail", index = index, s = r.suggestions);
    if !r.warnings.is_empty() {
        detail.push('\n');
        detail.push_str(&r.warnings.iter().map(|w| format!("• {w}")).collect::<Vec<_>>().join("\n"));
    }
    vec![f(sev, tr!("lynis.title", index = index)).detail(detail).advice(tr!("lynis.a1")).advice(tr!("lynis.a2"))]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clamav_output() {
        assert_eq!(clam_db_date("ClamAV 1.4.1/27480/Mon Dec  8 09:22:02 2026\n"), chrono::NaiveDate::from_ymd_opt(2026, 12, 8));
        assert_eq!(clam_db_date("ClamAV 1.4.1"), None);
        let out = "/home/m/Downloads/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n";
        assert_eq!(clam_found(out), vec!["/home/m/Downloads/eicar.com: Win.Test.EICAR_HDB-1".to_string()]);
    }
    #[test]
    fn lynis_report() {
        let r = parse_lynis("hardening_index=64\nwarning[]=SSH-7408|Root login permitted|-|-|\nsuggestion[]=BOOT-5122|x|\nsuggestion[]=AUTH-9230|y|\n");
        assert_eq!(r.index, Some(64));
        assert_eq!(r.warnings, vec!["Root login permitted (SSH-7408)".to_string()]);
        assert_eq!(r.suggestions, 2);
    }
}
