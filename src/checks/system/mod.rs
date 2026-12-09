//! Controlli sul sistema operativo.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(not(windows))]
mod eol;

use crate::tr;
use crate::model::{Category, Finding, Severity};
#[cfg(not(windows))]
use crate::util::run;

pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    out.extend(linux::scan());
    #[cfg(target_os = "macos")]
    out.extend(macos::scan());
    #[cfg(windows)]
    out.extend(windows::scan());
    #[cfg(not(windows))]
    out.extend(eol::current().and_then(|os| eol::check(&os)));
    out.extend(listening_ports());
    out
}

/// Divide l'elenco di `softwareupdate -l` in aggiornamenti normali e passaggi a una nuova
/// versione principale di macOS (es. da 15 a 26), che non sono aggiornamenti di sicurezza.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn split_mac_updates(out: &str, current_major: u64) -> (Vec<String>, Vec<String>) {
    let (mut normal, mut major) = (Vec::new(), Vec::new());
    let mut label: Option<String> = None;
    let mut flush = |label: &mut Option<String>, version: Option<&str>| {
        if let Some(l) = label.take() {
            let m = version.and_then(|v| v.split('.').next()).and_then(|m| m.trim().parse::<u64>().ok());
            if l.starts_with("macOS") && m.is_some_and(|m| m > current_major) {
                major.push(l);
            } else {
                normal.push(l);
            }
        }
    };
    for line in out.lines().map(str::trim) {
        if let Some(l) = line.strip_prefix("* Label:") {
            flush(&mut label, None);
            label = Some(l.trim().to_string());
        } else if line.starts_with("Title:") && label.is_some() {
            let version = line.split(", ").find_map(|p| p.strip_prefix("Version:")).map(str::trim);
            flush(&mut label, version);
        }
    }
    flush(&mut label, None);
    (normal, major)
}

#[cfg(test)]
mod mac_tests {
    #[test]
    fn aggiornamenti_principali_separati() {
        let out = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n\
* Label: macOS Sequoia 15.8.3-24J123\n\tTitle: macOS Sequoia 15.8.3, Version: 15.8.3, Size: 2000000KiB, Recommended: YES, Action: restart,\n\
* Label: macOS Golden Gate 27.2.1-27C55\n\tTitle: macOS Golden Gate 27.2.1, Version: 27.2.1, Size: 9000000KiB, Recommended: YES, Action: restart,\n\
* Label: Safari26.2-26.2\n\tTitle: Safari, Version: 26.2, Size: 200000KiB, Recommended: YES,\n";
        let (normal, major) = super::split_mac_updates(out, 15);
        assert_eq!(normal, vec!["macOS Sequoia 15.8.3-24J123", "Safari26.2-26.2"]);
        assert_eq!(major, vec!["macOS Golden Gate 27.2.1-27C55"]);
    }
}

/// Porte che non dovrebbero essere raggiungibili dagli altri dispositivi, se non serve.
const RISKY_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (445, "SMB"),
    (3389, "RDP"),
    (5900, "VNC"),
    (3306, "MySQL/MariaDB"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (27017, "MongoDB"),
    (11211, "Memcached"),
    (9200, "Elasticsearch"),
];

/// Estrae (indirizzo, porta) da "0.0.0.0:22", "[::]:22", "*.22", "*:22".
#[cfg_attr(windows, allow(dead_code))]
fn split_addr(s: &str) -> Option<(&str, u16)> {
    let idx = s.rfind([':', '.'])?;
    let port = s[idx + 1..].parse().ok()?;
    Some((&s[..idx], port))
}

#[cfg_attr(windows, allow(dead_code))]
fn is_wildcard(addr: &str) -> bool {
    matches!(addr.trim_matches(['[', ']']), "0.0.0.0" | "::" | "*" | "" | "::0")
}

/// Restituisce le porte TCP in ascolto su tutte le interfacce.
#[cfg(windows)]
pub fn wildcard_listening_ports() -> Vec<u16> {
    // Get-NetTCPConnection non dipende dalla lingua di Windows (a differenza di netstat).
    let Some(out) = crate::util::powershell(
        "Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in '0.0.0.0','::' } | ForEach-Object { $_.LocalPort }",
    ) else {
        return Vec::new();
    };
    let mut ports: Vec<u16> = out.lines().filter_map(|l| l.trim().parse().ok()).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Restituisce le porte TCP in ascolto su tutte le interfacce.
#[cfg(not(windows))]
pub fn wildcard_listening_ports() -> Vec<u16> {
    let output = if cfg!(target_os = "linux") { run("ss", &["-Htln"]) } else { run("netstat", &["-an", "-p", "tcp"]) };
    let col = 3;
    let Some(output) = output else { return Vec::new() };
    let mut ports: Vec<u16> = output
        .lines()
        .filter(|l| l.contains("LISTEN") || cfg!(target_os = "linux"))
        .filter_map(|l| l.split_whitespace().nth(col))
        .filter_map(split_addr)
        .filter(|(a, _)| is_wildcard(a))
        .map(|(_, p)| p)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn listening_ports() -> Vec<Finding> {
    let ports = wildcard_listening_ports();
    let risky: Vec<String> = RISKY_PORTS
        .iter()
        .filter(|(p, _)| ports.contains(p))
        // SMB è sempre attivo su Windows: lo segnaliamo solo su Linux/macOS.
        .filter(|(p, _)| !(cfg!(windows) && *p == 445))
        .map(|(p, n)| format!("{p} ({n})"))
        .collect();

    if risky.is_empty() {
        return vec![
            Finding::new(Category::System, Severity::Ok, tr!("ports.ok.title"))
                .detail(tr!("ports.ok.detail", ports = fmt_ports(&ports))),
        ];
    }
    vec![
        Finding::new(Category::System, Severity::Warning, tr!("ports.risky.title"))
            .detail(tr!("ports.risky.detail", list = risky.join(", ")))
            .advice(tr!("ports.risky.a1"))
            .advice(tr!("ports.risky.a2"))
            .advice(tr!("ports.risky.a3")),
    ]
}

fn fmt_ports(p: &[u16]) -> String {
    if p.is_empty() { "-".into() } else { p.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_addresses() {
        assert_eq!(split_addr("0.0.0.0:22"), Some(("0.0.0.0", 22)));
        assert_eq!(split_addr("[::]:445"), Some(("[::]", 445)));
        assert_eq!(split_addr("*.5900"), Some(("*", 5900)));
        assert_eq!(split_addr("127.0.0.1.631"), Some(("127.0.0.1", 631)));
        assert!(is_wildcard("[::]"));
        assert!(!is_wildcard("127.0.0.1"));
    }
}
