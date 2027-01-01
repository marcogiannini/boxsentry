//! Controlli sul sistema operativo.

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
pub(crate) mod windows;
#[cfg(not(windows))]
mod eol;
mod trust;

use crate::tr;
use crate::model::{Category, Finding, Severity};
#[cfg(not(windows))]
use crate::util::run;

pub fn scan() -> Vec<Finding> {
    // I controlli più lenti (programmi installati, ClamAV, Lynis) girano in parallelo.
    let (software, startup, tools, procs) = std::thread::scope(|s| {
        let a = s.spawn(super::software::scan);
        let b = s.spawn(super::startup::scan);
        let c = s.spawn(super::tools::scan);
        let d = s.spawn(|| {
            let (p, t, r, m, w) = std::thread::scope(|s| {
                let t = s.spawn(super::tasks::scan);
                let r = s.spawn(super::remote::scan);
                let m = s.spawn(super::macros::scan);
                let w = s.spawn(super::winprotect::scan);
                (super::processes::scan(), t.join().unwrap_or_default(), r.join().unwrap_or_default(), m.join().unwrap_or_default(), w.join().unwrap_or_default())
            });
            [w, p, t, r, m].concat()
        });
        let mut out = base();
        out.extend(a.join().unwrap_or_default());
        (out, b.join().unwrap_or_default(), c.join().unwrap_or_default(), d.join().unwrap_or_default())
    });
    let mut out = software;
    out.extend(procs);
    out.extend(startup);
    out.extend(tools);
    out
}

fn base() -> Vec<Finding> {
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
    out.extend(trust::scan());
    #[cfg(target_os = "linux")]
    out.extend(docker_ports());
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

/// App che hanno usato fotocamera o microfono, dall'archivio dei consensi di Windows.
/// Ogni voce: (nome app, percorso o pacchetto, risorse usate, ultimo uso in secondi Unix, in uso ora).
#[derive(Debug, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct CapUse {
    pub app: String,
    pub path: String,
    pub caps: Vec<String>,
    pub last: i64,
    pub active: bool,
}

/// FILETIME di Windows (100 ns dal 1601) → secondi Unix.
#[cfg_attr(not(windows), allow(dead_code))]
fn filetime_to_unix(ft: i64) -> i64 {
    ft / 10_000_000 - 11_644_473_600
}

/// `items`: (risorsa "webcam"/"microphone", chiave del registro, LastUsedTimeStart, LastUsedTimeStop).
/// Si tengono gli usi degli ultimi `days` giorni.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn capability_usage(items: &[(String, String, i64, i64)], now: i64, days: i64) -> Vec<CapUse> {
    let mut map: std::collections::BTreeMap<String, CapUse> = std::collections::BTreeMap::new();
    for (cap, key, start, stop) in items {
        if *start <= 0 {
            continue;
        }
        let last = filetime_to_unix(*start.max(stop));
        let active = *stop == 0;
        if now - last > days * 86_400 && !active {
            continue;
        }
        // Programmi classici: "C:#Program Files#Zoom#bin#Zoom.exe". App dello Store: "Nome_hash".
        let (app, path) = if key.contains('#') {
            let path = key.replace('#', "\\");
            let name = path.rsplit('\\').next().unwrap_or(&path).trim_end_matches(".exe").to_string();
            (name, path)
        } else {
            (key.split('_').next().unwrap_or(key).rsplit('.').next().unwrap_or(key).to_string(), key.clone())
        };
        let e = map.entry(path.clone()).or_insert(CapUse { app, path, caps: vec![], last, active: false });
        if !e.caps.contains(cap) {
            e.caps.push(cap.clone());
        }
        e.last = e.last.max(last);
        e.active |= active;
    }
    let mut v: Vec<CapUse> = map.into_values().collect();
    v.sort_by_key(|u| std::cmp::Reverse(u.last));
    v
}

#[cfg(test)]
mod cap_tests {
    #[test]
    fn uso_fotocamera_microfono() {
        // 1 dicembre 2026 = 1796083200 (Unix) → FILETIME
        let ft = |unix: i64| (unix + 11_644_473_600) * 10_000_000;
        let now = 1_796_083_200;
        let items = vec![
            ("webcam".to_string(), "C:#Program Files#Zoom#bin#Zoom.exe".to_string(), ft(now - 3600), ft(now - 1800)),
            ("microphone".to_string(), "C:#Program Files#Zoom#bin#Zoom.exe".to_string(), ft(now - 3600), ft(now - 1800)),
            ("microphone".to_string(), "Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe".to_string(), ft(now - 60), 0),
            ("webcam".to_string(), "C:#Vecchio#app.exe".to_string(), ft(now - 90 * 86_400), ft(now - 90 * 86_400)),
        ];
        let v = super::capability_usage(&items, now, 30);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].app, "WindowsSoundRecorder");
        assert!(v[0].active);
        assert_eq!(v[1].app, "Zoom");
        assert_eq!(v[1].caps, vec!["webcam".to_string(), "microphone".to_string()]);
        assert_eq!(v[1].path, "C:\\Program Files\\Zoom\\bin\\Zoom.exe");
    }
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

/// Nome dei servizi più comuni in ascolto sulle porte TCP.
pub(crate) fn port_name(port: u16) -> Option<&'static str> {
    Some(match port {
        22 => "SSH",
        53 => "DNS",
        80 | 8000 | 8080 | 8888 => "HTTP",
        443 | 8443 => "HTTPS",
        139 | 445 => "SMB",
        631 => "CUPS",
        1716 => "KDE Connect",
        1900 | 2869 => "UPnP",
        3000 => "Node.js/Grafana",
        3389 => "RDP",
        5000 => "Flask/AirPlay",
        5357 => "WSD",
        5353 => "mDNS",
        5900 => "VNC",
        7000 => "AirPlay",
        8384 | 22000 => "Syncthing",
        8096 => "Jellyfin",
        9100 => "JetDirect",
        11434 => "Ollama",
        17500 => "Dropbox",
        32400 => "Plex",
        57621 => "Spotify",
        _ => return None,
    })
}

/// Porte di sistema di Windows sempre presenti, da non elencare.
fn windows_builtin(port: u16) -> bool {
    matches!(port, 135 | 139 | 445 | 5040 | 5357 | 7680 | 2869) || port >= 49152
}

fn listening_ports() -> Vec<Finding> {
    let ports = wildcard_listening_ports();
    // Servizi raggiungibili dalla rete comparsi di recente.
    let names: Vec<String> = ports.iter().filter(|p| !(cfg!(windows) && windows_builtin(**p))).map(|p| match port_name(*p) {
        Some(n) => format!("{p} ({n})"),
        None => p.to_string(),
    }).collect();
    let changed = crate::inventory::finding("ports", &names, Category::System, Severity::Info);
    let risky: Vec<String> = RISKY_PORTS
        .iter()
        .filter(|(p, _)| ports.contains(p))
        // SMB è sempre attivo su Windows: lo segnaliamo solo su Linux/macOS.
        .filter(|(p, _)| !(cfg!(windows) && *p == 445))
        .map(|(p, n)| format!("{p} ({n})"))
        .collect();

    // Gli altri servizi raggiungibili dalla rete locale, con il loro nome quando è noto.
    let others: Vec<String> = ports
        .iter()
        .filter(|p| !RISKY_PORTS.iter().any(|(r, _)| r == *p))
        .filter(|p| !(cfg!(windows) && windows_builtin(**p)))
        .map(|p| match port_name(*p) {
            Some(n) => format!("• {p} — {n}"),
            None => format!("• {p} — {}", tr!("ports.unknown")),
        })
        .collect();
    let list_advice = if cfg!(windows) {
        "ports.list.a_win"
    } else if cfg!(target_os = "macos") {
        "ports.list.a_mac"
    } else {
        "ports.list.a_linux"
    };
    let mut out: Vec<Finding> = changed.into_iter().collect();
    if !others.is_empty() {
        out.push(
            Finding::new(Category::System, Severity::Info, tr!(crate::i18n::plural("ports.list.title", others.len()), n = others.len()))
                .detail(format!("{}

{}", others.join("\n"), tr!("ports.list.detail")))
                .advice(tr!(list_advice))
                .advice(tr!("ports.risky.a1")),
        );
    }
    if risky.is_empty() {
        out.push(Finding::new(Category::System, Severity::Ok, tr!("ports.ok.title")).detail(tr!("ports.ok.detail", ports = fmt_ports(&ports))));
        return out;
    }
    out.push(
        Finding::new(Category::System, Severity::Warning, tr!("ports.risky.title"))
            .detail(tr!("ports.risky.detail", list = risky.join(", ")))
            .advice(tr!("ports.risky.a1"))
            .advice(tr!("ports.risky.a2"))
            .advice(tr!("ports.risky.a3")),
    );
    out
}

/// Porte dei container Docker pubblicate su tutte le interfacce ("0.0.0.0:8080->80/tcp").
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn docker_public_ports(ps: &str) -> Vec<String> {
    let mut v = Vec::new();
    for line in ps.lines() {
        let Some((name, ports)) = line.split_once('\t') else { continue };
        for p in ports.split(',').map(str::trim) {
            if (p.starts_with("0.0.0.0:") || p.starts_with(":::") || p.starts_with("[::]:")) && p.contains("->") {
                let host = p.rsplit_once(':').map(|(_, r)| r).unwrap_or(p);
                let item = format!("{name}: {}", host.split("->").next().unwrap_or(host));
                if !v.contains(&item) {
                    v.push(item);
                }
            }
        }
    }
    v
}

/// Docker apre le porte dei container scrivendo regole proprie nel firewall: con ufw o
/// firewalld attivi quelle porte restano comunque raggiungibili da tutta la rete.
#[cfg(target_os = "linux")]
fn docker_ports() -> Option<Finding> {
    let ps = run("docker", &["ps", "--format", "{{.Names}}\t{{.Ports}}"])?;
    let public = docker_public_ports(&ps);
    if public.is_empty() {
        return None;
    }
    let active = |svc: &str| run("systemctl", &["is-active", svc]).is_some_and(|s| s.trim() == "active");
    let firewall = active("ufw") || active("firewalld");
    let sev = if firewall { Severity::Warning } else { Severity::Info };
    Some(
        Finding::new(Category::System, sev, tr!(crate::i18n::plural("docker.title", public.len()), n = public.len()))
            .detail(format!("{}\n\n{}", public.iter().map(|p| format!("• {p}")).collect::<Vec<_>>().join("\n"), tr!(if firewall { "docker.detail_fw" } else { "docker.detail" })))
            .advice(tr!("docker.a1"))
            .advice(tr!("docker.a2")),
    )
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

    #[test]
    fn porte_docker() {
        let ps = "web\t0.0.0.0:8080->80/tcp, [::]:8080->80/tcp\ndb\t127.0.0.1:5432->5432/tcp\nworker\t\n";
        assert_eq!(docker_public_ports(ps), vec!["web: 8080".to_string()]);
        assert_eq!(port_name(22), Some("SSH"));
        assert!(windows_builtin(49664) && !windows_builtin(22));
    }
}
