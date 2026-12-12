//! Privacy sul computer: dati inviati dal sistema (telemetria), posizione, Bluetooth,
//! permessi delle app Flatpak, uso di fotocamera e microfono.

use crate::model::{Category, Finding, Severity};
use crate::tr;
#[allow(unused_imports)]
use crate::util::run;

#[allow(dead_code)]
fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Privacy, sev, title)
}

pub fn scan() -> Vec<Finding> {
    let mut out = platform();
    for x in out.iter_mut() {
        x.category = Category::Privacy;
    }
    out
}

/// Elenco puntato di voci (descrizione, consiglio) → un solo risultato informativo.
#[allow(dead_code)]
fn items_finding(title_key: &str, ok_key: &str, items: Vec<(String, String)>) -> Finding {
    if items.is_empty() {
        return f(Severity::Ok, tr!(ok_key));
    }
    let mut finding = f(Severity::Info, tr!(crate::i18n::plural(title_key, items.len()), n = items.len()))
        .detail(items.iter().map(|(d, _)| format!("• {d}")).collect::<Vec<_>>().join("\n"));
    for (_, a) in items {
        finding = finding.advice(a);
    }
    finding
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

/// `bluetoothctl show` → (acceso, visibile).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_bluetooth(show: &str) -> Option<(bool, bool)> {
    let get = |k: &str| show.lines().find_map(|l| l.trim().strip_prefix(k)).map(|v| v.trim() == "yes");
    Some((get("Powered:")?, get("Discoverable:").unwrap_or(false)))
}

/// Cartelle a cui un'app Flatpak può accedere (`flatpak info --show-permissions`): restituisce
/// le voci che danno accesso a tutta la cartella personale o a tutto il sistema.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn flatpak_wide_access(perms: &str) -> Vec<String> {
    let Some(line) = perms.lines().find_map(|l| l.trim().strip_prefix("filesystems=")) else { return vec![] };
    line.split(';')
        .map(str::trim)
        .filter(|e| {
            let base = e.split(':').next().unwrap_or("");
            matches!(base, "host" | "host-os" | "host-etc" | "home" | "~" | "/")
        })
        .map(String::from)
        .collect()
}

#[cfg(target_os = "linux")]
fn telemetry_linux() -> Finding {
    let mut items = Vec::new();
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    if read("/etc/popularity-contest.conf").lines().any(|l| l.trim().replace(' ', "") == "PARTICIPATE=\"yes\"") {
        items.push((tr!("priv.linux.popcon"), tr!("priv.linux.popcon.a1")));
    }
    let whoopsie = run("systemctl", &["is-enabled", "whoopsie"]).is_some_and(|s| s.trim() == "enabled");
    if whoopsie && !read("/etc/default/whoopsie").to_lowercase().contains("report_crashes=false") {
        items.push((tr!("priv.linux.whoopsie"), tr!("priv.linux.whoopsie.a1")));
    }
    if let Some(home) = dirs::home_dir()
        && let Ok(rd) = std::fs::read_dir(home.join(".cache/ubuntu-report"))
        && rd.flatten().any(|e| std::fs::read_to_string(e.path()).is_ok_and(|t| !t.contains("\"OptOut\": true") && !t.contains("\"OptOut\":true")))
    {
        items.push((tr!("priv.linux.ubuntu_report"), tr!("priv.linux.ubuntu_report.a1")));
    }
    if crate::checks::access::ini_value(&format!("[x]\n{}", read("/etc/abrt/abrt.conf")), "x", "AutoreportingEnabled").is_some_and(|v| v.eq_ignore_ascii_case("yes")) {
        items.push((tr!("priv.linux.abrt"), tr!("priv.linux.abrt.a1")));
    }
    if let Some(cfg) = dirs::config_dir() {
        let kde = std::fs::read_to_string(cfg.join("PlasmaUserFeedback")).unwrap_or_default();
        if crate::checks::access::ini_value(&kde, "Global", "FeedbackLevel").and_then(|v| v.parse::<u32>().ok()).is_some_and(|l| l > 0) {
            items.push((tr!("priv.linux.kde"), tr!("priv.linux.kde.a1")));
        }
    }
    if run("gsettings", &["get", "org.gnome.system.location", "enabled"]).is_some_and(|s| s.trim() == "true") {
        items.push((tr!("priv.linux.location"), tr!("priv.linux.location.a1")));
    }
    items_finding("priv.telemetry.title", "priv.telemetry.ok", items)
}

#[cfg(target_os = "linux")]
fn bluetooth_linux() -> Option<Finding> {
    let show = run("bluetoothctl", &["--timeout", "2", "show"])?;
    let (powered, discoverable) = parse_bluetooth(&show)?;
    if discoverable {
        return Some(f(Severity::Warning, tr!("priv.bt.visible.title")).detail(tr!("priv.bt.visible.detail")).advice(tr!("priv.bt.visible.a1")));
    }
    if !powered {
        return Some(f(Severity::Ok, tr!("priv.bt.off")));
    }
    let paired = run("bluetoothctl", &["--timeout", "2", "devices", "Paired"])
        .or_else(|| run("bluetoothctl", &["--timeout", "2", "paired-devices"]))
        .map(|s| s.lines().filter(|l| l.starts_with("Device ")).count())
        .unwrap_or(1);
    Some(if paired == 0 {
        f(Severity::Info, tr!("priv.bt.unused.title")).detail(tr!("priv.bt.unused.detail")).advice(tr!("priv.bt.unused.a1"))
    } else {
        f(Severity::Ok, tr!("priv.bt.ok"))
    })
}

#[cfg(target_os = "linux")]
fn flatpak_permissions() -> Option<Finding> {
    let apps = crate::checks::browser::flatpak_apps();
    if apps.is_empty() {
        return None;
    }
    let mut wide = Vec::new();
    for id in apps {
        let Some(perms) = run("flatpak", &["info", "--show-permissions", id]) else { continue };
        let w = flatpak_wide_access(&perms);
        if !w.is_empty() {
            wide.push(format!("• {id} — {}", w.join(", ")));
        }
    }
    Some(if wide.is_empty() {
        f(Severity::Ok, tr!("priv.flatpak.ok", n = apps.len()))
    } else {
        f(Severity::Info, tr!(crate::i18n::plural("priv.flatpak.title", wide.len()), n = wide.len()))
            .detail(format!("{}\n\n{}", wide.join("\n"), tr!("priv.flatpak.detail")))
            .advice(tr!("priv.flatpak.a1"))
            .advice(tr!("priv.flatpak.a2"))
    })
}

#[cfg(target_os = "linux")]
fn platform() -> Vec<Finding> {
    let (bt, flat) = std::thread::scope(|s| {
        let bt = s.spawn(bluetooth_linux);
        let flat = s.spawn(flatpak_permissions);
        (bt.join().ok().flatten(), flat.join().ok().flatten())
    });
    let mut out = vec![telemetry_linux()];
    out.extend(bt);
    out.extend(flat);
    out
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn platform() -> Vec<Finding> {
    use crate::checks::system::windows;
    [windows::privacy(), windows::camera_mic()].into_iter().flatten().collect()
}

// ---------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn platform() -> Vec<Finding> {
    let read = |domain: &str, key: &str| run("defaults", &["read", domain, key]).map(|s| s.trim().to_string()).filter(|s| !s.contains("does not exist"));
    let mut items = Vec::new();
    if read("/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist", "AutoSubmit").as_deref() == Some("1") {
        items.push((tr!("priv.mac.analytics"), tr!("priv.mac.analytics.a1")));
    }
    if read("com.apple.AdLib", "allowApplePersonalizedAdvertising").as_deref() == Some("1") {
        items.push((tr!("priv.mac.ads"), tr!("priv.mac.ads.a1")));
    }
    if read("com.apple.assistant.support", "Siri Data Sharing Opt-In Status").as_deref() == Some("1") {
        items.push((tr!("priv.mac.siri"), tr!("priv.mac.siri.a1")));
    }
    vec![items_finding("priv.telemetry.title", "priv.telemetry.ok", items)]
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform() -> Vec<Finding> {
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bluetooth() {
        assert_eq!(parse_bluetooth("Controller 00:11 (public)\n\tPowered: yes\n\tDiscoverable: no\n"), Some((true, false)));
        assert_eq!(parse_bluetooth("\tPowered: no\n\tDiscoverable: yes\n"), Some((false, true)));
        assert_eq!(parse_bluetooth("No default controller available\n"), None);
    }

    #[test]
    fn permessi_flatpak() {
        let p = "[Context]\nshared=network;ipc;\nfilesystems=xdg-download;home;host-etc:ro;\n";
        assert_eq!(flatpak_wide_access(p), vec!["home".to_string(), "host-etc:ro".to_string()]);
        assert!(flatpak_wide_access("[Context]\nfilesystems=xdg-pictures;xdg-music:ro;\n").is_empty());
        assert!(flatpak_wide_access("[Context]\nshared=ipc;\n").is_empty());
    }
}
