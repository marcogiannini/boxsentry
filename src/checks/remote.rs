//! Programmi di controllo remoto (AnyDesk, TeamViewer, RustDesk, Supremo…).
//!
//! Sono utili e legittimi, ma sono anche lo strumento della truffa del «finto tecnico»: una
//! telefonata dalla «banca», da «Microsoft» o da un corriere convince a installarne uno, e da
//! lì il truffatore vede lo schermo e apre l'home banking. BoxSentry li segnala:
//! - aperti adesso: avviso, con cosa fare subito se qualcuno te l'ha fatto installare;
//! - solo installati: informazione, da disinstallare se non li usi.
//!
//! Vale su Windows, macOS e Linux.

#![cfg_attr(not(any(windows, target_os = "linux", target_os = "macos")), allow(dead_code))]

use crate::model::{Category, Finding, Severity};
use crate::tr;

/// Un programma di controllo remoto e dove trovarlo.
#[allow(dead_code)] // ogni sistema legge solo i suoi percorsi
pub struct Tool {
    pub name: &'static str,
    /// Nomi dei processi, in minuscolo e senza .exe.
    pub procs: &'static [&'static str],
    /// Cartelle su Windows, dentro Programmi, Programmi (x86) o AppData\Local (anche come inizio
    /// del nome: «ScreenConnect Client (1a2b…)»).
    pub win: &'static [&'static str],
    /// App su macOS, dentro /Applications.
    pub mac: &'static [&'static str],
    /// File o cartelle su Linux, e app Flatpak.
    pub linux: &'static [&'static str],
    pub flatpak: &'static [&'static str],
    /// Fa parte del sistema (Assistenza rapida di Windows): si segnala solo se è aperto.
    pub builtin: bool,
}

const fn tool(name: &'static str, procs: &'static [&'static str], win: &'static [&'static str], mac: &'static [&'static str], linux: &'static [&'static str], flatpak: &'static [&'static str]) -> Tool {
    Tool { name, procs, win, mac, linux, flatpak, builtin: false }
}

pub const TOOLS: &[Tool] = &[
    tool("AnyDesk", &["anydesk"], &["AnyDesk"], &["AnyDesk.app"], &["/usr/bin/anydesk", "/opt/anydesk"], &["com.anydesk.Anydesk"]),
    tool(
        "TeamViewer",
        &["teamviewer", "teamviewer_service", "teamviewerd", "teamviewerqs", "tv_w32", "tv_x64"],
        &["TeamViewer"],
        &["TeamViewer.app", "TeamViewerQS.app", "TeamViewer QuickSupport.app"],
        &["/opt/teamviewer", "/usr/bin/teamviewer"],
        &[],
    ),
    tool("RustDesk", &["rustdesk"], &["RustDesk"], &["RustDesk.app"], &["/usr/bin/rustdesk", "/usr/share/rustdesk"], &["com.rustdesk.RustDesk"]),
    tool("UltraViewer", &["ultraviewer", "ultraviewer_desktop", "ultraviewer_service"], &["UltraViewer"], &[], &[], &[]),
    tool("Supremo", &["supremo", "supremoservice", "supremohelper"], &["Supremo"], &["Supremo.app"], &[], &[]),
    tool(
        "ScreenConnect",
        &["screenconnect.clientservice", "screenconnect.windowsclient", "connectwisecontrol.client"],
        &["ScreenConnect Client"],
        &[],
        &["/opt/screenconnect"],
        &[],
    ),
    tool("LogMeIn", &["lmi_rescue", "logmein", "lmiguardiansvc"], &["LogMeIn", "LogMeIn Rescue Applet"], &["LogMeIn Client.app"], &[], &[]),
    tool("Splashtop", &["srservice", "srmanager", "strwinclt", "splashtop streamer"], &["Splashtop"], &["Splashtop Streamer.app", "Splashtop Business.app"], &[], &[]),
    tool("AweSun", &["awesun"], &["AweSun"], &["AweSun.app"], &["/usr/local/awesun"], &[]),
    tool("DWService", &["dwagent", "dwagsvc"], &["DWAgent"], &[], &["/usr/share/dwagent"], &[]),
    tool("Chrome Remote Desktop", &["remoting_host"], &[r"Google\Chrome Remote Desktop"], &[], &["/opt/google/chrome-remote-desktop"], &[]),
    Tool { name: "Assistenza rapida (Quick Assist)", procs: &["quickassist"], win: &[], mac: &[], linux: &[], flatpak: &[], builtin: true },
];

/// Un processo corrisponde a un nome? Su Linux i nomi dei processi sono tagliati a 15
/// caratteri.
fn proc_matches(proc_name: &str, key: &str) -> bool {
    let p = proc_name.trim().to_lowercase();
    let p = p.strip_suffix(".exe").unwrap_or(&p);
    p == key || (p.chars().count() == 15 && key.starts_with(p))
}

/// (programma, aperto adesso, installato) per ogni programma trovato.
pub fn detect<'a>(procs: &[String], installed: impl Fn(&Tool) -> bool) -> Vec<(&'a str, bool, bool)> {
    TOOLS
        .iter()
        .filter_map(|t| {
            let running = procs.iter().any(|p| t.procs.iter().any(|k| proc_matches(p, k)));
            let inst = !t.builtin && installed(t);
            (running || inst).then_some((t.name, running, inst))
        })
        .collect()
}

pub fn verdict(hits: &[(&str, bool, bool)]) -> Finding {
    let f = |sev, title| Finding::new(Category::Access, sev, title);
    let running: Vec<&str> = hits.iter().filter(|h| h.1).map(|h| h.0).collect();
    if !running.is_empty() {
        let installed: Vec<&str> = hits.iter().filter(|h| !h.1).map(|h| h.0).collect();
        let mut detail = tr!("remote.running.detail");
        if !installed.is_empty() {
            detail.push_str("\n\n");
            detail.push_str(&tr!("remote.also_installed", list = installed.join(", ")));
        }
        return f(Severity::Warning, tr!("remote.running.title", list = running.join(", ")))
            .detail(detail)
            .advice(tr!("remote.a_scam"))
            .advice(tr!("remote.a_trusted"))
            .advice(tr!("remote.a_uninstall"));
    }
    if hits.is_empty() {
        return f(Severity::Ok, tr!("remote.ok"));
    }
    let names: Vec<&str> = hits.iter().map(|h| h.0).collect();
    f(Severity::Info, tr!(crate::i18n::plural("remote.installed.title", names.len()), n = names.len(), list = names.join(", ")))
        .detail(tr!("remote.installed.detail"))
        .advice(tr!("remote.a_uninstall"))
        .advice(tr!("remote.a_scam"))
}

pub fn scan() -> Vec<Finding> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let procs = processes();
        let hits = detect(&procs, installed);
        vec![verdict(&hits)]
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    vec![]
}

#[cfg(windows)]
fn processes() -> Vec<String> {
    crate::util::powershell("Get-Process | Select-Object -ExpandProperty ProcessName").map(|s| s.lines().map(|l| l.trim().to_string()).collect()).unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn processes() -> Vec<String> {
    std::fs::read_dir("/proc")
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
                .filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok())
                .map(|s| s.trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn processes() -> Vec<String> {
    crate::util::run("ps", &["-axco", "comm="]).map(|s| s.lines().map(|l| l.trim().to_string()).collect()).unwrap_or_default()
}

#[cfg(windows)]
fn installed(t: &Tool) -> bool {
    use std::path::PathBuf;
    let mut bases: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(std::env::var_os).map(PathBuf::from).collect();
    if let Some(local) = dirs::data_local_dir() {
        bases.push(local.join("Programs"));
        bases.push(local);
    }
    t.win.iter().any(|w| {
        bases.iter().any(|b| {
            if w.contains('\\') {
                return b.join(w).is_dir();
            }
            let w = w.to_lowercase();
            std::fs::read_dir(b).is_ok_and(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().to_lowercase().starts_with(&w) && e.path().is_dir()))
        })
    })
}

#[cfg(target_os = "macos")]
fn installed(t: &Tool) -> bool {
    let mut roots = vec![std::path::PathBuf::from("/Applications")];
    roots.extend(dirs::home_dir().map(|h| h.join("Applications")));
    t.mac.iter().any(|a| roots.iter().any(|r| r.join(a).exists()))
}

#[cfg(target_os = "linux")]
fn installed(t: &Tool) -> bool {
    let home = dirs::home_dir();
    t.linux.iter().any(|p| std::path::Path::new(p).exists())
        || t.flatpak.iter().any(|id| {
            std::path::Path::new("/var/lib/flatpak/app").join(id).is_dir() || home.as_ref().is_some_and(|h| h.join(".local/share/flatpak/app").join(id).is_dir())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn processi() {
        assert!(proc_matches("AnyDesk.exe", "anydesk"));
        assert!(proc_matches("TeamViewer_Service", "teamviewer_service"));
        // Linux taglia i nomi a 15 caratteri.
        assert!(proc_matches("screenconnect.c", "screenconnect.clientservice"));
        assert!(!proc_matches("anydesktop", "anydesk"));
        assert!(!proc_matches("supremo-fan", "supremo"));
    }

    #[test]
    fn rilevamento_e_verdetto() {
        let none = detect(&s(&["explorer", "chrome"]), |_| false);
        assert!(none.is_empty());
        assert_eq!(verdict(&none).severity, Severity::Ok);

        let inst = detect(&s(&["explorer"]), |t| t.name == "AnyDesk");
        assert_eq!(inst, vec![("AnyDesk", false, true)]);
        assert_eq!(verdict(&inst).severity, Severity::Info);

        let run = detect(&s(&["AnyDesk", "explorer"]), |t| t.name == "AnyDesk" || t.name == "TeamViewer");
        assert_eq!(verdict(&run).severity, Severity::Warning);
        assert!(verdict(&run).title.contains("AnyDesk"));

        // Assistenza rapida è di Windows: mai «installata», solo aperta.
        assert!(detect(&s(&[]), |_| true).iter().all(|h| !h.0.starts_with("Assistenza")));
        assert_eq!(detect(&s(&["QuickAssist"]), |_| false).len(), 1);
    }
}
