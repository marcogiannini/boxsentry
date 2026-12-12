//! Accesso al computer e protezione dei dati: blocco dello schermo, accesso automatico,
//! account ospite, backup, password e chiavi salvate senza protezione.
//!
//! BoxSentry non legge né mostra mai le password trovate: controlla solo se un file ne
//! contiene una e indica dove si trova.

use std::path::{Path, PathBuf};

use crate::model::{Category, Finding, Severity};
use crate::tr;
#[allow(unused_imports)]
use crate::util::run;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Access, sev, title)
}

pub fn scan() -> Vec<Finding> {
    // Le password salvate nei browser e i backup richiedono più tempo: in parallelo.
    std::thread::scope(|s| {
        let creds = s.spawn(credential_checks);
        let backup = s.spawn(backup);
        let mut out = Vec::new();
        out.extend(screen_lock());
        out.extend(login());
        out.extend(backup.join().unwrap_or_default());
        out.extend(creds.join().unwrap_or_default());
        out
    })
}

// ---------------------------------------------------------------------------
// Blocco dello schermo
// ---------------------------------------------------------------------------

/// Valutazione comune: `enabled` = il blocco è attivo, `idle` = secondi di inattività prima
/// del blocco (0 = mai).
pub(crate) fn lock_verdict(enabled: Option<bool>, idle: Option<u64>, advice: &str) -> Option<Finding> {
    if enabled.is_none() && idle.is_none() {
        return None;
    }
    if enabled == Some(false) {
        return Some(f(Severity::Warning, tr!("lock.off.title")).detail(tr!("lock.off.detail")).advice(tr!(advice)));
    }
    match idle {
        Some(0) => Some(f(Severity::Warning, tr!("lock.never.title")).detail(tr!("lock.never.detail")).advice(tr!(advice))),
        Some(s) if s > 900 => Some(f(Severity::Info, tr!("lock.slow.title", min = s.div_ceil(60))).detail(tr!("lock.slow.detail")).advice(tr!(advice))),
        Some(s) => Some(f(Severity::Ok, tr!("lock.ok")).detail(tr!("lock.ok.detail", min = s.div_ceil(60).max(1)))),
        None => Some(f(Severity::Ok, tr!("lock.ok"))),
    }
}

/// Valore `chiave=valore` in una sezione `[sezione]` di un file INI (l'ultimo vince).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn ini_value(text: &str, section: &str, key: &str) -> Option<String> {
    let mut cur = String::new();
    let mut found = None;
    for l in text.lines().map(str::trim) {
        if l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(sec) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            cur = sec.trim().to_lowercase();
        } else if cur == section.to_lowercase()
            && let Some((k, v)) = l.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            found = Some(v.trim().to_string());
        }
    }
    found
}

/// KDE: blocco automatico (predefinito: sì) e minuti di attesa (predefinito: 5).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_kscreenlocker(text: &str) -> (bool, u64) {
    let autolock = ini_value(text, "Daemon", "Autolock").is_none_or(|v| !v.eq_ignore_ascii_case("false"));
    let timeout = ini_value(text, "Daemon", "Timeout").and_then(|v| v.parse().ok()).unwrap_or(5);
    (autolock, timeout)
}

#[cfg(target_os = "linux")]
fn screen_lock() -> Option<Finding> {
    let desk = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_lowercase();
    let gs = |schema: &str, key: &str| {
        run("gsettings", &["get", schema, key]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && !s.contains("No such") && !s.contains("No schema"))
    };
    let num = |s: String| s.split_whitespace().last().and_then(|x| x.parse::<u64>().ok());
    let (enabled, idle, advice) = if desk.contains("kde") {
        let text = dirs::config_dir().and_then(|c| std::fs::read_to_string(c.join("kscreenlockerrc")).ok()).unwrap_or_default();
        let (autolock, timeout) = parse_kscreenlocker(&text);
        (Some(autolock), Some(timeout * 60), "lock.a_kde")
    } else if desk.contains("cinnamon") {
        (gs("org.cinnamon.desktop.screensaver", "lock-enabled").map(|s| s == "true"), gs("org.cinnamon.desktop.session", "idle-delay").and_then(num), "lock.a_cinnamon")
    } else if desk.contains("mate") {
        (gs("org.mate.screensaver", "lock-enabled").map(|s| s == "true"), gs("org.mate.session", "idle-delay").and_then(num).map(|m| m * 60), "lock.a_mate")
    } else if desk.contains("xfce") || desk.contains("lxqt") || desk.contains("lxde") {
        return None; // impostazioni sparse in più programmi: non le indoviniamo
    } else {
        // GNOME e derivati (Ubuntu, Budgie, Pantheon, COSMIC su base GNOME…).
        (gs("org.gnome.desktop.screensaver", "lock-enabled").map(|s| s == "true"), gs("org.gnome.desktop.session", "idle-delay").and_then(num), "lock.a_gnome")
    };
    lock_verdict(enabled, idle, advice)
}

/// Secondi di attesa prima del blocco su Windows: salvaschermo protetto da password oppure
/// sospensione (al risveglio Windows chiede di accedere). 0 = mai.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_lock_seconds(ss_active: bool, ss_secure: bool, ss_timeout: u64, sleep_ac: u64) -> u64 {
    let ss = if ss_active && ss_secure && ss_timeout > 0 { ss_timeout } else { 0 };
    match (ss, sleep_ac) {
        (0, s) => s,
        (s, 0) => s,
        (a, b) => a.min(b),
    }
}

/// Minuti di sospensione con l'alimentatore collegato, dal piano di alimentazione attivo
/// (prima l'impostazione dell'utente, poi il valore predefinito del piano). 0 = mai.
#[cfg(windows)]
fn windows_sleep_seconds() -> Option<u64> {
    use crate::util::{reg_str, reg_u64};
    const SUB: &str = "238c9fa8-0aad-41ed-83f4-97be242c8f20"; // sospensione
    const SET: &str = "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"; // sospendi dopo
    let scheme = reg_str(r"HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes", "ActivePowerScheme")?;
    reg_u64(&format!(r"HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\{scheme}\{SUB}\{SET}"), "ACSettingIndex")
        .or_else(|| reg_u64(&format!(r"HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerSettings\{SUB}\{SET}\DefaultPowerSchemeValues\{scheme}"), "ACSettingIndex"))
}

#[cfg(windows)]
fn screen_lock() -> Option<Finding> {
    use crate::util::reg_str;
    let desk = r"HKCU:\Control Panel\Desktop";
    let active = reg_str(desk, "ScreenSaveActive").as_deref() == Some("1");
    let secure = reg_str(desk, "ScreenSaverIsSecure").as_deref() == Some("1");
    let timeout = reg_str(desk, "ScreenSaveTimeOut").and_then(|t| t.parse().ok()).unwrap_or(0);
    let sleep = windows_sleep_seconds();
    if sleep.is_none() && timeout == 0 {
        return None;
    }
    let secs = windows_lock_seconds(active, secure, timeout, sleep.unwrap_or(0));
    // Su Windows non si può sapere con certezza se al risveglio viene chiesta la password:
    // al massimo un'informazione, non un avviso.
    let mut finding = lock_verdict(Some(true), Some(secs), "lock.a_win")?;
    if finding.severity == Severity::Warning {
        finding.severity = Severity::Info;
    }
    Some(finding)
}

/// `sysadminctl -screenLock status` → (attivo, secondi di ritardo dopo lo spegnimento dello schermo).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_mac_screenlock(text: &str) -> Option<(bool, u64)> {
    let t = text.to_lowercase();
    if t.contains("screenlock is off") {
        return Some((false, 0));
    }
    if t.contains("immediate") {
        return Some((true, 0));
    }
    let after = t.split("delay is").nth(1)?;
    let n = after.split_whitespace().next()?.parse().ok()?;
    Some((true, n))
}

#[cfg(target_os = "macos")]
fn screen_lock() -> Option<Finding> {
    let lock = run("sysadminctl", &["-screenLock", "status"]).and_then(|s| parse_mac_screenlock(&s));
    let display = run("pmset", &["-g"]).and_then(|s| {
        s.lines().find_map(|l| l.trim().strip_prefix("displaysleep").and_then(|x| x.split_whitespace().next()).and_then(|x| x.parse::<u64>().ok()))
    });
    let enabled = lock.map(|l| l.0);
    let idle = display.map(|m| if m == 0 { 0 } else { m * 60 + lock.map(|l| l.1).unwrap_or(0) });
    lock_verdict(enabled, idle, "lock.a_mac")
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn screen_lock() -> Option<Finding> {
    None
}

// ---------------------------------------------------------------------------
// Accesso automatico e account ospite
// ---------------------------------------------------------------------------

/// Utente con accesso automatico secondo GDM, SDDM o LightDM (testi dei file di configurazione).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn linux_autologin(gdm: &str, sddm: &str, lightdm: &str) -> Option<String> {
    let on = |v: Option<String>| v.is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    if on(ini_value(gdm, "daemon", "AutomaticLoginEnable")) || on(ini_value(gdm, "daemon", "TimedLoginEnable")) {
        return Some(ini_value(gdm, "daemon", "AutomaticLogin").or_else(|| ini_value(gdm, "daemon", "TimedLogin")).unwrap_or_default());
    }
    if let Some(u) = ini_value(sddm, "Autologin", "User").filter(|u| !u.is_empty()) {
        return Some(u);
    }
    for sec in ["Seat:*", "SeatDefaults", "Seat:seat0"] {
        if let Some(u) = ini_value(lightdm, sec, "autologin-user").filter(|u| !u.is_empty()) {
            return Some(u);
        }
    }
    None
}

/// Account ospite di LightDM.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn lightdm_guest(lightdm: &str) -> bool {
    ["Seat:*", "SeatDefaults", "Seat:seat0"].iter().any(|s| {
        ini_value(lightdm, s, "allow-guest").or_else(|| ini_value(lightdm, s, "greeter-allow-guest")).is_some_and(|v| v.eq_ignore_ascii_case("true"))
    })
}

#[cfg(target_os = "linux")]
fn read_all(files: &[&str], dirs: &[&str]) -> String {
    let mut text = String::new();
    // I file nelle cartelle .d vengono letti dopo il file principale, in ordine alfabetico.
    for d in dirs {
        let mut v: Vec<PathBuf> = std::fs::read_dir(d).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        v.sort();
        for p in v {
            text.push_str(&std::fs::read_to_string(p).unwrap_or_default());
            text.push('\n');
        }
    }
    for f in files {
        text.push_str(&std::fs::read_to_string(f).unwrap_or_default());
        text.push('\n');
    }
    text
}

#[cfg(target_os = "linux")]
fn login() -> Vec<Finding> {
    let gdm = read_all(&["/etc/gdm3/custom.conf", "/etc/gdm/custom.conf", "/etc/gdm3/daemon.conf"], &[]);
    let sddm = read_all(&["/etc/sddm.conf"], &["/usr/lib/sddm/sddm.conf.d", "/etc/sddm.conf.d"]);
    let lightdm = read_all(&["/etc/lightdm/lightdm.conf"], &["/usr/share/lightdm/lightdm.conf.d", "/etc/lightdm/lightdm.conf.d"]);
    let mut out = Vec::new();
    if let Some(user) = linux_autologin(&gdm, &sddm, &lightdm) {
        let encrypted = run("lsblk", &["-r", "-o", "TYPE"]).is_some_and(|s| s.lines().any(|l| l.trim() == "crypt"));
        // Con il disco cifrato serve comunque la password del disco all'accensione.
        let sev = if encrypted { Severity::Info } else { Severity::Warning };
        out.push(
            f(sev, tr!("login.auto.title"))
                .detail(tr!(if encrypted { "login.auto.detail_crypt" } else { "login.auto.detail" }, user = user))
                .advice(tr!("login.auto.a_linux")),
        );
    }
    if lightdm_guest(&lightdm) {
        out.push(f(Severity::Info, tr!("login.guest.title")).detail(tr!("login.guest.detail")).advice(tr!("login.guest.a_lightdm")));
    }
    if out.is_empty() {
        out.push(f(Severity::Ok, tr!("login.ok")));
    }
    out
}

#[cfg(windows)]
fn login() -> Vec<Finding> {
    use crate::util::reg_str;
    let winlogon = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    if reg_str(winlogon, "AutoAdminLogon").as_deref() == Some("1") {
        let user = reg_str(winlogon, "DefaultUserName").unwrap_or_default();
        return vec![f(Severity::Warning, tr!("login.auto.title")).detail(tr!("login.auto.detail", user = user)).advice(tr!("login.auto.a_win"))];
    }
    vec![f(Severity::Ok, tr!("login.ok"))]
}

#[cfg(target_os = "macos")]
fn login() -> Vec<Finding> {
    let read = |key: &str| run("defaults", &["read", "/Library/Preferences/com.apple.loginwindow", key]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && !s.contains("does not exist"));
    let mut res = Vec::new();
    if let Some(user) = read("autoLoginUser") {
        res.push(f(Severity::Warning, tr!("login.auto.title")).detail(tr!("login.auto.detail", user = user)).advice(tr!("login.auto.a_mac")));
    }
    if read("GuestEnabled").as_deref() == Some("1") {
        res.push(f(Severity::Info, tr!("login.guest.title")).detail(tr!("login.guest.detail")).advice(tr!("login.guest.a_mac")));
    }
    if res.is_empty() {
        res.push(f(Severity::Ok, tr!("login.ok")));
    }
    res
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn login() -> Vec<Finding> {
    vec![]
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

/// Programma di backup trovato.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Backup {
    pub name: String,
    /// Data dell'ultimo backup, se si riesce a leggerla.
    pub last: Option<chrono::NaiveDate>,
    /// Copia solo i file di sistema (istantanee), non i documenti.
    pub system_only: bool,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]
fn backup_tool(name: &str, last: Option<chrono::NaiveDate>) -> Backup {
    Backup { name: name.to_string(), last, system_only: false }
}

/// Prima data "AAAA-MM-GG" presente in un testo.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(crate) fn first_date(text: &str) -> Option<chrono::NaiveDate> {
    let b = text.as_bytes();
    (0..b.len().saturating_sub(9)).find_map(|i| {
        let s = text.get(i..i + 10)?;
        let ok = s.chars().enumerate().all(|(j, c)| if j == 4 || j == 7 { c == '-' } else { c.is_ascii_digit() });
        if ok { chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok() } else { None }
    })
}

#[allow(dead_code)]
fn mtime_date(p: &Path) -> Option<chrono::NaiveDate> {
    let t = std::fs::metadata(p).and_then(|m| m.modified()).ok()?;
    Some(chrono::DateTime::<chrono::Local>::from(t).date_naive())
}

/// Data di modifica più recente tra i file di una cartella.
#[allow(dead_code)]
fn newest_in(dir: &Path) -> Option<chrono::NaiveDate> {
    std::fs::read_dir(dir).ok()?.flatten().filter_map(|e| mtime_date(&e.path())).max()
}

/// Valutazione comune dei backup trovati.
pub(crate) fn backup_verdict(found: &[Backup], today: chrono::NaiveDate, advice: &str) -> Finding {
    let full: Vec<&Backup> = found.iter().filter(|b| !b.system_only).collect();
    if full.is_empty() {
        if let Some(b) = found.first() {
            return f(Severity::Warning, tr!("backup.system_only.title"))
                .detail(tr!("backup.system_only.detail", tool = b.name))
                .advice(tr!(advice))
                .advice(tr!("backup.a_321"));
        }
        return f(Severity::Warning, tr!("backup.none.title")).detail(tr!("backup.none.detail")).advice(tr!(advice)).advice(tr!("backup.a_321"));
    }
    let names = full.iter().map(|b| b.name.clone()).collect::<Vec<_>>().join(", ");
    match full.iter().filter_map(|b| b.last).max() {
        Some(last) => {
            let days = (today - last).num_days().max(0);
            if days > 30 {
                f(Severity::Warning, tr!("backup.old.title", days = days))
                    .detail(tr!("backup.old.detail", tool = names, date = last.format("%d/%m/%Y")))
                    .advice(tr!("backup.old.a1"))
                    .advice(tr!("backup.a_321"))
            } else {
                f(Severity::Ok, tr!("backup.ok.title")).detail(tr!("backup.ok.detail", tool = names, date = last.format("%d/%m/%Y")))
            }
        }
        None => f(Severity::Ok, tr!("backup.found.title")).detail(tr!("backup.found.detail", tool = names)),
    }
}

/// Programmi di backup avviati da cron o da timer systemd (restic, borg…).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn scheduled_backup_tool(text: &str) -> Option<&'static str> {
    const TOOLS: &[&str] = &["restic", "borgmatic", "borg", "rsnapshot", "duplicity", "duplicati", "kopia", "rclone", "rdiff-backup", "rsync"];
    let t = text.to_lowercase();
    TOOLS.iter().copied().find(|tool| t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).any(|w| w == *tool))
}

#[cfg(target_os = "linux")]
fn found_backups() -> Vec<Backup> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut v = Vec::new();
    // Déjà Dup (pacchetto o Flatpak).
    let gs = |k: &str| run("gsettings", &["get", "org.gnome.DejaDup", k]).map(|s| s.trim().to_string()).filter(|s| !s.contains("No schema"));
    let flat = std::fs::read_to_string(home.join(".var/app/org.gnome.DejaDup/config/glib-2.0/settings/keyfile")).unwrap_or_default();
    let flat_last = ini_value(&flat, "org/gnome/deja-dup", "last-backup").or_else(|| ini_value(&flat, "org/gnome/deja-dup", "last-run"));
    let last = gs("last-backup").as_deref().and_then(first_date).or(flat_last.as_deref().and_then(first_date));
    let periodic = gs("periodic").as_deref() == Some("true") || ini_value(&flat, "org/gnome/deja-dup", "periodic").as_deref() == Some("true");
    if last.is_some() || periodic {
        v.push(backup_tool("Déjà Dup", last));
    }
    // Pika Backup, Vorta, Back In Time, Kup.
    for (name, dirs) in [
        ("Pika Backup", vec![".config/pika-backup", ".var/app/org.gnome.World.PikaBackup/config/pika-backup"]),
        ("Vorta", vec![".local/share/Vorta", ".var/app/com.borgbase.Vorta/data/Vorta"]),
        ("Back In Time", vec![".config/backintime"]),
    ] {
        if let Some(d) = dirs.iter().map(|d| home.join(d)).find(|d| d.is_dir()) {
            let last = if name == "Pika Backup" { mtime_date(&d.join("history.json")) } else { None };
            v.push(backup_tool(name, last));
        }
    }
    if std::fs::read_to_string(home.join(".config/kuprc")).is_ok_and(|t| t.contains("Plan")) {
        v.push(backup_tool("Kup", None));
    }
    // Programmi a riga di comando pianificati (crontab dell'utente o di sistema, timer systemd).
    let mut sched = run("crontab", &["-l"]).unwrap_or_default();
    for d in ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.weekly", "/etc/systemd/system"] {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            if e.path().is_file() && std::fs::metadata(e.path()).is_ok_and(|m| m.len() < 200_000) {
                sched.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
                sched.push('\n');
            }
        }
    }
    if let Some(cfg) = dirs::config_dir() {
        for e in std::fs::read_dir(cfg.join("systemd/user")).into_iter().flatten().flatten() {
            sched.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
        }
    }
    // rsync da solo non basta (si usa per mille cose): solo se il comando parla di backup.
    if let Some(tool) = scheduled_backup_tool(&sched).filter(|t| *t != "rsync" || sched.to_lowercase().contains("backup")) {
        v.push(backup_tool(&format!("{tool} ({})", tr!("backup.scheduled")), None));
    }
    // Istantanee del sistema: utili, ma non proteggono i documenti.
    for path in ["/etc/timeshift/timeshift.json", "/etc/timeshift.json"] {
        if let Ok(t) = std::fs::read_to_string(path)
            && (t.contains("\"true\"") || t.contains("true"))
        {
            v.push(Backup { name: "Timeshift".into(), last: None, system_only: true });
            break;
        }
    }
    if std::fs::read_dir("/etc/snapper/configs").is_ok_and(|mut d| d.next().is_some()) {
        v.push(Backup { name: "Snapper".into(), last: None, system_only: true });
    }
    v
}

#[cfg(windows)]
fn found_backups() -> Vec<Backup> {
    let mut v = Vec::new();
    // Cronologia file: il catalogo si aggiorna a ogni backup.
    if let Some(local) = dirs::data_local_dir() {
        let conf = local.join(r"Microsoft\Windows\FileHistory\Configuration");
        if conf.join("Config1.xml").is_file() {
            v.push(backup_tool(&tr!("backup.win.filehistory"), newest_in(&conf)));
        }
    }
    // Documenti o Desktop dentro OneDrive (copia nel cloud con cronologia delle versioni).
    let folders = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
    let in_onedrive = ["Personal", "Desktop"].iter().any(|n| crate::util::reg_str(folders, n).is_some_and(|v| v.to_lowercase().contains("onedrive")));
    if in_onedrive {
        v.push(backup_tool(&tr!("backup.win.onedrive"), None));
    }
    // Programmi di backup diffusi.
    let bases: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(std::env::var_os).map(PathBuf::from).collect();
    for (name, rel) in [
        ("Veeam Agent", r"Veeam\Endpoint Backup"),
        ("Macrium Reflect", r"Macrium\Reflect"),
        ("Acronis True Image", r"Acronis\TrueImageHome"),
        ("AOMEI Backupper", "AOMEI Backupper"),
        ("EaseUS Todo Backup", r"EaseUS\Todo Backup"),
        ("Duplicati", "Duplicati 2"),
        ("Cobian Reflector", "Cobian Reflector"),
        ("Backblaze", "Backblaze"),
    ] {
        if bases.iter().any(|b| b.join(rel).is_dir()) {
            v.push(backup_tool(name, None));
        }
    }
    v
}

/// Data nel nome di un backup di Time Machine ("…/2026-12-01-101010.backup").
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn time_machine_date(path: &str) -> Option<chrono::NaiveDate> {
    path.rsplit('/').find_map(first_date)
}

#[cfg(target_os = "macos")]
fn found_backups() -> Vec<Backup> {
    let mut v = Vec::new();
    let dest = run("tmutil", &["destinationinfo"]).unwrap_or_default();
    if dest.contains("Name") || dest.contains("ID") {
        let last = run("tmutil", &["latestbackup"]).and_then(|s| time_machine_date(s.trim()));
        v.push(backup_tool("Time Machine", last));
    }
    let home = dirs::home_dir().unwrap_or_default();
    for app in ["Carbon Copy Cloner", "SuperDuper!", "Arq", "Backblaze", "ChronoSync"] {
        let name = format!("{app}.app");
        if Path::new("/Applications").join(&name).exists() || home.join("Applications").join(&name).exists() {
            v.push(backup_tool(app, None));
        }
    }
    v
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn found_backups() -> Vec<Backup> {
    vec![]
}

fn backup() -> Vec<Finding> {
    let advice = if cfg!(windows) {
        "backup.a_win"
    } else if cfg!(target_os = "macos") {
        "backup.a_mac"
    } else {
        "backup.a_linux"
    };
    vec![backup_verdict(&found_backups(), chrono::Local::now().date_naive(), advice)]
}

// ---------------------------------------------------------------------------
// Password e token salvati in chiaro
// ---------------------------------------------------------------------------

/// Password in chiaro, chiavi SSH e password dei browser.
///
/// Su Windows questi controlli non vengono fatti (e il loro codice non viene nemmeno
/// compilato): leggere i file di credenziali dei programmi e i database delle password dei
/// browser è proprio ciò che fanno i malware che rubano dati, e gli antivirus (Bitdefender in
/// testa) mettono in quarantena qualsiasi programma che lo faccia, anche solo per controllarli.
#[cfg(not(windows))]
fn credential_checks() -> Vec<Finding> {
    let mut v = plaintext_credentials();
    v.extend(ssh_keys());
    v.extend(super::mozpass::scan());
    v
}

#[cfg(windows)]
fn credential_checks() -> Vec<Finding> {
    Vec::new()
}

#[cfg(not(windows))]
/// Il contenuto di un file noto contiene davvero una credenziale? (Il valore non viene mai
/// mostrato né conservato.)
pub(crate) fn has_credential(file: &str, text: &str) -> bool {
    let lower = text.to_lowercase();
    let assigned = |key: &str| {
        lower.lines().any(|l| {
            let l = l.trim();
            !l.starts_with('#')
                && !l.starts_with(';')
                && l.match_indices(key).any(|(i, _)| {
                    l[i + key.len()..].trim_start().strip_prefix(['=', ':']).is_some_and(|v| !v.trim().trim_matches(['"', '\'']).is_empty())
                })
        })
    };
    match file {
        ".git-credentials" => lower.lines().any(|l| l.contains("://") && l.contains('@') && l.split("://").nth(1).is_some_and(|r| r.split('@').next().is_some_and(|u| u.contains(':')))),
        ".netrc" | "_netrc" => lower.split_whitespace().any(|w| w == "password"),
        "credentials" => assigned("aws_secret_access_key"),
        "hosts.yml" => assigned("oauth_token"),
        "config.json" => {
            // Docker: le credenziali sono in "auths" → "auth" se non si usa un portachiavi.
            let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
            v["credsStore"].as_str().is_none_or(str::is_empty)
                && v["auths"].as_object().is_some_and(|m| m.values().any(|a| a["auth"].as_str().is_some_and(|s| !s.is_empty())))
        }
        ".pgpass" => lower.lines().any(|l| !l.trim().is_empty() && !l.starts_with('#') && l.matches(':').count() >= 4),
        ".my.cnf" | ".pypirc" => assigned("password"),
        ".npmrc" => assigned("_authtoken") || assigned("_password") || assigned("_auth"),
        ".s3cfg" => assigned("secret_key"),
        "sitemanager.xml" | "recentservers.xml" => lower.contains("<pass encoding=\"base64\">") || lower.contains("<pass>"),
        ".env" => ["password", "passwd", "secret", "token", "api_key", "apikey", "private_key"].iter().any(|k| assigned(k)),
        _ => false,
    }
}

#[cfg(not(windows))]
/// File in cui programmi diffusi salvano password o token in chiaro: (percorso relativo alla
/// cartella utente, nome per il controllo, consiglio).
fn credential_files() -> Vec<(PathBuf, &'static str, &'static str)> {
    let Some(home) = dirs::home_dir() else { return vec![] };
    let mut v: Vec<(PathBuf, &'static str, &'static str)> = vec![
        (home.join(".git-credentials"), ".git-credentials", "creds.a_git"),
        (home.join(".netrc"), ".netrc", "creds.a_generic"),
        (home.join("_netrc"), "_netrc", "creds.a_generic"),
        (home.join(".aws/credentials"), "credentials", "creds.a_aws"),
        (home.join(".config/gh/hosts.yml"), "hosts.yml", "creds.a_gh"),
        (home.join(".docker/config.json"), "config.json", "creds.a_docker"),
        (home.join(".pgpass"), ".pgpass", "creds.a_generic"),
        (home.join(".my.cnf"), ".my.cnf", "creds.a_generic"),
        (home.join(".npmrc"), ".npmrc", "creds.a_npm"),
        (home.join(".pypirc"), ".pypirc", "creds.a_pypi"),
        (home.join(".s3cfg"), ".s3cfg", "creds.a_generic"),
        (home.join(".env"), ".env", "creds.a_env"),
    ];
    if let Some(d) = dirs::desktop_dir() {
        v.push((d.join(".env"), ".env", "creds.a_env"));
    }
    // FileZilla salva le password dei server in Base64 (cioè leggibili da chiunque).
    let mut fz: Vec<PathBuf> = vec![home.join(".config/filezilla")];
    if let Some(c) = dirs::config_dir() {
        fz.push(c.join("FileZilla"));
        fz.push(c.join("filezilla"));
    }
    for d in fz {
        v.push((d.join("sitemanager.xml"), "sitemanager.xml", "creds.a_filezilla"));
        v.push((d.join("recentservers.xml"), "recentservers.xml", "creds.a_filezilla"));
    }
    v.sort();
    v.dedup();
    v
}

#[cfg(not(windows))]
fn plaintext_credentials() -> Vec<Finding> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut found: Vec<(String, &'static str)> = Vec::new();
    for (path, kind, advice) in credential_files() {
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if !meta.is_file() || meta.len() > 2_000_000 {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        if has_credential(kind, &text) {
            let shown = path.strip_prefix(&home).map(|p| format!("~/{}", p.display())).unwrap_or_else(|_| path.display().to_string());
            found.push((shown, advice));
        }
    }
    if found.is_empty() {
        return vec![f(Severity::Ok, tr!("creds.ok")).detail(tr!("creds.ok.detail"))];
    }
    let mut finding = f(Severity::Warning, tr!(crate::i18n::plural("creds.title", found.len()), n = found.len()))
        .detail(format!("{}\n\n{}", found.iter().map(|(p, _)| format!("• {p}")).collect::<Vec<_>>().join("\n"), tr!("creds.detail")));
    let mut advices: Vec<&str> = found.iter().map(|(_, a)| *a).collect();
    advices.sort();
    advices.dedup();
    for a in advices {
        finding = finding.advice(tr!(a));
    }
    vec![finding]
}

// ---------------------------------------------------------------------------
// Chiavi SSH senza passphrase
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
/// Decodifica Base64 (quanto basta per leggere l'intestazione di una chiave).
pub(crate) fn base64_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter_map(val) {
        acc = (acc << 6) | c as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

#[cfg(not(windows))]
/// `Some(true)` = chiave privata senza passphrase, `Some(false)` = protetta, `None` = non è una chiave.
pub(crate) fn ssh_key_unprotected(text: &str) -> Option<bool> {
    let first = text.lines().next()?.trim();
    if first == "-----BEGIN OPENSSH PRIVATE KEY-----" {
        let body: String = text.lines().skip(1).take_while(|l| !l.starts_with("-----END")).collect();
        let raw = base64_decode(&body);
        let magic = b"openssh-key-v1\0";
        if !raw.starts_with(magic) {
            return None;
        }
        let rest = &raw[magic.len()..];
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let cipher = rest.get(4..4 + len)?;
        return Some(cipher == b"none");
    }
    if first == "-----BEGIN ENCRYPTED PRIVATE KEY-----" {
        return Some(false);
    }
    if first.starts_with("-----BEGIN ") && first.ends_with("PRIVATE KEY-----") {
        return Some(!text.contains("ENCRYPTED"));
    }
    if first.starts_with("PuTTY-User-Key-File") {
        return text.lines().find_map(|l| l.strip_prefix("Encryption:")).map(|e| e.trim() == "none");
    }
    None
}

#[cfg(not(windows))]
fn ssh_keys() -> Vec<Finding> {
    let Some(dir) = dirs::home_dir().map(|h| h.join(".ssh")) else { return vec![] };
    let Ok(rd) = std::fs::read_dir(&dir) else { return vec![] };
    let mut open = Vec::new();
    let mut total = 0;
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if !p.is_file() || name.ends_with(".pub") || ["known_hosts", "known_hosts.old", "config", "authorized_keys"].contains(&name.as_str()) {
            continue;
        }
        if std::fs::metadata(&p).is_ok_and(|m| m.len() > 64_000) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        match ssh_key_unprotected(&text) {
            Some(true) => {
                total += 1;
                open.push(name);
            }
            Some(false) => total += 1,
            None => {}
        }
    }
    if total == 0 {
        return vec![];
    }
    if open.is_empty() {
        return vec![f(Severity::Ok, tr!(crate::i18n::plural("sshkey.ok", total), n = total))];
    }
    open.sort();
    vec![
        f(Severity::Warning, tr!(crate::i18n::plural("sshkey.title", open.len()), n = open.len()))
            .detail(format!("{}\n\n{}", open.iter().map(|n| format!("• ~/.ssh/{n}")).collect::<Vec<_>>().join("\n"), tr!("sshkey.detail")))
            .advice(tr!("sshkey.a1", file = open[0]))
            .advice(tr!("sshkey.a2")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_ini() {
        let t = "[daemon]\n# AutomaticLoginEnable=true\nAutomaticLoginEnable=True\nAutomaticLogin=marco\n[security]\n";
        assert_eq!(ini_value(t, "daemon", "automaticloginenable").as_deref(), Some("True"));
        assert_eq!(linux_autologin(t, "", "").as_deref(), Some("marco"));
        assert_eq!(linux_autologin("[daemon]\nAutomaticLoginEnable=false\n", "", ""), None);
        assert_eq!(linux_autologin("", "[Autologin]\nUser=anna\nSession=plasma\n", "").as_deref(), Some("anna"));
        assert_eq!(linux_autologin("", "[Autologin]\nUser=\n", ""), None);
        assert_eq!(linux_autologin("", "", "[Seat:*]\n#autologin-user=x\nautologin-user=luca\n").as_deref(), Some("luca"));
        assert!(lightdm_guest("[Seat:*]\nallow-guest=true\n"));
        assert!(!lightdm_guest("[Seat:*]\nallow-guest=false\n"));
        assert_eq!(parse_kscreenlocker(""), (true, 5));
        assert_eq!(parse_kscreenlocker("[Daemon]\nAutolock=false\nTimeout=15\n"), (false, 15));
    }

    #[test]
    fn blocco_schermo() {
        assert_eq!(lock_verdict(Some(false), Some(300), "lock.a_gnome").unwrap().severity, Severity::Warning);
        assert_eq!(lock_verdict(Some(true), Some(0), "lock.a_gnome").unwrap().severity, Severity::Warning);
        assert_eq!(lock_verdict(Some(true), Some(1800), "lock.a_gnome").unwrap().severity, Severity::Info);
        assert_eq!(lock_verdict(Some(true), Some(300), "lock.a_gnome").unwrap().severity, Severity::Ok);
        assert!(lock_verdict(None, None, "lock.a_gnome").is_none());
        assert_eq!(windows_lock_seconds(true, true, 600, 1800), 600);
        assert_eq!(windows_lock_seconds(true, false, 600, 0), 0);
        assert_eq!(windows_lock_seconds(false, false, 0, 900), 900);
        assert_eq!(parse_mac_screenlock("2026-12-12 sysadminctl[1:2] screenLock delay is immediate"), Some((true, 0)));
        assert_eq!(parse_mac_screenlock("screenLock delay is 300 seconds"), Some((true, 300)));
        assert_eq!(parse_mac_screenlock("screenLock is off"), Some((false, 0)));
    }

    #[test]
    fn backup() {
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 12).unwrap();
        let d = |s: &str| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok();
        assert_eq!(backup_verdict(&[], today, "backup.a_linux").severity, Severity::Warning);
        let snap = Backup { name: "Timeshift".into(), last: None, system_only: true };
        assert_eq!(backup_verdict(std::slice::from_ref(&snap), today, "backup.a_linux").severity, Severity::Warning);
        assert_eq!(backup_verdict(&[backup_tool("Déjà Dup", d("2026-12-10")), snap.clone()], today, "backup.a_linux").severity, Severity::Ok);
        assert_eq!(backup_verdict(&[backup_tool("Déjà Dup", d("2026-09-01"))], today, "backup.a_linux").severity, Severity::Warning);
        assert_eq!(backup_verdict(&[backup_tool("Vorta", None)], today, "backup.a_linux").severity, Severity::Ok);
        assert_eq!(first_date("'2026-12-01T10:00:00+01'"), d("2026-12-01"));
        assert_eq!(time_machine_date("/Volumes/TM/Backups.backupdb/Mac/2026-11-30-101010"), d("2026-11-30"));
        assert_eq!(scheduled_backup_tool("0 3 * * * /usr/bin/restic backup /home"), Some("restic"));
        assert_eq!(scheduled_backup_tool("ExecStart=/usr/bin/borgmatic --verbosity 1"), Some("borgmatic"));
        assert_eq!(scheduled_backup_tool("0 * * * * /usr/bin/updatedb"), None);
    }

#[cfg(not(windows))]
    #[test]
    fn credenziali_in_chiaro() {
        assert!(has_credential(".git-credentials", "https://marco:ghp_abc@github.com\n"));
        assert!(!has_credential(".git-credentials", "https://github.com\n"));
        assert!(has_credential("credentials", "[default]\naws_access_key_id = AKIA\naws_secret_access_key = abc\n"));
        assert!(has_credential("hosts.yml", "github.com:\n    oauth_token: gho_x\n    user: marco\n"));
        assert!(!has_credential("hosts.yml", "github.com:\n    user: marco\n    git_protocol: https\n"));
        assert!(has_credential("config.json", r#"{"auths":{"https://index.docker.io/v1/":{"auth":"bWFyY286eA=="}}}"#));
        assert!(!has_credential("config.json", r#"{"auths":{"https://index.docker.io/v1/":{}},"credsStore":"desktop"}"#));
        assert!(has_credential(".npmrc", "//registry.npmjs.org/:_authToken=npm_x\n"));
        assert!(!has_credential(".npmrc", "registry=https://registry.npmjs.org/\n"));
        assert!(has_credential(".env", "DB_HOST=x\nDB_PASSWORD=segreta\n"));
        assert!(!has_credential(".env", "DB_PASSWORD=\nDEBUG=1\n"));
        assert!(has_credential("sitemanager.xml", "<Server><Pass encoding=\"base64\">eA==</Pass></Server>"));
    }

#[cfg(not(windows))]
    #[test]
    fn chiavi_ssh() {
        // Chiave ed25519 di prova senza passphrase (generata solo per il test).
        let open = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n";
        assert_eq!(ssh_key_unprotected(open), Some(true));
        let enc = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABD\n-----END OPENSSH PRIVATE KEY-----\n";
        assert_eq!(ssh_key_unprotected(enc), Some(false));
        assert_eq!(ssh_key_unprotected("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"), Some(false));
        assert_eq!(ssh_key_unprotected("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"), Some(true));
        assert_eq!(ssh_key_unprotected("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n"), Some(true));
        assert_eq!(ssh_key_unprotected("Host *\n  ForwardAgent no\n"), None);
    }
}
