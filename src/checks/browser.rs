//! Analisi dei browser installati: versione, Navigazione sicura ed estensioni rischiose.
//! Legge solo file di configurazione: non accede mai a cookie, cronologia o password salvate.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::tr;
use crate::model::{Category, Finding, Severity};
use crate::util::{http, version_lt};

pub(crate) struct Chromium {
    pub name: &'static str,
    pub dir: PathBuf,
}

pub(crate) fn chromium_dirs() -> Vec<Chromium> {
    let mut v = Vec::new();
    let mut add = |name, dir: Option<PathBuf>| {
        // Disinstallando un browser la cartella del profilo di solito resta: si controlla
        // anche che il programma sia ancora presente.
        if let Some(dir) = dir.filter(|d| d.is_dir() && installed(name)) {
            v.push(Chromium { name, dir });
        }
    };
    #[cfg(target_os = "linux")]
    {
        let cfg = dirs::config_dir();
        let home = dirs::home_dir();
        let j = |base: &Option<PathBuf>, p: &str| base.as_ref().map(|b| b.join(p));
        add("Google Chrome", j(&cfg, "google-chrome"));
        add("Google Chrome (Flatpak)", j(&home, ".var/app/com.google.Chrome/config/google-chrome"));
        add("Chromium", j(&cfg, "chromium"));
        add("Chromium (Snap)", j(&home, "snap/chromium/common/chromium"));
        add("Chromium (Flatpak)", j(&home, ".var/app/org.chromium.Chromium/config/chromium"));
        add("Chromium (Flatpak)", j(&home, ".var/app/io.github.ungoogled_software.ungoogled_chromium/config/chromium"));
        add("Brave", j(&cfg, "BraveSoftware/Brave-Browser"));
        add("Brave (Flatpak)", j(&home, ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"));
        add("Microsoft Edge", j(&cfg, "microsoft-edge"));
        add("Microsoft Edge (Flatpak)", j(&home, ".var/app/com.microsoft.Edge/config/microsoft-edge"));
        add("Vivaldi", j(&cfg, "vivaldi"));
        add("Vivaldi (Flatpak)", j(&home, ".var/app/com.vivaldi.Vivaldi/config/vivaldi"));
    }
    #[cfg(target_os = "macos")]
    {
        let base = dirs::config_dir(); // ~/Library/Application Support
        let j = |p: &str| base.as_ref().map(|b| b.join(p));
        add("Google Chrome", j("Google/Chrome"));
        add("Chromium", j("Chromium"));
        add("Brave", j("BraveSoftware/Brave-Browser"));
        add("Microsoft Edge", j("Microsoft Edge"));
        add("Vivaldi", j("Vivaldi"));
    }
    #[cfg(windows)]
    {
        let base = dirs::data_local_dir(); // %LOCALAPPDATA%
        let j = |p: &str| base.as_ref().map(|b| b.join(p));
        add("Google Chrome", j(r"Google\Chrome\User Data"));
        add("Chromium", j(r"Chromium\User Data"));
        add("Brave", j(r"BraveSoftware\Brave-Browser\User Data"));
        add("Microsoft Edge", j(r"Microsoft\Edge\User Data"));
        add("Vivaldi", j(r"Vivaldi\User Data"));
    }
    v
}

pub(crate) fn firefox_dirs() -> Vec<(&'static str, PathBuf)> {
    let mut v: Vec<(&'static str, Option<PathBuf>)> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let home = dirs::home_dir();
        let j = |p: &str| home.as_ref().map(|b| b.join(p));
        // Firefox usa ~/.mozilla se esiste, altrimenti le cartelle XDG (~/.config/mozilla). Se ci
        // sono entrambe (una rimasta da prima) si tiene quella usata più di recente.
        v.push(("Firefox", j(".mozilla/firefox")));
        v.push(("Firefox", j(".config/mozilla/firefox")));
        v.push(("Firefox (Snap)", j("snap/firefox/common/.mozilla/firefox")));
        v.push(("Firefox (Flatpak)", j(".var/app/org.mozilla.firefox/.mozilla/firefox")));
        v.push(("Firefox (Flatpak)", j(".var/app/org.mozilla.firefox/config/mozilla/firefox")));
        v.push(("LibreWolf", j(".librewolf")));
        v.push(("LibreWolf", j(".config/librewolf/librewolf")));
        v.push(("LibreWolf (Flatpak)", j(".var/app/io.gitlab.librewolf-community/.librewolf")));
        v.push(("LibreWolf (Flatpak)", j(".var/app/io.gitlab.librewolf-community/config/librewolf/librewolf")));
    }
    #[cfg(target_os = "macos")]
    v.push(("Firefox", dirs::config_dir().map(|b| b.join("Firefox"))));
    #[cfg(windows)]
    v.push(("Firefox", dirs::config_dir().map(|b| b.join(r"Mozilla\Firefox"))));
    recent_per_name(v.into_iter().filter_map(|(n, p)| p.filter(|p| p.join("profiles.ini").is_file() && installed(n)).map(|p| (n, p))).collect())
}

/// Il programma è ancora installato? Si cerca l'eseguibile o l'app nei percorsi usati dagli
/// installer ufficiali, da Flatpak e da Snap. Serve a ignorare i profili rimasti dopo una
/// disinstallazione.
pub(crate) fn installed(name: &str) -> bool {
    let base = name.split(" (").next().unwrap_or(name);
    #[cfg(target_os = "linux")]
    {
        let home = dirs::home_dir();
        // App Flatpak: cartelle di installazione di sistema e dell'utente, più l'elenco di
        // "flatpak list" (copre anche installazioni in percorsi personalizzati, come su
        // Bazzite e le altre Fedora Atomic).
        let flatpak = |id: &str| {
            std::path::Path::new("/var/lib/flatpak/app").join(id).is_dir()
                || home.as_ref().is_some_and(|h| h.join(".local/share/flatpak/app").join(id).is_dir())
                || flatpak_apps().iter().any(|a| a == id)
        };
        let snap = |n: &str| std::path::Path::new("/snap").join(n).is_dir();
        let in_path = |bins: &[&str]| {
            let paths: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
            bins.iter().any(|b| paths.iter().any(|d| d.join(b).is_file()))
        };
        let files = |list: &[&str]| list.iter().any(|f| std::path::Path::new(f).exists());
        if name.contains("Flatpak") {
            if base == "Chromium" {
                return flatpak("org.chromium.Chromium") || flatpak("io.github.ungoogled_software.ungoogled_chromium");
            }
            let id = match base {
                "Google Chrome" => "com.google.Chrome",
                "Brave" => "com.brave.Browser",
                "Microsoft Edge" => "com.microsoft.Edge",
                "Vivaldi" => "com.vivaldi.Vivaldi",
                "Firefox" => "org.mozilla.firefox",
                "LibreWolf" => "io.gitlab.librewolf-community",
                "Thunderbird" => "org.mozilla.Thunderbird",
                _ => return true,
            };
            return flatpak(id);
        }
        if name.contains("Snap") {
            return snap(&base.to_lowercase());
        }
        match base {
            "Google Chrome" => in_path(&["google-chrome", "google-chrome-stable"]) || files(&["/opt/google/chrome/chrome"]),
            "Chromium" => in_path(&["chromium", "chromium-browser"]) || snap("chromium"),
            "Brave" => in_path(&["brave-browser", "brave"]) || files(&["/opt/brave.com/brave/brave"]),
            "Microsoft Edge" => in_path(&["microsoft-edge", "microsoft-edge-stable"]) || files(&["/opt/microsoft/msedge/msedge"]),
            "Vivaldi" => in_path(&["vivaldi", "vivaldi-stable"]) || files(&["/opt/vivaldi/vivaldi"]),
            "Firefox" => in_path(&["firefox", "firefox-esr"]) || files(&["/usr/lib/firefox/firefox", "/opt/firefox/firefox"]) || snap("firefox") || flatpak("org.mozilla.firefox"),
            "LibreWolf" => in_path(&["librewolf"]) || files(&["/usr/share/librewolf/librewolf"]) || flatpak("io.gitlab.librewolf-community"),
            "Thunderbird" => in_path(&["thunderbird"]) || files(&["/usr/lib/thunderbird/thunderbird"]) || snap("thunderbird") || flatpak("org.mozilla.Thunderbird"),
            _ => true,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let app = match base {
            "Google Chrome" => "Google Chrome.app",
            "Chromium" => "Chromium.app",
            "Brave" => "Brave Browser.app",
            "Microsoft Edge" => "Microsoft Edge.app",
            "Vivaldi" => "Vivaldi.app",
            "Firefox" => "Firefox.app",
            "LibreWolf" => "LibreWolf.app",
            "Thunderbird" => "Thunderbird.app",
            _ => return true,
        };
        let mut dirs = vec![PathBuf::from("/Applications")];
        dirs.extend(dirs::home_dir().map(|h| h.join("Applications")));
        dirs.iter().any(|d| d.join(app).is_dir())
    }
    #[cfg(windows)]
    {
        let (rel, exe) = match base {
            "Google Chrome" => (r"Google\Chrome\Application", "chrome.exe"),
            "Chromium" => (r"Chromium\Application", "chrome.exe"),
            "Brave" => (r"BraveSoftware\Brave-Browser\Application", "brave.exe"),
            "Microsoft Edge" => (r"Microsoft\Edge\Application", "msedge.exe"),
            "Vivaldi" => (r"Vivaldi\Application", "vivaldi.exe"),
            "Firefox" => ("Mozilla Firefox", "firefox.exe"),
            "LibreWolf" => ("LibreWolf", "librewolf.exe"),
            "Thunderbird" => ("Mozilla Thunderbird", "thunderbird.exe"),
            _ => return true,
        };
        let mut bases: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(std::env::var_os).map(PathBuf::from).collect();
        bases.extend(dirs::data_local_dir());
        if bases.iter().any(|b| b.join(rel).join(exe).is_file()) {
            return true;
        }
        // Versioni installate dal Microsoft Store: lasciano un collegamento in WindowsApps.
        dirs::data_local_dir().is_some_and(|d| d.join(r"Microsoft\WindowsApps").join(exe).exists())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = base;
        true
    }
}

/// Una sola cartella di profili per browser (la prima trovata).
/// Ultimo utilizzo di una cartella di profili Mozilla: la modifica più recente di prefs.js
/// (Firefox lo riscrive a ogni chiusura) tra i suoi profili.
fn last_used(dir: &Path) -> Option<std::time::SystemTime> {
    firefox_profiles(dir)
        .iter()
        .flat_map(|p| ["prefs.js", "compatibility.ini"].map(|f| p.join(f)))
        .filter_map(|f| fs::metadata(f).and_then(|m| m.modified()).ok())
        .max()
}

/// Per ogni browser una sola cartella: quella usata più di recente. A parità (o se non si
/// riesce a stabilirlo) vince la prima dell'elenco.
fn recent_per_name(v: Vec<(&'static str, PathBuf)>) -> Vec<(&'static str, PathBuf)> {
    let mut out: Vec<(&'static str, PathBuf, Option<std::time::SystemTime>)> = Vec::new();
    for (n, p) in v {
        let t = last_used(&p);
        match out.iter_mut().find(|(m, _, _)| *m == n) {
            Some(e) => {
                if t > e.2 {
                    *e = (n, p, t);
                }
            }
            None => out.push((n, p, t)),
        }
    }
    out.into_iter().map(|(n, p, _)| (n, p)).collect()
}

/// Valore di una preferenza Mozilla: vale l'ultima riga trovata (user.js viene dopo prefs.js).
fn pref_value<'a>(prefs: &'a str, key: &str) -> Option<&'a str> {
    let head = format!("user_pref(\"{key}\",");
    prefs.lines().rev().find_map(|l| l.trim().strip_prefix(head.as_str())).map(|v| v.trim().trim_end_matches(';').trim_end_matches(')').trim().trim_matches('"'))
}

/// Elenco delle app Flatpak installate (letto una volta sola).
#[cfg(target_os = "linux")]
pub(crate) fn flatpak_apps() -> &'static [String] {
    static APPS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    APPS.get_or_init(|| {
        crate::util::run("flatpak", &["list", "--app", "--columns=application"])
            .map(|s| s.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && l.contains('.') && !l.contains(' ')).collect())
            .unwrap_or_default()
    })
}

pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    let latest = LatestVersions::fetch();
    let chromiums = chromium_dirs();
    let firefoxes = firefox_dirs();
    // Elenco di tutte le estensioni, per segnalare quelle comparse di recente.
    let mut inventory = Vec::new();
    for c in &chromiums {
        out.extend(scan_chromium(c, &latest, &mut inventory));
    }
    for (name, dir) in &firefoxes {
        out.extend(scan_firefox(name, dir, &latest, &mut inventory));
    }
    if !chromiums.is_empty() || !firefoxes.is_empty() {
        out.extend(crate::inventory::finding("ext", &inventory, Category::Browser, Severity::Warning));
    }
    out.extend(super::hijack::policy_findings());
    let mails = thunderbird_dirs();
    for (name, dir) in &mails {
        out.extend(scan_thunderbird(name, dir, &latest));
    }
    if chromiums.is_empty() && firefoxes.is_empty() && mails.is_empty() {
        out.push(
            Finding::new(Category::Browser, Severity::Info, tr!("browser.none.title"))
                .detail(tr!("browser.none.detail")),
        );
    }
    out
}

/// Ultime versioni stabili, scaricate dai siti ufficiali.
///
/// Per Chrome non si usa la versione più alta del canale stabile: Google distribuisce le nuove
/// versioni a scaglioni (a volte allo 0,5% degli utenti) e "Cerca aggiornamenti" non le offre
/// a tutti. Si prende invece la versione **più bassa tra quelle distribuite in questo momento**:
/// se quella installata è più vecchia, l'aggiornamento è davvero disponibile per chiunque.
#[derive(Default)]
struct LatestVersions {
    chrome: Option<String>,
    edge: Option<String>,
    brave: Option<String>,
    vivaldi: Option<String>,
    firefox: Option<String>,
    firefox_esr: Option<String>,
    thunderbird: Option<String>,
    thunderbird_esr: Option<String>,
    /// Mozilla ha pubblicato una versione negli ultimi giorni: l'aggiornamento automatico
    /// la distribuisce a scaglioni, quindi per ora si segnala solo un ritardo vero.
    mozilla_fresh: bool,
}

/// Giorni di tolleranza per le nuove versioni di Edge, Firefox e Thunderbird, che arrivano
/// anch'esse in modo graduale.
const GRACE_DAYS: i64 = 3;
/// Giorni di attesa per le nuove versioni di Brave e Vivaldi.
const SETTLE_DAYS: i64 = 7;

impl LatestVersions {
    fn fetch() -> Self {
        let client = http();
        let get_json = |url: &str| client.get(url).send().and_then(|r| r.json::<Value>()).ok();

        let platform = if cfg!(windows) { "win64" } else if cfg!(target_os = "macos") { "mac" } else { "linux" };
        let chrome = get_json(&format!(
            "https://versionhistory.googleapis.com/v1/chrome/platforms/{platform}/channels/stable/versions/all/releases?filter=endtime=none"
        ))
        .and_then(|v| chrome_min_serving(&v));

        let edge = get_json("https://edgeupdates.microsoft.com/api/products").and_then(|v| edge_stable(&v));
        let brave = get_json("https://api.github.com/repos/brave/brave-browser/releases?per_page=100").and_then(|v| brave_stable(&v));
        let vivaldi = client
            .get("https://update.vivaldi.com/update/1.0/public/mac/appcast.xml")
            .send()
            .and_then(|r| r.text())
            .ok()
            .and_then(|x| vivaldi_stable(&x));

        let ff = get_json("https://product-details.mozilla.org/1.0/firefox_versions.json");
        let tb = get_json("https://product-details.mozilla.org/1.0/thunderbird_versions.json");
        let get = |j: &Option<Value>, k: &str| j.as_ref().and_then(|v| v[k].as_str().map(String::from));
        let mozilla_fresh = get(&ff, "LAST_RELEASE_DATE")
            .and_then(|d| chrono::NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok())
            .is_some_and(|d| chrono::Utc::now().date_naive() - d < chrono::Duration::days(GRACE_DAYS));
        Self {
            chrome,
            edge,
            brave,
            vivaldi,
            firefox: get(&ff, "LATEST_FIREFOX_VERSION"),
            firefox_esr: get(&ff, "FIREFOX_ESR"),
            thunderbird: get(&tb, "LATEST_THUNDERBIRD_VERSION"),
            thunderbird_esr: get(&tb, "THUNDERBIRD_ESR"),
            mozilla_fresh,
        }
    }
}

/// Versione più bassa tra quelle che Chrome sta distribuendo ora (frazione > 0).
fn chrome_min_serving(v: &Value) -> Option<String> {
    v["releases"]
        .as_array()?
        .iter()
        .filter(|r| r["fraction"].as_f64().unwrap_or(0.0) > 0.0)
        .filter_map(|r| r["version"].as_str())
        .min_by(|a, b| if version_lt(a, b) { std::cmp::Ordering::Less } else if version_lt(b, a) { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Equal })
        .map(String::from)
}

/// Ultima versione stabile di Edge per questo sistema, pubblicata da almeno qualche giorno.
fn edge_stable(v: &Value) -> Option<String> {
    let platform = if cfg!(windows) { "Windows" } else if cfg!(target_os = "macos") { "MacOS" } else { "Linux" };
    let arch = if cfg!(target_os = "macos") {
        "universal"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else {
        "x64"
    };
    let stable = v.as_array()?.iter().find(|p| p["Product"] == "Stable")?;
    let cutoff = chrono::Utc::now().naive_utc() - chrono::Duration::days(GRACE_DAYS);
    let mut best: Option<(&str, bool)> = None; // (versione, abbastanza vecchia)
    let mut best_old: Option<&str> = None;
    for r in stable["Releases"].as_array()? {
        if r["Platform"] != platform || r["Architecture"] != arch {
            continue;
        }
        let Some(ver) = r["ProductVersion"].as_str() else { continue };
        let old_enough = r["PublishedTime"]
            .as_str()
            .and_then(|t| chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S").ok())
            .is_some_and(|t| t <= cutoff);
        if best.is_none_or(|(b, _)| version_lt(b, ver)) {
            best = Some((ver, old_enough));
        }
        if old_enough && best_old.is_none_or(|b| version_lt(b, ver)) {
            best_old = Some(ver);
        }
    }
    // Preferisce l'ultima versione già distribuita da qualche giorno.
    best_old.or(best.map(|(v, _)| v)).map(String::from)
}

/// Sceglie la versione più recente già pubblicata da almeno `GRACE_DAYS` giorni; se non ce
/// n'è nessuna, la più recente in assoluto. `items` = (versione, data di pubblicazione).
fn newest_settled(items: impl Iterator<Item = (String, Option<chrono::NaiveDate>)>) -> Option<String> {
    // Brave e Vivaldi distribuiscono gli aggiornamenti a scaglioni senza dire a quanti utenti:
    // si aspetta una settimana prima di considerare "uscita" una nuova versione.
    let cutoff = chrono::Utc::now().date_naive() - chrono::Duration::days(SETTLE_DAYS);
    let mut best: Option<String> = None;
    let mut best_old: Option<String> = None;
    for (v, date) in items {
        if best.as_deref().is_none_or(|b| version_lt(b, &v)) {
            best = Some(v.clone());
        }
        if date.is_some_and(|d| d <= cutoff) && best_old.as_deref().is_none_or(|b| version_lt(b, &v)) {
            best_old = Some(v);
        }
    }
    best_old.or(best)
}

/// Ultima versione stabile di Brave: su GitHub le versioni stabili hanno il titolo
/// "Release v…", mentre Beta e Nightly hanno altri titoli.
fn brave_stable(v: &Value) -> Option<String> {
    newest_settled(v.as_array()?.iter().filter_map(|r| {
        if !r["name"].as_str()?.starts_with("Release ") {
            return None;
        }
        let ver = r["tag_name"].as_str()?.trim_start_matches('v').to_string();
        let date = r["published_at"].as_str().and_then(|d| chrono::NaiveDate::parse_from_str(d.get(..10)?, "%Y-%m-%d").ok());
        Some((ver, date))
    }))
}

/// Ultima versione stabile di Vivaldi dal canale di aggiornamento ufficiale (formato Sparkle).
fn vivaldi_stable(xml: &str) -> Option<String> {
    let tag = |item: &str, name: &str| -> Option<String> {
        let start = item.find(&format!("<{name}>"))? + name.len() + 2;
        let end = item[start..].find(&format!("</{name}>"))? + start;
        Some(item[start..end].trim().to_string())
    };
    newest_settled(xml.split("<item>").skip(1).filter_map(|item| {
        let ver = tag(item, "sparkle:version")?;
        let date = tag(item, "pubDate")
            .and_then(|d| chrono::DateTime::parse_from_rfc2822(&d).ok())
            .map(|d| d.date_naive());
        Some((ver, date))
    }))
}

/// Versione di Brave nel formato "1.101.63", a partire da "1.101.63", "1.101.63-1" o dalla
/// forma con il numero di Chromium davanti usata per cartelle e app ("159.1.101.63").
fn brave_version(v: &str) -> Option<String> {
    let v = v.trim().split(['-', ' ']).next().unwrap_or("");
    let parts: Vec<&str> = v.split('.').collect();
    match parts.as_slice() {
        [c, "1", rest @ ..] if c.parse::<u64>().is_ok_and(|n| n >= 100) && rest.len() == 2 => Some(format!("1.{}", rest.join("."))),
        ["1", _, _] => Some(v.to_string()),
        _ => None,
    }
}

/// Versione di Vivaldi ("8.3.4191.55"), anche da "8.3.4191.55-1" o "Vivaldi 8.3.4191.55 stable".
fn vivaldi_version(v: &str) -> Option<String> {
    let v = v.split_whitespace().find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let v = v.split('-').next()?;
    // Le versioni di Vivaldi hanno 4 numeri e il primo è piccolo (non è quello di Chromium).
    let parts: Vec<&str> = v.split('.').collect();
    (parts.len() == 4 && parts.iter().all(|p| p.parse::<u64>().is_ok()) && major(v) < 100).then(|| v.to_string())
}

/// Legge la versione di Brave o Vivaldi dal programma installato.
fn installed_version(name: &str) -> Option<String> {
    let brave = name.starts_with("Brave");
    let norm = |s: &str| if brave { brave_version(s) } else { vivaldi_version(s) };
    #[cfg(target_os = "linux")]
    {
        use crate::util::run;
        if name.contains("Flatpak") {
            let id = if brave { "com.brave.Browser" } else { "com.vivaldi.Vivaldi" };
            let info = run("flatpak", &["info", id])?;
            // Riga "Version: 1.101.63" (l'etichetta può essere tradotta: si prende il valore).
            return info.lines().filter_map(|l| l.split_once(':').map(|x| x.1)).find_map(norm);
        }
        let pkgs: &[&str] = if brave { &["brave-browser", "brave"] } else { &["vivaldi-stable", "vivaldi"] };
        for p in pkgs {
            for (cmd, args) in [("dpkg-query", vec!["-W", "-f", "${Version}", p]), ("rpm", vec!["-q", "--qf", "%{VERSION}", p]), ("pacman", vec!["-Q", p])] {
                if let Some(out) = run(cmd, &args) {
                    // pacman restituisce "nome versione".
                    if let Some(v) = out.split_whitespace().last().and_then(norm) {
                        return Some(v);
                    }
                }
            }
        }
        if brave {
            // Snap: "brave  1.101.63  ..."
            if let Some(v) = run("snap", &["list", "brave"]).and_then(|o| o.lines().nth(1).and_then(|l| l.split_whitespace().nth(1)).and_then(norm)) {
                return Some(v);
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let app = if brave { "/Applications/Brave Browser.app" } else { "/Applications/Vivaldi.app" };
        let plist = format!("{app}/Contents/Info.plist");
        ["CFBundleShortVersionString", "CFBundleVersion"]
            .iter()
            .find_map(|k| crate::util::run("plutil", &["-extract", *k, "raw", &plist]).and_then(|v| norm(&v)))
    }
    #[cfg(windows)]
    {
        // Nella cartella Application c'è una sottocartella col numero di versione installata.
        let rel = if brave { r"BraveSoftware\Brave-Browser\Application" } else { r"Vivaldi\Application" };
        let mut bases: Vec<PathBuf> = Vec::new();
        bases.extend(dirs::data_local_dir());
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(p) = std::env::var_os(var) {
                bases.push(PathBuf::from(p));
            }
        }
        bases
            .iter()
            .filter_map(|b| fs::read_dir(b.join(rel)).ok())
            .flat_map(|rd| rd.flatten().filter(|e| e.path().is_dir()).filter_map(|e| norm(&e.file_name().to_string_lossy())).collect::<Vec<_>>())
            .reduce(|a, b| if version_lt(&a, &b) { b } else { a })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = norm;
        None
    }
}

fn major(v: &str) -> u64 {
    v.split('.').next().and_then(|m| m.parse().ok()).unwrap_or(0)
}

fn outdated(browser: &str, installed: &str, latest: &str) -> Finding {
    Finding::new(
        Category::Browser,
        Severity::Critical,
        tr!("browser.outdated.title", browser = browser),
    )
    .detail(tr!("browser.outdated.detail", installed = installed, latest = latest))
    .advice(tr!("browser.outdated.a1"))
    .advice(tr!("browser.outdated.a2"))
}

fn read_json(p: &Path) -> Option<Value> {
    serde_json::from_str(&fs::read_to_string(p).ok()?).ok()
}

fn scan_chromium(c: &Chromium, latest: &LatestVersions, inventory: &mut Vec<String>) -> Vec<Finding> {
    let mut out = Vec::new();
    let version = fs::read_to_string(c.dir.join("Last Version")).ok().map(|s| s.trim().to_string());

    // Versione
    let reference = if c.name.starts_with("Google Chrome") {
        latest.chrome.as_ref().map(|l| (l, false))
    } else if c.name.starts_with("Microsoft Edge") {
        // Edge ha la sua numerazione: si confronta con l'ultima Edge stabile ufficiale.
        // Se il sito Microsoft non risponde, si ripiega sul numero principale di Chrome.
        latest.edge.as_ref().map(|l| (l, false)).or(latest.chrome.as_ref().map(|l| (l, true)))
    } else if c.name.starts_with("Chromium") {
        latest.chrome.as_ref().map(|l| (l, true))
    } else {
        None
    };
    // Brave e Vivaldi hanno una numerazione propria, e il file "Last Version" contiene il
    // numero di Chromium, non il loro. La versione si legge quindi dal programma installato
    // (pacchetto, cartella o app) e si confronta solo con il loro canale stabile ufficiale.
    // Se non si riesce a leggerla con certezza, la versione non viene controllata.
    let mut version = version;
    let reference = if c.name.starts_with("Brave") {
        version = installed_version(c.name);
        latest.brave.as_ref().map(|l| (l, false))
    } else if c.name.starts_with("Vivaldi") {
        version = installed_version(c.name);
        latest.vivaldi.as_ref().map(|l| (l, false))
    } else {
        reference
    };
    if let (Some(v), Some((l, major_only))) = (&version, reference) {
        // Con il solo numero principale si segnala solo un ritardo di almeno due versioni.
        let behind = if major_only { major(v) + 1 < major(l) } else { version_lt(v, l) };
        if behind {
            out.push(outdated(c.name, v, l));
        } else {
            out.push(
                Finding::new(Category::Browser, Severity::Ok, tr!("browser.uptodate", browser = c.name))
                    .detail(tr!("common.version", v = v)),
            );
        }
    }

    // Profili
    let Ok(entries) = fs::read_dir(&c.dir) else { return out };
    for e in entries.flatten() {
        let profile = e.path();
        let pname = e.file_name().to_string_lossy().to_string();
        if !(pname == "Default" || pname.starts_with("Profile ")) || !profile.join("Preferences").is_file() {
            continue;
        }
        let label = format!("{} – {}", c.name, pname);
        let prefs = read_json(&profile.join("Preferences")).unwrap_or(Value::Null);
        if prefs["safebrowsing"]["enabled"].as_bool() == Some(false) {
            out.push(
                Finding::new(
                    Category::Browser,
                    Severity::Warning,
                    tr!("browser.safebrowsing.title", label = label),
                )
                .detail(tr!("browser.safebrowsing.detail"))
                .advice(tr!("browser.safebrowsing.a1")),
            );
        }
        out.extend(chromium_extensions(&label, &profile, inventory));
        out.extend(super::hijack::chromium_profile(&label, &prefs));
        out.extend(chromium_tracking(c.name, &label, &c.dir, &profile, &prefs));
    }
    out
}

// ---------------------------------------------------------------------------
// Protezione dal tracciamento: cookie di terze parti, DNS cifrato, blocco della pubblicità
// ---------------------------------------------------------------------------

/// Estensioni open source che bloccano pubblicità e tracker (ID di Chrome Web Store / Edge).
const CHROMIUM_BLOCKERS: &[&str] = &[
    "cjpalhdlnbpafiamejdnhcphjbkeiagm", // uBlock Origin
    "ddkjiahejlhfcafbddmgiahcphecmpfh", // uBlock Origin Lite
    "odfafepnkmbhccpbejgmiehpchacaeak", // uBlock Origin (Edge)
    "pkehgijcmpdhfbdbbnkijodmdjhbjlgp", // Privacy Badger
    "bgnkhhnnamicmpeenaelnjfhikgbkllg", // AdGuard
    "mlomiejdfkolichcflejclcbmpeaniij", // Ghostery
];
const FIREFOX_BLOCKERS: &[&str] = &["uBlock0@raymondhill.net", "jid1-MnnxcxisBPnSXQ@jetpack", "adguardadblocker@adguard.com", "firefox@ghostery.com"];

/// Una sola scheda informativa per profilo, con le migliorie possibili.
fn tracking_finding(label: &str, items: Vec<(String, String)>) -> Option<Finding> {
    if items.is_empty() {
        return None;
    }
    let detail = items.iter().map(|(d, _)| format!("• {d}")).collect::<Vec<_>>().join("\n");
    let mut f = Finding::new(Category::Browser, Severity::Info, tr!("browser.track.title", label = label)).detail(detail);
    for (_, a) in items {
        f = f.advice(a);
    }
    Some(f)
}

fn chromium_tracking(browser: &str, label: &str, dir: &Path, profile: &Path, prefs: &Value) -> Option<Finding> {
    // Brave blocca già pubblicità, tracker e cookie di terze parti di serie.
    if browser.starts_with("Brave") {
        return None;
    }
    let mut items = Vec::new();
    let blocks_3p = prefs["profile"]["cookie_controls_mode"].as_u64() == Some(2) || prefs["profile"]["block_third_party_cookies"].as_bool() == Some(true);
    if !blocks_3p {
        items.push((tr!("browser.track.cookies"), tr!("browser.track.cookies.a_chromium")));
    }
    let local_state = read_json(&dir.join("Local State")).unwrap_or(Value::Null);
    if local_state["dns_over_https"]["mode"].as_str() == Some("off") {
        items.push((tr!("browser.track.doh"), tr!("browser.track.doh.a_chromium")));
    }
    // Invio di statistiche di utilizzo e rapporti sugli arresti anomali.
    if local_state["user_experience_metrics"]["reporting_enabled"].as_bool() == Some(true) {
        items.push((tr!("browser.track.telemetry"), tr!("browser.track.telemetry.a_chromium")));
    }
    // Vivaldi ha un blocco di tracker e pubblicità integrato.
    if !browser.starts_with("Vivaldi") {
        let has_blocker = CHROMIUM_BLOCKERS.iter().any(|id| profile.join("Extensions").join(id).is_dir());
        if !has_blocker {
            items.push((tr!("browser.track.blocker"), tr!("browser.track.blocker.a_chromium")));
        }
    }
    tracking_finding(label, items)
}

fn firefox_tracking(browser: &str, label: &str, profile: &Path, prefs: &str) -> Option<Finding> {
    let mut items = Vec::new();
    let trr = pref_value(prefs, "network.trr.mode").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    if !(trr == 2 || trr == 3) {
        items.push((tr!("browser.track.doh"), tr!("browser.track.doh.a_firefox")));
    }
    if !is_librewolf(browser) {
        let addons = read_json(&profile.join("extensions.json")).unwrap_or(Value::Null);
        let has_blocker = addons["addons"].as_array().is_some_and(|a| {
            a.iter().any(|x| x["active"].as_bool() == Some(true) && x["id"].as_str().is_some_and(|id| FIREFOX_BLOCKERS.contains(&id)))
        });
        if !has_blocker {
            items.push((tr!("browser.track.blocker"), tr!("browser.track.blocker.a_firefox")));
        }
        // Dati tecnici e di interazione inviati a Mozilla (attivi se non spenti a mano).
        if pref_value(prefs, "datareporting.healthreport.uploadEnabled") != Some("false") {
            items.push((tr!("browser.track.telemetry"), tr!("browser.track.telemetry.a_firefox")));
        }
    }
    tracking_finding(label, items)
}

/// Permessi che danno a un'estensione un controllo ampio sul browser.
const RISKY_PERMS: &[&str] = &["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "debugger", "proxy", "nativeMessaging", "webRequestBlocking", "management", "privacy"];

fn chromium_extensions(label: &str, profile: &Path, inventory: &mut Vec<String>) -> Vec<Finding> {
    let Ok(dir) = fs::read_dir(profile.join("Extensions")) else { return vec![] };
    let mut risky = Vec::new();
    let mut total = 0;
    for ext in dir.flatten() {
        // Ogni estensione ha una sottocartella per versione: prendiamo l'ultima.
        let Some(ver) = fs::read_dir(ext.path()).ok().and_then(|d| d.flatten().map(|e| e.path()).filter(|p| p.is_dir()).max()) else { continue };
        let Some(manifest) = read_json(&ver.join("manifest.json")) else { continue };
        total += 1;
        inventory.push(format!("{label}: {}", ext_name(&manifest, &ver)));
        let mut perms: Vec<String> = Vec::new();
        for key in ["permissions", "host_permissions", "optional_host_permissions"] {
            if let Some(arr) = manifest[key].as_array() {
                perms.extend(arr.iter().filter_map(|p| p.as_str().map(String::from)));
            }
        }
        if let Some(cs) = manifest["content_scripts"].as_array() {
            for s in cs {
                if let Some(m) = s["matches"].as_array() {
                    perms.extend(m.iter().filter_map(|p| p.as_str().map(String::from)));
                }
            }
        }
        let hits: Vec<&str> = RISKY_PERMS.iter().copied().filter(|r| perms.iter().any(|p| p == r)).collect();
        if !hits.is_empty() {
            risky.push(format!("• {} — {}", ext_name(&manifest, &ver), hits.join(", ")));
        }
    }
    if risky.is_empty() {
        return vec![];
    }
    vec![
        Finding::new(
            Category::Browser,
            Severity::Info,
            ext_title(label, risky.len(), total),
        )
        .detail(risky.join("\n"))
        .advice(tr!("browser.ext.chromium.a1"))
        .advice(tr!("browser.ext.chromium.a2"))
        .advice(tr!("browser.ext.chromium.a3")),
    ]
}

/// Nome leggibile dell'estensione, risolvendo i testi tradotti (`__MSG_nome__`).
fn ext_name(manifest: &Value, dir: &Path) -> String {
    let raw = manifest["name"].as_str().unwrap_or("?");
    let Some(key) = raw.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__")) else { return raw.to_string() };
    let lang = crate::i18n::current();
    let lang = lang.as_str();
    let default = manifest["default_locale"].as_str().unwrap_or("en");
    for loc in [lang, default, "en", "en_US"] {
        if let Some(msgs) = read_json(&dir.join("_locales").join(loc).join("messages.json")) {
            let found = msgs.as_object().and_then(|o| {
                o.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v["message"].as_str().map(String::from))
            });
            if let Some(n) = found {
                return n;
            }
        }
    }
    raw.to_string()
}

pub(crate) fn firefox_profiles(base: &Path) -> Vec<PathBuf> {
    let ini = fs::read_to_string(base.join("profiles.ini")).unwrap_or_default();
    let mut out = Vec::new();
    let mut relative = true;
    let mut path: Option<String> = None;
    let flush = |path: &mut Option<String>, relative: bool, out: &mut Vec<PathBuf>| {
        if let Some(p) = path.take() {
            let pb = if relative { base.join(&p) } else { PathBuf::from(&p) };
            if pb.is_dir() {
                out.push(pb);
            }
        }
    };
    for line in ini.lines().map(str::trim) {
        if line.starts_with('[') {
            flush(&mut path, relative, &mut out);
            relative = true;
        } else if let Some(v) = line.strip_prefix("Path=") {
            path = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("IsRelative=") {
            relative = v == "1";
        }
    }
    flush(&mut path, relative, &mut out);
    out.sort();
    out.dedup();
    out
}

/// Versione dall'ultimo avvio di ogni profilo: la più alta è quella del programma installato
/// (un profilo vecchio e non più usato conserva la versione con cui era stato aperto l'ultima
/// volta, quindi non va preso come riferimento).
fn newest_profile_version(base: &Path) -> Option<String> {
    firefox_profiles(base)
        .iter()
        .filter_map(|p| {
            fs::read_to_string(p.join("compatibility.ini"))
                .ok()?
                .lines()
                .find_map(|l| l.strip_prefix("LastVersion="))
                .and_then(|v| v.split('_').next())
                .map(String::from)
        })
        .reduce(|a, b| if version_lt(&a, &b) { b } else { a })
}

/// "Version=162.0" nella sezione [App] di application.ini.
pub(crate) fn application_ini_version(text: &str) -> Option<String> {
    let mut in_app = false;
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            in_app = l.eq_ignore_ascii_case("[App]");
        } else if in_app && let Some(v) = l.strip_prefix("Version=") {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// LibreWolf in qualunque forma: «LibreWolf», «LibreWolf (Flatpak)»…
fn is_librewolf(name: &str) -> bool {
    name.starts_with("LibreWolf")
}

/// Versione di un browser Mozilla da `flatpak info` (in qualunque lingua): la riga con un
/// numero di versione plausibile («Version: 146.0.1-1»). La revisione del pacchetto («-1»)
/// viene tolta.
fn flatpak_app_version(info: &str) -> Option<String> {
    info.lines().filter_map(|l| l.split_once(':').map(|x| x.1.trim())).find_map(|v| {
        let v = v.split_once('-').map_or(v, |(a, b)| if b.chars().all(|c| c.is_ascii_digit()) && !b.is_empty() { a } else { v });
        let plausible = v.split('.').next().is_some_and(|m| m.parse::<u32>().is_ok_and(|n| n >= 60))
            && v.contains('.')
            && v.chars().all(|c| c.is_ascii_digit() || c == '.' || c.is_ascii_alphabetic());
        plausible.then(|| v.to_string())
    })
}

/// Versione del programma installato (Firefox, LibreWolf o Thunderbird), letta da
/// application.ini o dal gestore dei pacchetti. `None` se non si trova.
fn mozilla_installed_version(name: &str) -> Option<String> {
    let base = name.split(" (").next().unwrap_or(name);
    let from_dir = |d: &Path| fs::read_to_string(d.join("application.ini")).ok().and_then(|t| application_ini_version(&t));
    #[cfg(target_os = "linux")]
    {
        use crate::util::run;
        if name.contains("Flatpak") {
            let id = match base {
                "Firefox" => "org.mozilla.firefox",
                "LibreWolf" => "io.gitlab.librewolf-community",
                "Thunderbird" => "org.mozilla.Thunderbird",
                _ => return None,
            };
            return flatpak_app_version(&run("flatpak", &["info", id])?);
        }
        if name.contains("Snap") {
            let snap = base.to_lowercase();
            return run("snap", &["list", &snap]).and_then(|o| o.lines().nth(1).and_then(|l| l.split_whitespace().nth(1)).map(String::from));
        }
        let bin = match base {
            "Firefox" => "firefox",
            "LibreWolf" => "librewolf",
            "Thunderbird" => "thunderbird",
            _ => return None,
        };
        let mut dirs: Vec<PathBuf> = Vec::new();
        // Il comando nel PATH di solito è un collegamento alla cartella del programma.
        if let Some(path) = std::env::var_os("PATH") {
            for d in std::env::split_paths(&path) {
                if let Ok(real) = fs::canonicalize(d.join(bin)) {
                    dirs.extend(real.parent().map(Path::to_path_buf));
                }
            }
        }
        for d in ["/usr/lib", "/usr/lib64", "/opt", "/usr/share", "/usr/local/lib"] {
            dirs.push(Path::new(d).join(bin));
            if bin == "firefox" {
                dirs.push(Path::new(d).join("firefox-esr"));
            }
        }
        dirs.iter().find_map(|d| from_dir(d))
    }
    #[cfg(target_os = "macos")]
    {
        let app = match base {
            "Firefox" => "Firefox.app",
            "LibreWolf" => "LibreWolf.app",
            "Thunderbird" => "Thunderbird.app",
            _ => return None,
        };
        let mut roots = vec![PathBuf::from("/Applications")];
        roots.extend(dirs::home_dir().map(|h| h.join("Applications")));
        roots.iter().find_map(|r| from_dir(&r.join(app).join("Contents/Resources")))
    }
    #[cfg(windows)]
    {
        let rel = match base {
            "Firefox" => "Mozilla Firefox",
            "LibreWolf" => "LibreWolf",
            "Thunderbird" => "Mozilla Thunderbird",
            _ => return None,
        };
        let mut bases: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(std::env::var_os).map(PathBuf::from).collect();
        bases.extend(dirs::data_local_dir());
        bases.iter().find_map(|b| from_dir(&b.join(rel)))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (base, from_dir);
        None
    }
}

fn scan_firefox(name: &str, base: &Path, latest: &LatestVersions, inventory: &mut Vec<String>) -> Vec<Finding> {
    let mut out = Vec::new();
    // Versione: prima quella del programma installato, poi la più recente tra i profili.
    if let Some(version) = mozilla_installed_version(name).or_else(|| newest_profile_version(base)) {
        // LibreWolf segue Firefox con qualche giorno di ritardo: si segnala solo un ritardo
        // di almeno due versioni principali rispetto a Firefox.
        let fresh = latest.mozilla_fresh || is_librewolf(name);
        out.extend(mozilla_version(name, &version, &latest.firefox, &latest.firefox_esr, fresh, false));
    }
    for profile in firefox_profiles(base) {
        let pname = profile.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let label = format!("{name} – {pname}");
        let compat = fs::read_to_string(profile.join("compatibility.ini")).unwrap_or_default();
        if !compat.lines().any(|l| l.starts_with("LastVersion=")) {
            continue; // profilo mai usato
        }

        // user.js (se c'è) ha la precedenza su prefs.js.
        let mut prefs = fs::read_to_string(profile.join("prefs.js")).unwrap_or_default();
        prefs.push('\n');
        prefs.push_str(&fs::read_to_string(profile.join("user.js")).unwrap_or_default());
        let pref_false = |key: &str| pref_value(&prefs, key) == Some("false");
        if pref_false("browser.safebrowsing.malware.enabled") || pref_false("browser.safebrowsing.phishing.enabled") {
            out.push(
                Finding::new(
                    Category::Browser,
                    Severity::Warning,
                    tr!("browser.ff.safebrowsing.title", label = label),
                )
                .advice(tr!("browser.ff.safebrowsing.a1")),
            );
        }
        if pref_value(&prefs, "dom.security.https_only_mode") != Some("true") {
            out.push(
                Finding::new(
                    Category::Browser,
                    Severity::Info,
                    tr!("browser.ff.https.title", label = label),
                )
                .advice(tr!("browser.ff.https.a1")),
            );
        }
        out.extend(firefox_extensions(&label, &profile, inventory));
        out.extend(super::hijack::firefox_profile(&label, pref_value(&prefs, "browser.startup.homepage")));
        out.extend(firefox_tracking(name, &label, &profile, &prefs));
    }
    out
}

/// Confronta la versione di un prodotto Mozilla (Firefox o Thunderbird) con l'ultima stabile,
/// o con l'ultima ESR se quella installata è una ESR. Beta, Nightly e simili non vengono mai
/// segnalate come "vecchie" rispetto alla stabile.
fn mozilla_version(name: &str, version: &str, release: &Option<String>, esr: &Option<String>, fresh: bool, mail: bool) -> Option<Finding> {
    let is_esr = esr.as_ref().is_some_and(|e| major(e) == major(version));
    let l = if is_esr { esr } else { release }.as_ref()?.trim_end_matches("esr");
    // Nei giorni subito dopo un rilascio si segnala solo chi è indietro di almeno due versioni.
    let behind = if fresh { major(version) + 1 < major(l) } else { version_lt(version, l) };
    Some(if behind {
        if mail {
            Finding::new(Category::Browser, Severity::Critical, tr!("browser.outdated.title", browser = name))
                .detail(tr!("browser.outdated.detail", installed = version, latest = l))
                .advice(tr!("browser.mail.outdated.a1"))
                .advice(tr!("browser.outdated.a2"))
        } else {
            outdated(name, version, l)
        }
    } else {
        Finding::new(Category::Browser, Severity::Ok, tr!("browser.uptodate", browser = name)).detail(tr!("common.version", v = version))
    })
}

/// Cartelle dei profili di Thunderbird.
pub(crate) fn thunderbird_dirs() -> Vec<(&'static str, PathBuf)> {
    let mut v: Vec<(&'static str, Option<PathBuf>)> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let home = dirs::home_dir();
        let j = |p: &str| home.as_ref().map(|b| b.join(p));
        v.push(("Thunderbird", j(".thunderbird")));
        v.push(("Thunderbird (Snap)", j("snap/thunderbird/common/.thunderbird")));
        v.push(("Thunderbird (Flatpak)", j(".var/app/org.mozilla.Thunderbird/config/thunderbird")));
        v.push(("Thunderbird (Flatpak)", j(".var/app/org.mozilla.Thunderbird/.thunderbird")));
    }
    #[cfg(target_os = "macos")]
    v.push(("Thunderbird", dirs::config_dir().map(|b| b.join("Thunderbird"))));
    #[cfg(windows)]
    v.push(("Thunderbird", dirs::config_dir().map(|b| b.join("Thunderbird"))));
    recent_per_name(v.into_iter().filter_map(|(n, p)| p.filter(|p| p.join("profiles.ini").is_file() && installed(n)).map(|p| (n, p))).collect())
}

/// Client di posta Thunderbird: solo il controllo della versione.
fn scan_thunderbird(name: &str, base: &Path, latest: &LatestVersions) -> Option<Finding> {
    // Prima la versione del programma installato, poi la più recente tra i profili usati.
    let version = mozilla_installed_version(name).or_else(|| newest_profile_version(base))?;
    mozilla_version(name, &version, &latest.thunderbird, &latest.thunderbird_esr, latest.mozilla_fresh, true)
}

fn firefox_extensions(label: &str, profile: &Path, inventory: &mut Vec<String>) -> Vec<Finding> {
    let Some(v) = read_json(&profile.join("extensions.json")) else { return vec![] };
    let Some(addons) = v["addons"].as_array() else { return vec![] };
    let mut risky = Vec::new();
    let mut total = 0;
    for a in addons {
        if a["type"] != "extension" || a["location"] != "app-profile" {
            continue;
        }
        total += 1;
        inventory.push(format!("{label}: {}", a["defaultLocale"]["name"].as_str().unwrap_or("?")));
        let mut perms: Vec<&str> = Vec::new();
        for key in ["permissions", "origins"] {
            if let Some(arr) = a["userPermissions"][key].as_array() {
                perms.extend(arr.iter().filter_map(Value::as_str));
            }
        }
        let hits: Vec<&str> = RISKY_PERMS.iter().copied().filter(|r| perms.contains(r)).collect();
        if !hits.is_empty() {
            let name = a["defaultLocale"]["name"].as_str().unwrap_or("?");
            risky.push(format!("• {name} — {}", hits.join(", ")));
        }
    }
    if risky.is_empty() {
        return vec![];
    }
    vec![
        Finding::new(
            Category::Browser,
            Severity::Info,
            ext_title(label, risky.len(), total),
        )
        .detail(risky.join("\n"))
        .advice(tr!("browser.ext.firefox.a1"))
        .advice(tr!("browser.ext.firefox.a2")),
    ]
}

fn ext_title(label: &str, n: usize, total: usize) -> String {
    if n == 1 { tr!("browser.ext.title_one", label = label, total = total) } else { tr!("browser.ext.title_many", label = label, n = n, total = total) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_ignora_le_versioni_in_prova() {
        // Dati reali del 9 dicembre 2026 (win64): la 160 era allo 0,5% degli utenti.
        let v: Value = serde_json::json!({"releases": [
            {"version": "158.0.8127.108", "fraction": 0.792},
            {"version": "158.0.8127.110", "fraction": 0.005},
            {"version": "159.0.8154.58", "fraction": 0.099},
            {"version": "160.0.8195.19", "fraction": 0.005},
            {"version": "159.0.8154.59", "fraction": 1.0},
            {"version": "158.0.8127.90", "fraction": 0.0}
        ]});
        assert_eq!(chrome_min_serving(&v).as_deref(), Some("158.0.8127.108"));
    }

    #[test]
    fn versione_firefox_installato_e_profili() {
        let ini = "[App]\nVendor=Mozilla\nName=Firefox\nVersion=162.0\nBuildID=20261201\n\n[Gecko]\nMinVersion=162.0\n";
        assert_eq!(application_ini_version(ini).as_deref(), Some("162.0"));
        assert_eq!(application_ini_version("[Gecko]\nVersion=1\n"), None);

        // Un profilo vecchio (157) e quello in uso (162): conta il più recente.
        let base = std::env::temp_dir().join("boxsentry-test-ffprofiles");
        let _ = fs::remove_dir_all(&base);
        for (dir, ver) in [("aaa.default", "157.0_20260601/20260601"), ("bbb.default-release", "162.0_20261201/20261201")] {
            fs::create_dir_all(base.join(dir)).unwrap();
            fs::write(base.join(dir).join("compatibility.ini"), format!("[Compatibility]\nLastVersion={ver}\n")).unwrap();
        }
        fs::write(base.join("profiles.ini"), "[Profile0]\nName=default\nIsRelative=1\nPath=aaa.default\n\n[Profile1]\nName=default-release\nIsRelative=1\nPath=bbb.default-release\n").unwrap();
        assert_eq!(newest_profile_version(&base).as_deref(), Some("162.0"));
    }

    #[test]
    fn un_profilo_per_browser() {
        let v = vec![("Firefox", PathBuf::from("/a")), ("Firefox", PathBuf::from("/b")), ("Firefox (Flatpak)", PathBuf::from("/c"))];
        let r = recent_per_name(v);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].1, PathBuf::from("/a"));
    }

    #[test]
    fn cartella_profili_usata_di_recente() {
        // Una cartella vecchia rimasta (XDG) e quella in uso (~/.mozilla): vince la seconda.
        let root = std::env::temp_dir().join("boxsentry-test-ffdirs");
        let _ = fs::remove_dir_all(&root);
        for d in ["vecchia", "in-uso"] {
            let p = root.join(d).join("xhzz6tw8.default-release");
            fs::create_dir_all(&p).unwrap();
            fs::write(root.join(d).join("profiles.ini"), "[Profile0]\nIsRelative=1\nPath=xhzz6tw8.default-release\n").unwrap();
            fs::write(p.join("prefs.js"), "").unwrap();
        }
        let old = fs::File::options().write(true).open(root.join("vecchia/xhzz6tw8.default-release/prefs.js")).unwrap();
        old.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(86400 * 90)).unwrap();
        let r = recent_per_name(vec![("Firefox", root.join("vecchia")), ("Firefox", root.join("in-uso"))]);
        assert_eq!(r, vec![("Firefox", root.join("in-uso"))]);
    }

    #[test]
    fn preferenze_firefox() {
        let prefs = "user_pref(\"network.trr.mode\", 5);\nuser_pref(\"dom.security.https_only_mode\", true);\nuser_pref(\"network.trr.mode\", 3);\n";
        assert_eq!(pref_value(prefs, "network.trr.mode"), Some("3"));
        assert_eq!(pref_value(prefs, "dom.security.https_only_mode"), Some("true"));
        assert_eq!(pref_value("user_pref(\"network.trr.uri\", \"https://x/\");", "network.trr.uri"), Some("https://x/"));
        assert_eq!(pref_value(prefs, "manca"), None);
    }

    #[test]
    fn brave_e_vivaldi_solo_stabili() {
        let gh = serde_json::json!([
            {"tag_name": "v1.103.23", "name": "Nightly v1.103.23 (Chromium 160)", "published_at": "2026-12-09T10:00:00Z"},
            {"tag_name": "v1.102.65", "name": "Beta v1.102.65 (Chromium 159)", "published_at": "2026-12-09T10:00:00Z"},
            {"tag_name": "v1.101.63", "name": "Release v1.101.63 (Chromium 159)", "published_at": "2020-12-08T10:00:00Z"},
            {"tag_name": "v1.100.50", "name": "Release v1.100.50 (Chromium 158)", "published_at": "2020-11-20T10:00:00Z"}
        ]);
        assert_eq!(brave_stable(&gh).as_deref(), Some("1.101.63"));
        assert_eq!(brave_version("159.1.101.63").as_deref(), Some("1.101.63"));
        assert_eq!(brave_version("1.101.63").as_deref(), Some("1.101.63"));
        assert_eq!(brave_version("159.0.8154.59"), None);
        assert_eq!(brave_version("1.101.63-1").as_deref(), Some("1.101.63"));
        assert_eq!(vivaldi_version("8.3.4191.55-1").as_deref(), Some("8.3.4191.55"));
        assert_eq!(vivaldi_version("Vivaldi 8.3.4191.55 stable").as_deref(), Some("8.3.4191.55"));
        // Il numero di Chromium nel file "Last Version" non va scambiato per quello di Vivaldi.
        assert_eq!(vivaldi_version("158.0.8127.108"), None);

        let xml = "<rss><channel><item><title>8.3.4191.55</title><pubDate>Wed, 09 Dec 2020 03:34:30 +0100</pubDate>\
<sparkle:version>8.3.4191.55</sparkle:version></item><item><pubDate>Mon, 30 Nov 2020 10:00:00 +0100</pubDate>\
<sparkle:version>8.3.4191.52</sparkle:version></item></channel></rss>";
        assert_eq!(vivaldi_stable(xml).as_deref(), Some("8.3.4191.55"));
    }

    #[test]
    fn mozilla_beta_e_rilascio_recente() {
        let rel = Some("162.0".to_string());
        let esr = Some("153.9.0esr".to_string());
        let ok = |f: Option<Finding>| f.unwrap().severity == Severity::Ok;
        assert!(ok(mozilla_version("Firefox", "163.0b2", &rel, &esr, false, false)));
        assert!(ok(mozilla_version("Firefox", "161.0.1", &rel, &esr, true, false)));
        assert!(!ok(mozilla_version("Firefox", "161.0.1", &rel, &esr, false, false)));
        assert!(!ok(mozilla_version("Firefox", "160.0", &rel, &esr, true, false)));
        assert!(ok(mozilla_version("Firefox", "153.9.0", &rel, &esr, false, false)));
        assert!(!ok(mozilla_version("Thunderbird", "153.8.0", &rel, &esr, false, true)));
    }

    #[test]
    fn librewolf_flatpak_come_librewolf() {
        assert!(is_librewolf("LibreWolf"));
        assert!(is_librewolf("LibreWolf (Flatpak)"));
        assert!(!is_librewolf("Firefox (Flatpak)"));
        // LibreWolf una versione indietro rispetto a Firefox non è segnalato.
        let latest = Some("147.0".to_string());
        let f = mozilla_version("LibreWolf (Flatpak)", "146.0.1", &latest, &None, is_librewolf("LibreWolf (Flatpak)"), false).unwrap();
        assert_eq!(f.severity, Severity::Ok);
        // Due versioni indietro sì.
        let f = mozilla_version("LibreWolf (Flatpak)", "145.0.2", &latest, &None, true, false).unwrap();
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn versione_da_flatpak_info() {
        let en = "LibreWolf - Web browser\n\n          ID: io.gitlab.librewolf-community\n         Ref: app/io.gitlab.librewolf-community/x86_64/stable\n        Arch: x86_64\n      Branch: stable\n     Version: 146.0.1-1\n     License: MPL-2.0\n      Origin: flathub\n  Collection: org.flathub.Stable\nInstallation: system\n   Installed: 312.4 MB\n     Runtime: org.freedesktop.Platform/x86_64/25.08\n         Sdk: org.freedesktop.Sdk/x86_64/25.08\n\n      Commit: 4f1e9a0c2b\n     Subject: Update to 146.0.1-1\n        Date: 2026-12-20 10:12:01 +0000\n";
        assert_eq!(flatpak_app_version(en).as_deref(), Some("146.0.1"));
        let it = "     Versione: 147.0\n      Licenza: MPL-2.0\n";
        assert_eq!(flatpak_app_version(it).as_deref(), Some("147.0"));
        assert_eq!(flatpak_app_version("   Version: 128.6.0esr\n").as_deref(), Some("128.6.0esr"));
        assert_eq!(flatpak_app_version("Arch: x86_64\nInstalled: 312.4 MB\n"), None);
    }

}
