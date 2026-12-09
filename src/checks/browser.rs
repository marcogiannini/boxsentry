//! Analisi dei browser installati: versione, Navigazione sicura ed estensioni rischiose.
//! Legge solo file di configurazione: non accede mai a cookie, cronologia o password salvate.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::tr;
use crate::model::{Category, Finding, Severity};
use crate::util::{http, version_lt};

struct Chromium {
    name: &'static str,
    dir: PathBuf,
}

fn chromium_dirs() -> Vec<Chromium> {
    let mut v = Vec::new();
    let mut add = |name, dir: Option<PathBuf>| {
        if let Some(dir) = dir.filter(|d| d.is_dir()) {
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
        add("Brave", j(&cfg, "BraveSoftware/Brave-Browser"));
        add("Brave (Flatpak)", j(&home, ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"));
        add("Microsoft Edge", j(&cfg, "microsoft-edge"));
        add("Vivaldi", j(&cfg, "vivaldi"));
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

fn firefox_dirs() -> Vec<(&'static str, PathBuf)> {
    let mut v: Vec<(&'static str, Option<PathBuf>)> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let home = dirs::home_dir();
        let j = |p: &str| home.as_ref().map(|b| b.join(p));
        v.push(("Firefox", j(".mozilla/firefox")));
        v.push(("Firefox", j(".config/mozilla/firefox")));
        v.push(("Firefox (Snap)", j("snap/firefox/common/.mozilla/firefox")));
        v.push(("Firefox (Flatpak)", j(".var/app/org.mozilla.firefox/.mozilla/firefox")));
        v.push(("LibreWolf", j(".librewolf")));
    }
    #[cfg(target_os = "macos")]
    v.push(("Firefox", dirs::config_dir().map(|b| b.join("Firefox"))));
    #[cfg(windows)]
    v.push(("Firefox", dirs::config_dir().map(|b| b.join(r"Mozilla\Firefox"))));
    v.into_iter().filter_map(|(n, p)| p.filter(|p| p.join("profiles.ini").is_file()).map(|p| (n, p))).collect()
}

pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    let latest = LatestVersions::fetch();
    let chromiums = chromium_dirs();
    let firefoxes = firefox_dirs();
    for c in &chromiums {
        out.extend(scan_chromium(c, &latest));
    }
    for (name, dir) in &firefoxes {
        out.extend(scan_firefox(name, dir, &latest));
    }
    if chromiums.is_empty() && firefoxes.is_empty() {
        out.push(
            Finding::new(Category::Browser, Severity::Info, tr!("browser.none.title"))
                .detail(tr!("browser.none.detail")),
        );
    }
    out
}

/// Ultime versioni stabili, scaricate dai siti ufficiali.
#[derive(Default)]
struct LatestVersions {
    chrome: Option<String>,
    firefox: Option<String>,
    firefox_esr: Option<String>,
}

impl LatestVersions {
    fn fetch() -> Self {
        let client = http();
        let platform = if cfg!(windows) { "win64" } else if cfg!(target_os = "macos") { "mac" } else { "linux" };
        let chrome = client
            .get(format!(
                "https://versionhistory.googleapis.com/v1/chrome/platforms/{platform}/channels/stable/versions?pageSize=1"
            ))
            .send()
            .and_then(|r| r.json::<Value>())
            .ok()
            .and_then(|v| v["versions"][0]["version"].as_str().map(String::from));
        let ff = client
            .get("https://product-details.mozilla.org/1.0/firefox_versions.json")
            .send()
            .and_then(|r| r.json::<Value>())
            .ok();
        let get = |k: &str| ff.as_ref().and_then(|v| v[k].as_str().map(String::from));
        Self { chrome, firefox: get("LATEST_FIREFOX_VERSION"), firefox_esr: get("FIREFOX_ESR") }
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

fn scan_chromium(c: &Chromium, latest: &LatestVersions) -> Vec<Finding> {
    let mut out = Vec::new();
    let version = fs::read_to_string(c.dir.join("Last Version")).ok().map(|s| s.trim().to_string());

    // Versione
    if let (Some(v), Some(l)) = (&version, &latest.chrome) {
        let is_chrome = c.name.starts_with("Google Chrome");
        let behind = if is_chrome { version_lt(v, l) } else if c.name.starts_with("Microsoft Edge") || c.name.starts_with("Chromium") {
            // Edge e Chromium seguono la numerazione principale di Chrome.
            major(v) + 1 < major(l)
        } else {
            false
        };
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
        out.extend(chromium_extensions(&label, &profile));
    }
    out
}

/// Permessi che danno a un'estensione un controllo ampio sul browser.
const RISKY_PERMS: &[&str] = &["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "debugger", "proxy", "nativeMessaging", "webRequestBlocking", "management", "privacy"];

fn chromium_extensions(label: &str, profile: &Path) -> Vec<Finding> {
    let Ok(dir) = fs::read_dir(profile.join("Extensions")) else { return vec![] };
    let mut risky = Vec::new();
    let mut total = 0;
    for ext in dir.flatten() {
        // Ogni estensione ha una sottocartella per versione: prendiamo l'ultima.
        let Some(ver) = fs::read_dir(ext.path()).ok().and_then(|d| d.flatten().map(|e| e.path()).filter(|p| p.is_dir()).max()) else { continue };
        let Some(manifest) = read_json(&ver.join("manifest.json")) else { continue };
        total += 1;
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

fn firefox_profiles(base: &Path) -> Vec<PathBuf> {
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

fn scan_firefox(name: &str, base: &Path, latest: &LatestVersions) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut version_done = false;
    for profile in firefox_profiles(base) {
        let pname = profile.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let label = format!("{name} – {pname}");
        let compat = fs::read_to_string(profile.join("compatibility.ini")).unwrap_or_default();
        let Some(version) = compat
            .lines()
            .find_map(|l| l.strip_prefix("LastVersion="))
            .and_then(|v| v.split('_').next())
            .map(String::from)
        else {
            continue; // profilo mai usato
        };

        if !version_done && name != "LibreWolf" {
            version_done = true;
            // Un Firefox ESR va confrontato con l'ultima ESR.
            let is_esr = latest.firefox_esr.as_ref().is_some_and(|e| major(e) == major(&version));
            let target = if is_esr { &latest.firefox_esr } else { &latest.firefox };
            if let Some(l) = target {
                let l = l.trim_end_matches("esr");
                if version_lt(&version, l) {
                    out.push(outdated(name, &version, l));
                } else {
                    out.push(
                        Finding::new(Category::Browser, Severity::Ok, tr!("browser.uptodate", browser = name))
                            .detail(tr!("common.version", v = version)),
                    );
                }
            }
        }

        let prefs = fs::read_to_string(profile.join("prefs.js")).unwrap_or_default();
        let pref_false = |key: &str| prefs.contains(&format!("user_pref(\"{key}\", false);"));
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
        if !prefs.contains("user_pref(\"dom.security.https_only_mode\", true);") {
            out.push(
                Finding::new(
                    Category::Browser,
                    Severity::Info,
                    tr!("browser.ff.https.title", label = label),
                )
                .advice(tr!("browser.ff.https.a1")),
            );
        }
        out.extend(firefox_extensions(&label, &profile));
    }
    out
}

fn firefox_extensions(label: &str, profile: &Path) -> Vec<Finding> {
    let Some(v) = read_json(&profile.join("extensions.json")) else { return vec![] };
    let Some(addons) = v["addons"].as_array() else { return vec![] };
    let mut risky = Vec::new();
    let mut total = 0;
    for a in addons {
        if a["type"] != "extension" || a["location"] != "app-profile" {
            continue;
        }
        total += 1;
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
