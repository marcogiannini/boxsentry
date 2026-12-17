//! Browser dirottati: motore di ricerca o pagina iniziale cambiati verso siti sconosciuti e
//! criteri ("policy") che impongono estensioni, ricerca o proxy. È il segno tipico degli
//! adware installati insieme ai finti programmi gratuiti: in Chrome e Edge compare la scritta
//! «Gestito dalla tua organizzazione» anche su un computer personale.

use serde_json::Value;

use crate::model::{Category, Finding, Severity};
use crate::tr;

/// Motori di ricerca conosciuti (dominio registrabile o sua prima parte, es. "google").
const KNOWN_ENGINES: &[&str] = &[
    "google", "bing.com", "duckduckgo.com", "ecosia.org", "startpage.com", "qwant.com", "brave.com", "yahoo.com", "yahoo.co.jp", "yandex", "baidu.com",
    "mojeek.com", "kagi.com", "perplexity.ai", "you.com", "naver.com", "seznam.cz", "wikipedia.org", "swisscows.com", "metager.org", "mullvad.net",
    "presearch.com", "ecosia.com", "chatgpt.com", "openai.com", "lilo.org", "searx.be", "aol.com", "msn.com",
];

/// Dominio registrabile di un indirizzo (anche con i segnaposto di Chrome come `{searchTerms}`).
fn domain_of(url: &str) -> Option<String> {
    let clean = url.replace("{searchTerms}", "x").replace("{inputEncoding}", "UTF-8");
    let u = reqwest::Url::parse(&clean).ok()?;
    let host = u.host_str()?.to_lowercase();
    Some(super::link::registrable(&host))
}

/// Il motore di ricerca impostato è uno di quelli conosciuti?
pub(crate) fn known_engine(url: &str) -> bool {
    let url = url.trim();
    // Motori predefiniti di Chrome: "{google:baseURL}search?q=…".
    if url.is_empty() || url.starts_with("{google:") {
        return true;
    }
    let Some(d) = domain_of(url) else { return true };
    KNOWN_ENGINES.iter().any(|k| d == *k || (!k.contains('.') && d.split('.').next() == Some(*k)))
}

/// Pagina iniziale che sembra un finto motore di ricerca (i classici dirottatori:
/// "search.qualcosa.com", "mysearch…", "…search.net" che non sono motori conosciuti).
pub(crate) fn suspicious_start_page(url: &str) -> bool {
    let low = url.to_lowercase();
    if !low.starts_with("http") || known_engine(&low) {
        return false;
    }
    let Ok(u) = reqwest::Url::parse(&low) else { return false };
    let host = u.host_str().unwrap_or("");
    host.contains("search") || host.contains("srch") || u.query().is_some_and(|q| q.contains("q={searchterms}"))
}

/// Motore di ricerca e pagine iniziali di un profilo Chromium (dal file Preferences).
pub(crate) fn chromium_profile(label: &str, prefs: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let engine = &prefs["default_search_provider_data"]["template_url_data"];
    if let Some(url) = engine["url"].as_str()
        && !known_engine(url)
    {
        let name = engine["short_name"].as_str().unwrap_or("?");
        out.push(search_finding(label, name, url));
    }
    let mut pages: Vec<String> = Vec::new();
    if prefs["homepage_is_newtabpage"].as_bool() == Some(false)
        && let Some(h) = prefs["homepage"].as_str()
    {
        pages.push(h.to_string());
    }
    if prefs["session"]["restore_on_startup"].as_i64() == Some(4) {
        pages.extend(prefs["session"]["startup_urls"].as_array().into_iter().flatten().filter_map(|u| u.as_str().map(String::from)));
    }
    if let Some(f) = pages_finding(label, &pages) {
        out.push(f);
    }
    out
}

/// Pagina iniziale di un profilo Firefox (da prefs.js e user.js).
pub(crate) fn firefox_profile(label: &str, homepage: Option<&str>) -> Option<Finding> {
    let pages: Vec<String> = homepage.map(|h| h.trim_matches('"').split('|').map(String::from).collect()).unwrap_or_default();
    pages_finding(label, &pages)
}

fn search_finding(label: &str, name: &str, url: &str) -> Finding {
    Finding::new(Category::Browser, Severity::Warning, tr!("hijack.search.title", label = label))
        .detail(tr!("hijack.search.detail", name = name, url = short(url)))
        .advice(tr!("hijack.search.a1"))
        .advice(tr!("hijack.a_cleaner"))
}

fn pages_finding(label: &str, pages: &[String]) -> Option<Finding> {
    let bad: Vec<&String> = pages.iter().filter(|p| suspicious_start_page(p)).collect();
    if bad.is_empty() {
        return None;
    }
    Some(
        Finding::new(Category::Browser, Severity::Warning, tr!("hijack.start.title", label = label))
            .detail(bad.iter().map(|p| format!("• {}", short(p))).collect::<Vec<_>>().join("\n"))
            .advice(tr!("hijack.start.a1"))
            .advice(tr!("hijack.a_cleaner")),
    )
}

fn short(s: &str) -> String {
    if s.chars().count() > 120 { format!("{}…", s.chars().take(120).collect::<String>()) } else { s.to_string() }
}

// ---------------------------------------------------------------------------
// Criteri (policy)
// ---------------------------------------------------------------------------

/// Criteri che cambiano cosa fa il browser alle spalle dell'utente.
const RISKY_POLICIES: &[&str] = &[
    // Chrome, Edge, Brave, Vivaldi
    "ExtensionInstallForcelist",
    "ExtensionSettings",
    "DefaultSearchProviderEnabled",
    "DefaultSearchProviderSearchURL",
    "DefaultSearchProviderName",
    "HomepageLocation",
    "RestoreOnStartupURLs",
    "NewTabPageLocation",
    "ProxyMode",
    "ProxyServer",
    "ProxyPacUrl",
    "ProxySettings",
    // Firefox
    "Extensions",
    "SearchEngines",
    "Homepage",
    "Proxy",
    "Certificates",
];

/// Criteri impostati per un browser e quelli a rischio.
pub(crate) fn classify_policies(names: &[String]) -> Vec<String> {
    let mut risky: Vec<String> = names.iter().filter(|n| RISKY_POLICIES.iter().any(|r| r.eq_ignore_ascii_case(n))).cloned().collect();
    risky.sort();
    risky.dedup();
    risky
}

/// Nomi dei criteri contenuti in un file JSON di criteri (Chromium: oggetto piatto;
/// Firefox: `{"policies": {...}}`).
pub(crate) fn policy_names_json(v: &Value) -> Vec<String> {
    let obj = v.get("policies").and_then(Value::as_object).or_else(|| v.as_object());
    obj.map(|o| o.keys().cloned().collect()).unwrap_or_default()
}

/// Browser con i criteri impostati: (nome, criteri).
fn policies() -> Vec<(&'static str, Vec<String>)> {
    let mut out: Vec<(&'static str, Vec<String>)> = Vec::new();
    #[cfg(windows)]
    {
        use crate::util::{reg_subkeys, reg_value_names};
        for (name, key) in [
            ("Google Chrome", r"SOFTWARE\Policies\Google\Chrome"),
            ("Microsoft Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
            ("Brave", r"SOFTWARE\Policies\BraveSoftware\Brave"),
            ("Vivaldi", r"SOFTWARE\Policies\Vivaldi"),
            ("Firefox", r"SOFTWARE\Policies\Mozilla\Firefox"),
        ] {
            let mut names = Vec::new();
            for hive in ["HKLM", "HKCU"] {
                let path = format!(r"{hive}:\{key}");
                names.extend(reg_value_names(&path));
                // Le liste (es. ExtensionInstallForcelist) sono sottochiavi.
                names.extend(reg_subkeys(&path));
            }
            names.sort();
            names.dedup();
            if !names.is_empty() {
                out.push((name, names));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let read_dir_json = |dir: &str| -> Vec<String> {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .filter_map(|t| serde_json::from_str::<Value>(&t).ok())
                .flat_map(|v| policy_names_json(&v))
                .collect()
        };
        let mut push = |name: &'static str, mut names: Vec<String>| {
            names.sort();
            names.dedup();
            if !names.is_empty() {
                out.push((name, names));
            }
        };
        #[cfg(target_os = "linux")]
        {
            push("Google Chrome", read_dir_json("/etc/opt/chrome/policies/managed"));
            let mut chromium = read_dir_json("/etc/chromium/policies/managed");
            chromium.extend(read_dir_json("/etc/chromium-browser/policies/managed"));
            push("Chromium", chromium);
            push("Microsoft Edge", read_dir_json("/etc/opt/edge/policies/managed"));
            push("Brave", read_dir_json("/etc/brave/policies/managed"));
            push("Vivaldi", read_dir_json("/etc/opt/vivaldi/policies/managed"));
            let mut ff = Vec::new();
            for f in [
                "/etc/firefox/policies/policies.json",
                "/usr/lib/firefox/distribution/policies.json",
                "/usr/lib64/firefox/distribution/policies.json",
                "/usr/lib/firefox-esr/distribution/policies.json",
                "/opt/firefox/distribution/policies.json",
            ] {
                if let Some(v) = std::fs::read_to_string(f).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                    ff.extend(policy_names_json(&v));
                }
            }
            push("Firefox", ff);
        }
        #[cfg(target_os = "macos")]
        {
            let plist_keys = |path: &str| -> Vec<String> {
                if !std::path::Path::new(path).exists() {
                    return vec![];
                }
                crate::util::run("plutil", &["-convert", "json", "-o", "-", path])
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .map(|v| policy_names_json(&v))
                    .unwrap_or_default()
            };
            push("Google Chrome", plist_keys("/Library/Managed Preferences/com.google.Chrome.plist"));
            push("Microsoft Edge", plist_keys("/Library/Managed Preferences/com.microsoft.Edge.plist"));
            push("Brave", plist_keys("/Library/Managed Preferences/com.brave.Browser.plist"));
            let mut ff = plist_keys("/Library/Managed Preferences/org.mozilla.firefox.plist");
            if let Some(v) = std::fs::read_to_string("/Applications/Firefox.app/Contents/Resources/distribution/policies.json")
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            {
                ff.extend(policy_names_json(&v));
            }
            push("Firefox", ff);
        }
        let _ = &mut push;
        let _ = read_dir_json;
    }
    out
}

/// Segnalazioni sui criteri dei browser.
pub fn policy_findings() -> Vec<Finding> {
    let mut out = Vec::new();
    for (browser, names) in policies() {
        let risky = classify_policies(&names);
        let firefox = browser == "Firefox";
        let where_ = if firefox { "about:policies" } else if browser == "Microsoft Edge" { "edge://policy" } else { "chrome://policy" };
        if !risky.is_empty() {
            out.push(
                Finding::new(Category::Browser, Severity::Warning, tr!("hijack.policy.title", browser = browser))
                    .detail(tr!("hijack.policy.detail", list = risky.join(", "), all = names.len()))
                    .advice(tr!("hijack.policy.a1", page = where_))
                    .advice(tr!(policy_where()))
                    .advice(tr!("hijack.a_cleaner")),
            );
        } else if !cfg!(target_os = "linux") {
            // Su Linux le distribuzioni impostano spesso criteri innocui (es. aggiornamenti
            // gestiti dal sistema): si segnalano solo quelli a rischio.
            out.push(
                Finding::new(Category::Browser, Severity::Info, tr!("hijack.managed.title", browser = browser))
                    .detail(tr!("hijack.managed.detail", list = names.iter().take(15).cloned().collect::<Vec<_>>().join(", "), n = names.len()))
                    .advice(tr!("hijack.policy.a1", page = where_)),
            );
        }
    }
    out
}

fn policy_where() -> &'static str {
    if cfg!(windows) {
        "hijack.policy.where.win"
    } else if cfg!(target_os = "macos") {
        "hijack.policy.where.mac"
    } else {
        "hijack.policy.where.linux"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn motori_e_pagine() {
        assert!(known_engine("{google:baseURL}search?q={searchTerms}"));
        assert!(known_engine("https://duckduckgo.com/?q={searchTerms}"));
        assert!(known_engine("https://www.google.it/search?q={searchTerms}"));
        assert!(known_engine("https://search.brave.com/search?q={searchTerms}"));
        assert!(!known_engine("https://search.yourtrustysearch.com/?q={searchTerms}"));
        assert!(suspicious_start_page("https://search.myway-finder.net/home"));
        assert!(!suspicious_start_page("https://www.marcosbox.com"));
        assert!(!suspicious_start_page("https://www.google.com"));
        assert!(!suspicious_start_page("chrome://newtab"));
    }

    #[test]
    fn profilo_chromium() {
        let prefs = json!({
            "default_search_provider_data": {"template_url_data": {"short_name": "Safe Search", "url": "https://search.safefinder.biz/?q={searchTerms}"}},
            "homepage_is_newtabpage": false,
            "homepage": "https://search.safefinder.biz/home",
            "session": {"restore_on_startup": 4, "startup_urls": ["https://www.repubblica.it"]}
        });
        let f = chromium_profile("Chrome – Default", &prefs);
        assert_eq!(f.len(), 2);
        assert!(f[1].detail.contains("safefinder") && !f[1].detail.contains("repubblica"));
        let ok = json!({"default_search_provider_data": {"template_url_data": {"url": "{google:baseURL}search?q={searchTerms}"}}});
        assert!(chromium_profile("x", &ok).is_empty());
        assert!(firefox_profile("ff", Some("\"https://search.hijack.example/start|https://www.marcosbox.com\"")).is_some());
        assert!(firefox_profile("ff", Some("about:home")).is_none());
    }

    #[test]
    fn criteri() {
        let chromium = json!({"ExtensionInstallForcelist": ["abc;https://x"], "BookmarkBarEnabled": true});
        let names = policy_names_json(&chromium);
        assert_eq!(classify_policies(&names), vec!["ExtensionInstallForcelist".to_string()]);
        let ff = json!({"policies": {"DisableAppUpdate": true}});
        assert!(classify_policies(&policy_names_json(&ff)).is_empty());
        let ff2 = json!({"policies": {"SearchEngines": {}, "Proxy": {}}});
        assert_eq!(classify_policies(&policy_names_json(&ff2)).len(), 2);
    }
}
