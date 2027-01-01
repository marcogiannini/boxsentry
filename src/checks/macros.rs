//! Macro di Office e LibreOffice.
//!
//! Le macro sono piccoli programmi dentro documenti e fogli di calcolo. Con l'impostazione
//! «attiva tutte le macro» basta aprire un allegato per eseguire il codice che contiene: è
//! ancora uno dei modi più comuni per infettare un computer. Si controlla:
//! - Microsoft Office su Windows (VBAWarnings nel registro, anche come criterio aziendale);
//! - Microsoft Office su Mac (VisualBasicMacroExecutionState);
//! - LibreOffice su tutti i sistemi (livello di sicurezza delle macro).

use crate::model::{Category, Finding, Severity};
use crate::tr;

/// Impostazione delle macro trovata per un programma.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroSetting {
    pub product: String,
    /// Le macro partono senza chiedere nulla.
    pub unsafe_all: bool,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // ogni sistema ne usa solo alcuni
pub enum Kind {
    OfficeWindows,
    OfficeMac,
    LibreOffice,
}

pub fn scan() -> Vec<Finding> {
    let mut found = office();
    found.extend(libreoffice());
    verdict(&found).into_iter().collect()
}

pub fn verdict(found: &[MacroSetting]) -> Option<Finding> {
    if found.is_empty() {
        return None;
    }
    let bad: Vec<&MacroSetting> = found.iter().filter(|m| m.unsafe_all).collect();
    if bad.is_empty() {
        let mut names: Vec<&str> = found.iter().map(|m| m.product.as_str()).collect();
        names.dedup();
        return Some(Finding::new(Category::System, Severity::Ok, tr!("macro.ok")).detail(names.join(", ")));
    }
    let mut names: Vec<&str> = bad.iter().map(|m| m.product.as_str()).collect();
    names.dedup();
    let mut f = Finding::new(Category::System, Severity::Warning, tr!("macro.title", list = names.join(", "))).detail(tr!("macro.detail"));
    let mut kinds: Vec<Kind> = bad.iter().map(|m| m.kind).collect();
    kinds.dedup();
    for k in kinds {
        f = f.advice(tr!(match k {
            Kind::OfficeWindows => "macro.a_office_win",
            Kind::OfficeMac => "macro.a_office_mac",
            Kind::LibreOffice => "macro.a_libre",
        }));
    }
    Some(f.advice(tr!("macro.a_attach")))
}

/// Office per Windows: VBAWarnings 1 = «Attiva tutte le macro». Il criterio aziendale, se
/// c'è, vale più dell'impostazione dell'utente.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn office_windows_setting(app: &str, user: Option<u64>, policy: Option<u64>) -> Option<MacroSetting> {
    let v = policy.or(user)?;
    Some(MacroSetting { product: format!("Microsoft {app}"), unsafe_all: v == 1, kind: Kind::OfficeWindows })
}

/// Office per Mac: «EnabledWithoutWarnings» = le macro partono senza chiedere.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn office_mac_setting(app: &str, value: Option<&str>) -> MacroSetting {
    MacroSetting { product: format!("Microsoft {app}"), unsafe_all: value.is_some_and(|v| v.trim() == "EnabledWithoutWarnings"), kind: Kind::OfficeMac }
}

/// LibreOffice: livello di sicurezza delle macro nel profilo (registrymodifications.xcu).
/// 0 = basso (parte tutto), 1 = medio (chiede), 2 = alto (predefinito), 3 = molto alto.
/// `None` se il livello non è mai stato cambiato.
pub fn libre_level(xcu: &str) -> Option<u32> {
    xcu.split("<item ")
        .filter(|item| item.contains("/org.openoffice.Office.Common/Security/Scripting") && item.contains("\"MacroSecurityLevel\""))
        .find_map(|item| {
            let start = item.find("<value>")? + 7;
            let end = item[start..].find("</value>")? + start;
            item[start..end].trim().parse().ok()
        })
}

/// LibreOffice con le macro disattivate del tutto (DisableMacrosExecution).
fn libre_disabled(xcu: &str) -> bool {
    xcu.split("<item ").any(|item| item.contains("\"DisableMacrosExecution\"") && item.contains("<value>true</value>"))
}

fn libreoffice() -> Vec<MacroSetting> {
    let mut profiles = Vec::new();
    if let Some(cfg) = dirs::config_dir() {
        // Windows: %APPDATA%\LibreOffice; macOS: ~/Library/Application Support/LibreOffice;
        // Linux: ~/.config/libreoffice.
        profiles.push(cfg.join("LibreOffice/4/user/registrymodifications.xcu"));
        profiles.push(cfg.join("libreoffice/4/user/registrymodifications.xcu"));
    }
    if let Some(home) = dirs::home_dir() {
        profiles.push(home.join(".var/app/org.libreoffice.LibreOffice/config/libreoffice/4/user/registrymodifications.xcu"));
        profiles.push(home.join("snap/libreoffice/current/.config/libreoffice/4/user/registrymodifications.xcu"));
    }
    profiles.sort();
    profiles.dedup();
    profiles
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .map(|xcu| MacroSetting { product: "LibreOffice".into(), unsafe_all: !libre_disabled(&xcu) && libre_level(&xcu) == Some(0), kind: Kind::LibreOffice })
        .collect()
}

#[cfg(windows)]
fn office() -> Vec<MacroSetting> {
    use crate::util::{reg_subkeys, reg_u64};
    let mut out = Vec::new();
    for app in ["Word", "Excel", "PowerPoint"] {
        let mut found = None;
        for ver in ["16.0", "15.0"] {
            let user = reg_u64(&format!(r"HKCU:\Software\Microsoft\Office\{ver}\{app}\Security"), "VBAWarnings");
            let policy = reg_u64(&format!(r"HKCU:\Software\Policies\Microsoft\Office\{ver}\{app}\Security"), "VBAWarnings");
            let used = !reg_subkeys(&format!(r"HKCU:\Software\Microsoft\Office\{ver}\{app}")).is_empty();
            // Conta la versione più recente usata o configurata.
            if let Some(s) = office_windows_setting(app, user, policy) {
                found = Some(s);
                break;
            }
            if used {
                // Office usato con l'impostazione predefinita (le macro chiedono conferma).
                found = Some(MacroSetting { product: format!("Microsoft {app}"), unsafe_all: false, kind: Kind::OfficeWindows });
                break;
            }
        }
        out.extend(found);
    }
    out
}

#[cfg(target_os = "macos")]
fn office() -> Vec<MacroSetting> {
    let read = |domain: &str| crate::util::run("defaults", &["read", domain, "VisualBasicMacroExecutionState"]).map(|s| s.trim().to_string());
    // Criterio aziendale o impostazione generale di Office, poi quella della singola app.
    let global = read("/Library/Managed Preferences/com.microsoft.office").or_else(|| read("com.microsoft.office"));
    let home = dirs::home_dir();
    let mut out = Vec::new();
    for (app, bundle, id) in [("Word", "Microsoft Word.app", "com.microsoft.Word"), ("Excel", "Microsoft Excel.app", "com.microsoft.Excel"), ("PowerPoint", "Microsoft PowerPoint.app", "com.microsoft.Powerpoint")] {
        if !std::path::Path::new("/Applications").join(bundle).exists() {
            continue;
        }
        let own = home.as_ref().and_then(|h| read(&h.join(format!("Library/Containers/{id}/Data/Library/Preferences/{id}")).to_string_lossy()));
        out.push(office_mac_setting(app, global.as_deref().or(own.as_deref())));
    }
    out
}

#[cfg(not(any(windows, target_os = "macos")))]
fn office() -> Vec<MacroSetting> {
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn office_windows() {
        assert!(office_windows_setting("Word", Some(1), None).unwrap().unsafe_all);
        assert!(!office_windows_setting("Word", Some(2), None).unwrap().unsafe_all);
        // Il criterio aziendale vale più dell'utente.
        assert!(!office_windows_setting("Excel", Some(1), Some(4)).unwrap().unsafe_all);
        assert!(office_windows_setting("Excel", None, None).is_none());
    }

    #[test]
    fn office_mac() {
        assert!(office_mac_setting("Word", Some("EnabledWithoutWarnings")).unsafe_all);
        assert!(!office_mac_setting("Word", Some("DisabledWithWarnings")).unsafe_all);
        assert!(!office_mac_setting("Word", None).unsafe_all);
    }

    #[test]
    fn libreoffice() {
        let low = r#"<?xml version="1.0"?><oor:items><item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="X" oor:op="fuse"><value>3</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>0</value></prop></item></oor:items>"#;
        assert_eq!(libre_level(low), Some(0));
        assert_eq!(libre_level("<oor:items></oor:items>"), None);
        let off = format!("{low}<item oor:path=\"/org.openoffice.Office.Common/Security/Scripting\"><prop oor:name=\"DisableMacrosExecution\" oor:op=\"fuse\"><value>true</value></prop></item>");
        assert!(libre_disabled(&off));
    }

    #[test]
    fn verdetto() {
        assert!(verdict(&[]).is_none());
        let ok = MacroSetting { product: "LibreOffice".into(), unsafe_all: false, kind: Kind::LibreOffice };
        assert_eq!(verdict(std::slice::from_ref(&ok)).unwrap().severity, Severity::Ok);
        let bad = MacroSetting { product: "Microsoft Word".into(), unsafe_all: true, kind: Kind::OfficeWindows };
        let f = verdict(&[ok, bad]).unwrap();
        assert_eq!(f.severity, Severity::Warning);
        assert!(f.title.contains("Microsoft Word") && !f.title.contains("LibreOffice"));
    }
}
