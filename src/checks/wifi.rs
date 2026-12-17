//! Reti Wi-Fi salvate: quelle aperte a cui il computer si collega da solo, e quelle con
//! protezioni vecchie (WEP, WPA con TKIP), sono facili da imitare con una rete falsa con lo
//! stesso nome ("evil twin"). Si leggono solo nome e tipo di protezione, mai le password.

use crate::model::{Category, Finding, Severity};
use crate::tr;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Saved {
    pub name: String,
    /// Autenticazione come nei profili di Windows: open, shared, WPA, WPAPSK, WPA2PSK, WPA3SAE, OWE…
    pub auth: String,
    /// Cifratura: none, WEP, TKIP, AES, GCMP.
    pub enc: String,
    /// Il computer si collega da solo quando la rete è nei paraggi.
    pub auto: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Risk {
    Open,
    Old,
    Fine,
}

pub(crate) fn risk(s: &Saved) -> Risk {
    let auth = s.auth.to_ascii_lowercase();
    let enc = s.enc.to_ascii_lowercase();
    if enc == "wep" || auth == "shared" || enc == "tkip" || auth == "wpa" || auth == "wpapsk" {
        Risk::Old
    } else if (auth == "open" && enc == "none") || auth.is_empty() {
        Risk::Open
    } else {
        Risk::Fine
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{name}>"))? + start;
    Some(xml[start..end].trim())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

#[cfg_attr(not(windows), allow(dead_code))]
/// Profilo Wi-Fi di Windows in XML (la chiave non c'è: non viene chiesta).
pub(crate) fn parse_wlan_xml(xml: &str) -> Option<Saved> {
    Some(Saved {
        name: unescape(tag(xml, "name")?),
        auth: tag(xml, "authentication").unwrap_or("").to_string(),
        enc: tag(xml, "encryption").unwrap_or("").to_string(),
        auto: tag(xml, "connectionMode").is_none_or(|m| m.eq_ignore_ascii_case("auto")),
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Divide una riga di `nmcli -t` (i ":" nei valori sono scritti "\:").
pub(crate) fn nmcli_fields(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().expect("non vuoto").push(n);
                }
            }
            ':' => out.push(String::new()),
            _ => out.last_mut().expect("non vuoto").push(c),
        }
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Protezione di una connessione di NetworkManager (key-mgmt, proto, pairwise).
pub(crate) fn from_nmcli(name: &str, auto: bool, key_mgmt: &str, proto: &str, pairwise: &str) -> Saved {
    let (auth, enc) = match key_mgmt.trim() {
        "" => ("open", "none"),
        "none" => ("open", "WEP"),
        "owe" => ("OWE", "AES"),
        "sae" => ("WPA3SAE", "AES"),
        k => {
            let wpa1 = proto.trim() == "wpa";
            let tkip = pairwise.trim() == "tkip";
            (if wpa1 { "WPA" } else { k }, if tkip { "TKIP" } else { "AES" })
        }
    };
    Saved { name: name.to_string(), auth: auth.to_string(), enc: enc.to_string(), auto }
}

#[cfg(target_os = "linux")]
fn saved() -> Option<Vec<Saved>> {
    use crate::util::run;
    let list = run("nmcli", &["-t", "-f", "NAME,UUID,TYPE,AUTOCONNECT", "connection", "show"])?;
    let mut out = Vec::new();
    for line in list.lines().take(80) {
        let f = nmcli_fields(line);
        if f.len() < 4 || f[2] != "802-11-wireless" {
            continue;
        }
        let sec = run("nmcli", &["-t", "-g", "802-11-wireless-security.key-mgmt,802-11-wireless-security.proto,802-11-wireless-security.pairwise", "connection", "show", &f[1]])
            .unwrap_or_default();
        let v: Vec<&str> = sec.lines().collect();
        let g = |i: usize| v.get(i).copied().unwrap_or("");
        out.push(from_nmcli(&f[0], f[3] == "yes", g(0), g(1), g(2)));
    }
    Some(out)
}

#[cfg(windows)]
fn saved() -> Option<Vec<Saved>> {
    use std::ptr::{addr_of, null, null_mut};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WLAN_PROFILE_INFO, WLAN_PROFILE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
        WlanGetProfile, WlanGetProfileList, WlanOpenHandle,
    };
    use windows_sys::core::PWSTR;

    let mut out: Vec<Saved> = Vec::new();
    // SAFETY: API Wi-Fi di Windows (wlanapi): i puntori restituiti vengono letti solo entro
    // il numero di elementi indicato e liberati con WlanFreeMemory.
    unsafe {
        let mut version = 0u32;
        let mut h: HANDLE = null_mut();
        if WlanOpenHandle(2, null(), &mut version, &mut h) != 0 {
            return None;
        }
        let mut ifaces: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
        if WlanEnumInterfaces(h, null(), &mut ifaces) == 0 && !ifaces.is_null() {
            let n = (*ifaces).dwNumberOfItems as usize;
            let first = addr_of!((*ifaces).InterfaceInfo) as *const WLAN_INTERFACE_INFO;
            for i in 0..n {
                let guid = (*first.add(i)).InterfaceGuid;
                let mut profiles: *mut WLAN_PROFILE_INFO_LIST = null_mut();
                if WlanGetProfileList(h, &guid, null(), &mut profiles) != 0 || profiles.is_null() {
                    continue;
                }
                let pn = (*profiles).dwNumberOfItems as usize;
                let pfirst = addr_of!((*profiles).ProfileInfo) as *const WLAN_PROFILE_INFO;
                for j in 0..pn {
                    let name = (*pfirst.add(j)).strProfileName.as_ptr();
                    let mut xml: PWSTR = null_mut();
                    let mut flags = 0u32;
                    let mut access = 0u32;
                    if WlanGetProfile(h, &guid, name, null(), &mut xml, &mut flags, &mut access) == 0 && !xml.is_null() {
                        let mut len = 0usize;
                        while *xml.add(len) != 0 {
                            len += 1;
                        }
                        let text = String::from_utf16_lossy(std::slice::from_raw_parts(xml, len));
                        WlanFreeMemory(xml as *const core::ffi::c_void);
                        if let Some(s) = parse_wlan_xml(&text)
                            && !out.iter().any(|o| o.name == s.name)
                        {
                            out.push(s);
                        }
                    }
                }
                WlanFreeMemory(profiles as *const core::ffi::c_void);
            }
            WlanFreeMemory(ifaces as *const core::ffi::c_void);
        }
        WlanCloseHandle(h, null());
    }
    Some(out)
}

/// Sul Mac l'elenco delle reti salvate con la loro protezione è leggibile solo come
/// amministratore: il controllo non viene fatto.
#[cfg(not(any(target_os = "linux", windows)))]
fn saved() -> Option<Vec<Saved>> {
    None
}

pub fn scan() -> Vec<Finding> {
    let Some(list) = saved() else { return vec![] };
    if list.is_empty() {
        return vec![];
    }
    findings(&list, true)
}

fn forget_advice() -> &'static str {
    if cfg!(windows) { "savedwifi.forget.win" } else { "savedwifi.forget.linux" }
}

pub(crate) fn findings(list: &[Saved], track: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    if track {
        let names: Vec<String> = list.iter().map(|s| s.name.clone()).collect();
        out.extend(crate::inventory::finding("wifi", &names, Category::Network, Severity::Info));
    }
    let names = |v: &[&Saved]| v.iter().map(|s| format!("• {}", s.name)).collect::<Vec<_>>().join("\n");
    let open_auto: Vec<&Saved> = list.iter().filter(|s| risk(s) == Risk::Open && s.auto).collect();
    let open_manual: Vec<&Saved> = list.iter().filter(|s| risk(s) == Risk::Open && !s.auto).collect();
    let old: Vec<&Saved> = list.iter().filter(|s| risk(s) == Risk::Old).collect();
    if !open_auto.is_empty() {
        out.push(
            Finding::new(Category::Network, Severity::Warning, tr!(crate::i18n::plural("savedwifi.open.title", open_auto.len()), n = open_auto.len()))
                .detail(format!("{}\n\n{}", names(&open_auto), tr!("savedwifi.open.detail")))
                .advice(tr!(forget_advice()))
                .advice(tr!("savedwifi.open.a2")),
        );
    }
    if !old.is_empty() {
        let list: Vec<String> = old.iter().map(|s| format!("• {} — {} / {}", s.name, s.auth, s.enc)).collect();
        out.push(
            Finding::new(Category::Network, Severity::Warning, tr!(crate::i18n::plural("savedwifi.old.title", old.len()), n = old.len()))
                .detail(format!("{}\n\n{}", list.join("\n"), tr!("savedwifi.old.detail")))
                .advice(tr!("savedwifi.old.a1"))
                .advice(tr!(forget_advice())),
        );
    }
    if !open_manual.is_empty() {
        out.push(
            Finding::new(Category::Network, Severity::Info, tr!(crate::i18n::plural("savedwifi.manual.title", open_manual.len()), n = open_manual.len()))
                .detail(names(&open_manual))
                .advice(tr!(forget_advice())),
        );
    }
    if open_auto.is_empty() && old.is_empty() {
        out.push(Finding::new(Category::Network, Severity::Ok, tr!("savedwifi.ok.title")).detail(tr!(crate::i18n::plural("savedwifi.ok.detail", list.len()), n = list.len())));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profili_windows() {
        let xml = r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>Bar &amp; Caffè</name><SSIDConfig><SSID><name>Bar &amp; Caffè</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM></WLANProfile>"#;
        let s = parse_wlan_xml(xml).unwrap();
        assert_eq!(s.name, "Bar & Caffè");
        assert!(s.auto);
        assert_eq!(risk(&s), Risk::Open);
        let wpa2 = Saved { name: "Casa".into(), auth: "WPA2PSK".into(), enc: "AES".into(), auto: true };
        assert_eq!(risk(&wpa2), Risk::Fine);
        let tkip = Saved { enc: "TKIP".into(), ..wpa2.clone() };
        assert_eq!(risk(&tkip), Risk::Old);
        let owe = Saved { auth: "OWE".into(), ..wpa2.clone() };
        assert_eq!(risk(&owe), Risk::Fine);
    }

    #[test]
    fn network_manager() {
        assert_eq!(nmcli_fields(r"Rete\:ospiti:1234:802-11-wireless:yes"), vec!["Rete:ospiti", "1234", "802-11-wireless", "yes"]);
        assert_eq!(risk(&from_nmcli("Stazione", true, "", "", "")), Risk::Open);
        assert_eq!(risk(&from_nmcli("Vecchia", true, "none", "", "")), Risk::Old);
        assert_eq!(risk(&from_nmcli("Router", true, "wpa-psk", "wpa", "tkip")), Risk::Old);
        assert_eq!(risk(&from_nmcli("Casa", true, "wpa-psk", "rsn", "ccmp")), Risk::Fine);
        assert_eq!(risk(&from_nmcli("Nuova", true, "sae", "", "")), Risk::Fine);
        let list = vec![from_nmcli("Stazione", true, "", "", ""), from_nmcli("Casa", true, "wpa-psk", "", "")];
        let f = findings(&list, false);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Warning);
    }
}
