//! Controlli sulla rete: cosa vede internet del tuo IP pubblico, router (UPnP) e telecamere in casa.
//! Analizza solo la rete a cui è collegato il computer e il suo IP pubblico.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::tr;
use crate::model::{Category, Finding, Severity};
use crate::util::http;

/// Porte tipiche di telecamere IP e videoregistratori (DVR/NVR).
const CAMERA_PORTS: &[(u16, &str)] = &[
    (554, "RTSP"),
    (8554, "RTSP"),
    (37777, "Dahua"),
    (34567, "Xiongmai/XMEye"),
    (8000, "Hikvision SDK"),
    (9000, "DVR/NVR"),
];

/// Produttori di telecamere riconoscibili nei dati di Shodan.
const CAMERA_VENDORS: &[&str] = &["hikvision", "dahua", "xiongmai", "foscam", "reolink", "axis", "amcrest", "uniview", "vivotek", "tp-link:tapo", "ezviz", "webcam", "ipcam", "dvr", "nvr"];

pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    let cameras = discover_onvif_cameras(Duration::from_secs(3));
    let (mappings, router_wan) = upnp_mappings();
    let public_ip = public_ipv4();
    out.extend(public_ip_exposure(public_ip.clone()));
    out.extend(upnp_findings(&mappings, &cameras));
    out.extend(camera_findings(&cameras));
    out.extend(wifi());
    out.extend(super::wifi::scan());
    // Dati della connessione per la scheda "La tua connessione" e controllo dei DNS.
    let (info, findings) = super::netinfo::collect(public_ip, router_wan);
    super::netinfo::store(info);
    out.extend(findings);
    out
}

fn public_ipv4() -> Option<String> {
    http()
        .get("https://api.ipify.org?format=json")
        .send()
        .and_then(|r| r.json::<Value>())
        .ok()
        .and_then(|v| v["ip"].as_str().map(String::from))
}

// ---------------------------------------------------------------------------
// Sicurezza della rete Wi-Fi in uso
// ---------------------------------------------------------------------------

/// Protezione della rete Wi-Fi, dalla più debole alla più forte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WifiSec {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    /// "Enhanced Open" (OWE): rete senza password ma con traffico cifrato.
    Owe,
}

/// Riconosce la protezione da un testo come "WPA2-Personal", "WPA3 Personal", "WEP", "Open".
pub(crate) fn wifi_sec(s: &str) -> Option<WifiSec> {
    let u = s.to_uppercase();
    if u.contains("OWE") || u.contains("ENHANCED OPEN") {
        Some(WifiSec::Owe)
    } else if u.contains("WPA3") || u.contains("SAE") {
        Some(WifiSec::Wpa3)
    } else if u.contains("WPA2") || u.contains("RSN") {
        Some(WifiSec::Wpa2)
    } else if u.contains("WPA") {
        Some(WifiSec::Wpa)
    } else if u.contains("WEP") {
        Some(WifiSec::Wep)
    } else {
        let t = u.trim();
        let open = ["OPEN", "NONE", "--", "", "APERTA", "OUVERT", "OFFEN", "ABIERTA"];
        open.iter().any(|o| t == *o || (!o.is_empty() && t.starts_with(o))).then_some(WifiSec::Open)
    }
}

/// `nmcli -t -f ACTIVE,SSID,SECURITY dev wifi`: "yes:Casa:WPA2 WPA3" (i ":" nel nome sono "\:").
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_nmcli(text: &str) -> Option<(String, WifiSec)> {
    for line in text.lines() {
        let fields = split_escaped(line);
        if fields.len() >= 3 && fields[0] == "yes" {
            return Some((fields[1].clone(), wifi_sec(&fields[2])?));
        }
    }
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn split_escaped(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ':' => out.push(String::new()),
            _ => out.last_mut().unwrap().push(c),
        }
    }
    out
}

/// `netsh wlan show interfaces`: le etichette cambiano con la lingua, quindi si cercano i
/// valori: SSID e il primo valore che descrive una protezione nota.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_netsh(text: &str) -> Option<(String, WifiSec)> {
    let mut ssid = None;
    let mut sec = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k == "SSID" && ssid.is_none() {
            ssid = Some(v.to_string());
        }
        // Riga "Autenticazione/Authentication: WPA2-Personal". La cifratura ("CCMP") non conta.
        if sec.is_none() && !v.is_empty() && (v.contains("WPA") || v.contains("WEP") || v == "Open" || v.contains("Personal") || v.contains("Enterprise")) {
            sec = wifi_sec(v);
        }
    }
    Some((ssid?, sec?))
}

/// `system_profiler SPAirPortDataType`: dopo "Current Network Information:" c'è il nome della
/// rete e poi "Security: WPA2 Personal".
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_airport(text: &str) -> Option<(String, WifiSec)> {
    let mut lines = text.lines().skip_while(|l| !l.contains("Current Network Information:")).skip(1);
    let ssid = lines.next()?.trim().trim_end_matches(':').to_string();
    for l in lines {
        if let Some(v) = l.trim().strip_prefix("Security:") {
            return Some((ssid, wifi_sec(v)?));
        }
    }
    None
}

fn wifi() -> Option<Finding> {
    #[cfg(target_os = "linux")]
    let net = crate::util::run("nmcli", &["-t", "-f", "ACTIVE,SSID,SECURITY", "dev", "wifi"]).and_then(|t| parse_nmcli(&t));
    #[cfg(windows)]
    let net = {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .creation_flags(0x0800_0000)
            .output()
            .ok()
            .and_then(|o| parse_netsh(&String::from_utf8_lossy(&o.stdout)))
    };
    #[cfg(target_os = "macos")]
    let net = crate::util::run("system_profiler", &["SPAirPortDataType"]).and_then(|t| parse_airport(&t));
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    let net: Option<(String, WifiSec)> = None;

    let (ssid, sec) = net?;
    Some(match sec {
        WifiSec::Wpa3 | WifiSec::Wpa2 => f(Severity::Ok, tr!("wifi.ok", ssid = ssid)).detail(tr!(if sec == WifiSec::Wpa3 { "wifi.ok.wpa3" } else { "wifi.ok.wpa2" })),
        WifiSec::Owe => f(Severity::Info, tr!("wifi.owe.title", ssid = ssid)).detail(tr!("wifi.owe.detail")).advice(tr!("wifi.public.a1")),
        WifiSec::Open => f(Severity::Warning, tr!("wifi.open.title", ssid = ssid))
            .detail(tr!("wifi.open.detail"))
            .advice(tr!("wifi.public.a1"))
            .advice(tr!("wifi.home.a1")),
        WifiSec::Wep => f(Severity::Critical, tr!("wifi.wep.title", ssid = ssid)).detail(tr!("wifi.wep.detail")).advice(tr!("wifi.home.a1")).advice(tr!("wifi.home.a2")),
        WifiSec::Wpa => f(Severity::Warning, tr!("wifi.wpa.title", ssid = ssid)).detail(tr!("wifi.wpa.detail")).advice(tr!("wifi.home.a1")).advice(tr!("wifi.home.a2")),
    })
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Network, sev, title)
}

// ---------------------------------------------------------------------------
// IP pubblico e Shodan InternetDB
// ---------------------------------------------------------------------------

fn public_ip_exposure(ip: Option<String>) -> Vec<Finding> {
    let client = http();
    let Some(ip) = ip else {
        return vec![f(Severity::Info, tr!("net.ip.unknown")).detail(tr!("net.ip.unknown.detail"))];
    };

    let resp = match client.get(format!("https://internetdb.shodan.io/{ip}")).send() {
        Ok(r) => r,
        Err(_) => return vec![f(Severity::Info, tr!("net.shodan.down"))],
    };
    if resp.status().as_u16() == 404 {
        return vec![f(Severity::Ok, tr!("net.ip.clean")).detail(tr!("net.ip.clean.detail", ip = ip))];
    }
    let Ok(data) = resp.json::<Value>() else { return vec![] };
    let list = |k: &str| -> Vec<String> {
        data[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from).or_else(|| x.as_u64().map(|n| n.to_string()))).collect()).unwrap_or_default()
    };
    let ports: Vec<u16> = list("ports").iter().filter_map(|p| p.parse().ok()).collect();
    let vulns = list("vulns");
    let cpes = list("cpes");
    let tags = list("tags");
    let hostnames = list("hostnames");

    let mut out = Vec::new();
    let shared_hint = tr!("net.cgnat");

    // Indizi di telecamere esposte
    let cam_ports: Vec<String> = CAMERA_PORTS.iter().filter(|(p, _)| ports.contains(p)).map(|(p, n)| format!("{p} ({n})")).collect();
    let haystack = format!("{} {} {}", cpes.join(" "), tags.join(" "), hostnames.join(" ")).to_lowercase();
    let cam_vendor: Vec<&str> = CAMERA_VENDORS.iter().copied().filter(|v| haystack.contains(v)).collect();
    if !cam_ports.is_empty() || !cam_vendor.is_empty() {
        out.push(
            f(Severity::Critical, tr!("net.cam_exposed.title"))
                .detail(tr!("net.cam_exposed.detail", ip = ip, signs = format!("{} {}", cam_ports.join(", "), cam_vendor.join(", ")).trim(), note = shared_hint))
                .advice(tr!("net.cam_exposed.a1"))
                .advice(tr!("net.cam_exposed.a2"))
                .advice(tr!("net.cam_exposed.a3")),
        );
    }

    if !vulns.is_empty() {
        let shown: Vec<String> = vulns.iter().take(15).cloned().collect();
        out.push(
            f(Severity::Critical, tr!("net.vulns.title"))
                .detail(tr!("net.vulns.detail", n = vulns.len(), list = shown.join(", "), note = shared_hint))
                .advice(tr!("net.vulns.a1"))
                .advice(tr!("net.vulns.a2")),
        );
    }

    let other: Vec<String> = ports.iter().map(u16::to_string).collect();
    if cam_ports.is_empty() && !other.is_empty() {
        out.push(
            f(Severity::Warning, tr!("net.ports.title"))
                .detail(tr!("net.ports.detail", ip = ip, list = other.join(", "), note = shared_hint))
                .advice(tr!("net.ports.a1"))
                .advice(tr!("net.ports.a2")),
        );
    }
    if out.is_empty() {
        out.push(f(Severity::Ok, tr!("net.ip.clean")));
    }
    out
}

// ---------------------------------------------------------------------------
// UPnP del router
// ---------------------------------------------------------------------------

struct Mapping {
    external: u16,
    internal_client: String,
    internal_port: u16,
    description: String,
}

/// `None` = router senza UPnP (o non trovato); `Some(lista)` = UPnP attivo.
/// Restituisce anche l'IP che il router ha verso internet, se lo comunica.
fn upnp_mappings() -> (Option<Vec<Mapping>>, Option<String>) {
    let mut opts = igd_next::SearchOptions::default();
    opts.timeout = Some(Duration::from_secs(3));
    opts.single_search_timeout = Some(Duration::from_secs(3));
    let Ok(gw) = igd_next::search_gateway(opts) else { return (None, None) };
    let wan = gw.get_external_ip().ok().map(|ip| ip.to_string());
    let mut list = Vec::new();
    for i in 0..128 {
        match gw.get_generic_port_mapping_entry(i) {
            Ok(e) => list.push(Mapping {
                external: e.external_port,
                internal_client: e.internal_client,
                internal_port: e.internal_port,
                description: e.port_mapping_description,
            }),
            Err(_) => break,
        }
    }
    (Some(list), wan)
}

fn upnp_findings(mappings: &Option<Vec<Mapping>>, cameras: &[Camera]) -> Vec<Finding> {
    let Some(list) = mappings else {
        return vec![f(Severity::Ok, tr!("net.upnp.off")).detail(tr!("net.upnp.off.detail"))];
    };
    let mut out = Vec::new();
    let cam_ips: BTreeSet<String> = cameras.iter().map(|c| c.ip.to_string()).collect();
    let exposed_cams: Vec<&Mapping> = list
        .iter()
        .filter(|m| cam_ips.contains(&m.internal_client) || CAMERA_PORTS.iter().any(|(p, _)| *p == m.internal_port))
        .collect();
    if !exposed_cams.is_empty() {
        let lines: Vec<String> = exposed_cams.iter().map(|m| format!("• {} → {}:{} ({})", m.external, m.internal_client, m.internal_port, m.description)).collect();
        out.push(
            f(Severity::Critical, tr!("net.upnp_cam.title"))
                .detail(lines.join("\n"))
                .advice(tr!("net.upnp_cam.a1"))
                .advice(tr!("net.upnp_cam.a2"))
                .advice(tr!("net.upnp_cam.a3")),
        );
    }
    let lines: Vec<String> = list.iter().map(|m| format!("• {} → {}:{} ({})", m.external, m.internal_client, m.internal_port, m.description)).collect();
    out.push(
        f(Severity::Warning, tr!("net.upnp.on"))
            .detail(if lines.is_empty() {
                tr!("net.upnp.none")
            } else {
                tr!("net.upnp.list", list = lines.join("\n"))
            })
            .advice(tr!("net.upnp.a1"))
            .advice(tr!("net.upnp.a2")),
    );
    out
}

// ---------------------------------------------------------------------------
// Telecamere nella rete locale (ONVIF WS-Discovery)
// ---------------------------------------------------------------------------

pub struct Camera {
    pub ip: IpAddr,
    pub info: String,
}

fn discover_onvif_cameras(wait: Duration) -> Vec<Camera> {
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { return vec![] };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));
    let id = format!("{:x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let probe = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:{id}</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"#
    );
    let dest = SocketAddr::from(([239, 255, 255, 250], 3702));
    if sock.send_to(probe.as_bytes(), dest).is_err() {
        return vec![];
    }
    let mut cams: Vec<Camera> = Vec::new();
    let mut buf = vec![0u8; 16384];
    let start = Instant::now();
    while start.elapsed() < wait {
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            let xml = String::from_utf8_lossy(&buf[..n]);
            if !xml.contains("ProbeMatch") || cams.iter().any(|c| c.ip == from.ip()) {
                continue;
            }
            cams.push(Camera { ip: from.ip(), info: onvif_info(&xml) });
        }
    }
    cams
}

/// Estrae nome e modello dagli "scopes" ONVIF (es. onvif://www.onvif.org/name/IPC).
fn onvif_info(xml: &str) -> String {
    let mut parts = Vec::new();
    for key in ["name/", "hardware/", "mfr/"] {
        if let Some(pos) = xml.find(&format!("onvif://www.onvif.org/{key}")) {
            let rest = &xml[pos + 22 + key.len()..];
            let end = rest.find([' ', '<']).unwrap_or(rest.len());
            let val = rest[..end].replace("%20", " ");
            if !val.is_empty() && !parts.contains(&val) {
                parts.push(val);
            }
        }
    }
    parts.join(" · ")
}

fn camera_findings(cameras: &[Camera]) -> Vec<Finding> {
    if cameras.is_empty() {
        return vec![f(Severity::Info, tr!("net.onvif.none")).detail(tr!("net.onvif.none.detail"))];
    }
    let list: Vec<String> = cameras.iter().map(|c| format!("• {} {}", c.ip, c.info)).collect();
    vec![
        f(Severity::Info, tr!("net.onvif.found"))
            .detail(list.join("\n"))
            .advice(tr!("net.onvif.a1"))
            .advice(tr!("net.onvif.a2"))
            .advice(tr!("net.onvif.a3")),
    ]
}

#[cfg(test)]
mod wifi_tests {
    use super::*;
    #[test]
    fn wifi_parsers() {
        assert_eq!(parse_nmcli("no:Vicino:WPA2\nyes:Casa\\:5G:WPA2 WPA3\n"), Some(("Casa:5G".to_string(), WifiSec::Wpa3)));
        assert_eq!(parse_nmcli("yes:Bar:\n"), Some(("Bar".to_string(), WifiSec::Open)));
        assert_eq!(parse_nmcli("yes:Vecchia:WEP\n"), Some(("Vecchia".to_string(), WifiSec::Wep)));
        let netsh = "    Nome                    : Wi-Fi\n    Stato                   : connessa\n    SSID                    : Casa\n    BSSID                   : aa:bb:cc:dd:ee:ff\n    Autenticazione          : WPA2-Personal\n    Crittografia            : CCMP\n";
        assert_eq!(parse_netsh(netsh), Some(("Casa".to_string(), WifiSec::Wpa2)));
        let mac = "Wi-Fi:\n      Interfaces:\n        en0:\n          Current Network Information:\n            Ufficio:\n              PHY Mode: 802.11ax\n              Security: WPA3 Personal\n          Other Local Wi-Fi Networks:\n";
        assert_eq!(parse_airport(mac), Some(("Ufficio".to_string(), WifiSec::Wpa3)));
        assert_eq!(wifi_sec("WPA (TKIP)"), Some(WifiSec::Wpa));
    }
}
