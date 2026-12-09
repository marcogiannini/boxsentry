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
    let mappings = upnp_mappings();
    out.extend(public_ip_exposure());
    out.extend(upnp_findings(&mappings, &cameras));
    out.extend(camera_findings(&cameras));
    out
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Network, sev, title)
}

// ---------------------------------------------------------------------------
// IP pubblico e Shodan InternetDB
// ---------------------------------------------------------------------------

fn public_ip_exposure() -> Vec<Finding> {
    let client = http();
    let Some(ip) = client
        .get("https://api.ipify.org?format=json")
        .send()
        .and_then(|r| r.json::<Value>())
        .ok()
        .and_then(|v| v["ip"].as_str().map(String::from))
    else {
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
fn upnp_mappings() -> Option<Vec<Mapping>> {
    let mut opts = igd_next::SearchOptions::default();
    opts.timeout = Some(Duration::from_secs(3));
    opts.single_search_timeout = Some(Duration::from_secs(3));
    let gw = igd_next::search_gateway(opts).ok()?;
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
    Some(list)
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
