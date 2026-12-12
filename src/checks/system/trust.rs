//! Cosa decide dove va il traffico e di chi si fida il computer: file hosts, proxy di sistema
//! e certificati radice aggiunti. Sono i punti che adware e programmi di intercettazione
//! modificano per leggere o deviare le connessioni.

use crate::model::{Category, Finding, Severity};
use crate::tr;
#[allow(unused_imports)]
use crate::util::run;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

pub fn scan() -> Vec<Finding> {
    [hosts(), proxy(), certificates()].into_iter().flatten().collect()
}

// ---------------------------------------------------------------------------
// File hosts
// ---------------------------------------------------------------------------

/// Domini di aggiornamenti, antivirus e servizi importanti: deviarli o bloccarli è un segnale
/// tipico di malware.
const SENSITIVE: &[&str] = &[
    "windowsupdate", "update.microsoft", "download.microsoft", "go.microsoft", "login.microsoftonline", "login.live", "accounts.google", "google.com",
    "apple.com", "icloud.com", "paypal", "amazon.", "facebook.com", "instagram.com", "github.com", "mozilla.org", "malwarebytes", "bitdefender",
    "kaspersky", "eset.", "avast", "avg.com", "norton", "mcafee", "sophos", "trendmicro", "f-secure", "virustotal", "clamav", "poste.it",
    "intesasanpaolo", "unicredit", "bancoposta", "bper.it", "fineco", "agenziaentrate", "inps.it",
];

#[derive(Debug, Default, PartialEq)]
pub(crate) struct HostsReport {
    /// Domini bloccati (indirizzo 0.0.0.0 o 127.0.0.1): di solito liste anti-pubblicità.
    pub blocked: usize,
    /// Domini importanti bloccati.
    pub sensitive_blocked: Vec<String>,
    /// Domini importanti deviati verso un altro indirizzo.
    pub sensitive_redirected: Vec<String>,
    /// Altri domini deviati (di solito usati da chi sviluppa siti).
    pub redirected: Vec<String>,
}

pub(crate) fn analyze_hosts(text: &str) -> HostsReport {
    let mut r = HostsReport::default();
    let hostname = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_lowercase();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        for name in parts.map(str::to_lowercase) {
            if name == "localhost" || name.starts_with("localhost.") || name.starts_with("ip6-") || name == hostname || name.ends_with(".local") || name.ends_with(".localdomain") || name == "broadcasthost" {
                continue;
            }
            let sensitive = SENSITIVE.iter().any(|s| name.contains(s));
            let loopback = matches!(ip, "0.0.0.0" | "127.0.0.1" | "::" | "::1" | "0:0:0:0:0:0:0:0");
            if ip.starts_with("127.0.1.") || ip.starts_with("ff02::") || ip.starts_with("fe00::") {
                continue;
            }
            match (loopback, sensitive) {
                (true, false) => r.blocked += 1,
                (true, true) => r.sensitive_blocked.push(name),
                (false, true) => r.sensitive_redirected.push(format!("{name} → {ip}")),
                (false, false) => r.redirected.push(format!("{name} → {ip}")),
            }
        }
    }
    r
}

fn hosts_path() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| "C:\\Windows".into());
        root.join(r"System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        "/etc/hosts".into()
    }
}

fn hosts() -> Option<Finding> {
    let text = std::fs::read_to_string(hosts_path()).ok()?;
    let r = analyze_hosts(&text);
    let list = |v: &[String]| {
        let mut s = v.iter().take(15).map(|x| format!("• {x}")).collect::<Vec<_>>().join("\n");
        if v.len() > 15 {
            s.push_str(&format!("\n• … (+{})", v.len() - 15));
        }
        s
    };
    let advice = if cfg!(windows) { "hosts.a_win" } else { "hosts.a_unix" };
    if !r.sensitive_redirected.is_empty() || !r.sensitive_blocked.is_empty() {
        let mut items = r.sensitive_redirected.clone();
        items.extend(r.sensitive_blocked.iter().map(|n| format!("{n} → {}", tr!("hosts.blocked_word"))));
        return Some(f(Severity::Warning, tr!("hosts.sensitive.title")).detail(format!("{}\n\n{}", list(&items), tr!("hosts.sensitive.detail"))).advice(tr!(advice)).advice(tr!("hosts.a_scan")));
    }
    if !r.redirected.is_empty() {
        return Some(f(Severity::Info, tr!(crate::i18n::plural("hosts.redirect.title", r.redirected.len()), n = r.redirected.len())).detail(format!("{}\n\n{}", list(&r.redirected), tr!("hosts.redirect.detail"))).advice(tr!(advice)));
    }
    Some(if r.blocked > 0 {
        f(Severity::Ok, tr!("hosts.ok")).detail(tr!("hosts.blocklist", n = r.blocked))
    } else {
        f(Severity::Ok, tr!("hosts.ok"))
    })
}

// ---------------------------------------------------------------------------
// Proxy di sistema
// ---------------------------------------------------------------------------

/// `servers`: proxy manuali impostati; `pac`: indirizzo del file di configurazione automatica.
pub(crate) fn proxy_verdict(servers: &[String], pac: Option<&str>) -> Finding {
    let advice = if cfg!(windows) {
        "proxy.a_win"
    } else if cfg!(target_os = "macos") {
        "proxy.a_mac"
    } else {
        "proxy.a_linux"
    };
    if let Some(url) = pac.filter(|u| !u.trim().is_empty()) {
        let u = url.to_lowercase();
        let host = u.split("://").nth(1).unwrap_or(&u).split(['/', ':']).next().unwrap_or("");
        let local = host == "localhost" || host.starts_with("127.") || host.starts_with("192.168.") || host.starts_with("10.") || host.ends_with(".local") || !host.contains('.') || u.starts_with("file:");
        let sev = if local { Severity::Info } else { Severity::Warning };
        return f(sev, tr!("proxy.pac.title")).detail(format!("{url}\n\n{}", tr!("proxy.pac.detail"))).advice(tr!(advice));
    }
    if !servers.is_empty() {
        return f(Severity::Info, tr!("proxy.manual.title")).detail(format!("{}\n\n{}", servers.join("\n"), tr!("proxy.manual.detail"))).advice(tr!(advice));
    }
    f(Severity::Ok, tr!("proxy.ok"))
}

/// Variabili d'ambiente del proxy (valgono per i programmi a riga di comando).
#[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]
fn env_proxies() -> Vec<String> {
    ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
        .iter()
        .filter_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()).map(|v| (k.to_lowercase(), redact(&v))))
        // https_proxy e HTTPS_PROXY di solito hanno lo stesso valore: uno solo.
        .fold(Vec::<(String, String)>::new(), |mut acc, (k, v)| {
            if !acc.iter().any(|(k2, v2)| *k2 == k || *v2 == v) {
                acc.push((k, v));
            }
            acc
        })
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

/// Nasconde utente e password eventualmente scritti nell'indirizzo del proxy.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]
pub(crate) fn redact(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) if rest.contains('@') => format!("{scheme}://***@{}", rest.rsplit('@').next().unwrap_or("")),
        _ => url.to_string(),
    }
}

#[cfg(target_os = "linux")]
fn proxy() -> Option<Finding> {
    let mut servers = env_proxies();
    let mut pac = None;
    let gs = |schema: &str, key: &str| run("gsettings", &["get", schema, key]).map(|s| s.trim().trim_matches('\'').to_string()).filter(|s| !s.contains("No schema"));
    match gs("org.gnome.system.proxy", "mode").as_deref() {
        Some("manual") => {
            for kind in ["https", "http", "socks"] {
                let host = gs(&format!("org.gnome.system.proxy.{kind}"), "host").unwrap_or_default();
                if !host.is_empty() {
                    let port = gs(&format!("org.gnome.system.proxy.{kind}"), "port").unwrap_or_default();
                    servers.push(format!("{kind}: {host}:{port}"));
                }
            }
        }
        Some("auto") => pac = gs("org.gnome.system.proxy", "autoconfig-url"),
        _ => {}
    }
    if let Some(cfg) = dirs::config_dir() {
        let kde = std::fs::read_to_string(cfg.join("kioslaverc")).unwrap_or_default();
        let get = |k: &str| crate::checks::access::ini_value(&kde, "Proxy Settings", k);
        match get("ProxyType").as_deref() {
            Some("1") => servers.extend(["httpsProxy", "httpProxy", "socksProxy"].iter().filter_map(|k| get(k).filter(|v| !v.is_empty())).map(|v| redact(&v))),
            Some("2") => pac = get("Proxy Config Script"),
            _ => {}
        }
    }
    servers.dedup();
    Some(proxy_verdict(&servers, pac.as_deref()))
}

#[cfg(windows)]
fn proxy() -> Option<Finding> {
    let out = crate::util::powershell(
        r"$p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        [pscustomobject]@{ enable = [string]$p.ProxyEnable; server = [string]$p.ProxyServer; pac = [string]$p.AutoConfigURL } | ConvertTo-Json -Compress",
    )?;
    let v: serde_json::Value = serde_json::from_str(out.trim()).ok()?;
    let mut servers = env_proxies();
    if v["enable"].as_str() == Some("1")
        && let Some(s) = v["server"].as_str().filter(|s| !s.is_empty())
    {
        servers.push(redact(s));
    }
    Some(proxy_verdict(&servers, v["pac"].as_str()))
}

/// `scutil --proxy` → (proxy manuali, indirizzo PAC).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_scutil_proxy(text: &str) -> (Vec<String>, Option<String>) {
    let get = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(k).and_then(|r| r.trim_start().strip_prefix(':')).map(|v| v.trim().to_string()));
    let mut servers = Vec::new();
    for (en, host, port) in [("HTTPSEnable", "HTTPSProxy", "HTTPSPort"), ("HTTPEnable", "HTTPProxy", "HTTPPort"), ("SOCKSEnable", "SOCKSProxy", "SOCKSPort")] {
        if get(en).as_deref() == Some("1")
            && let Some(h) = get(host)
        {
            servers.push(format!("{h}:{}", get(port).unwrap_or_default()));
        }
    }
    let pac = (get("ProxyAutoConfigEnable").as_deref() == Some("1")).then(|| get("ProxyAutoConfigURLString")).flatten();
    (servers, pac)
}

#[cfg(target_os = "macos")]
fn proxy() -> Option<Finding> {
    let (mut servers, pac) = parse_scutil_proxy(&run("scutil", &["--proxy"])?);
    servers.extend(env_proxies());
    Some(proxy_verdict(&servers, pac.as_deref()))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn proxy() -> Option<Finding> {
    None
}

// ---------------------------------------------------------------------------
// Certificati radice
// ---------------------------------------------------------------------------

/// Certificati noti usati da adware o rimasti famosi per aver reso insicuro il computer.
const BAD_CERTS: &[&str] = &["superfish", "edellroot", "dsdtestprovider", "komodia", "privdog", "do_not_trust", "do not trust", "sendori", "wajam"];
/// Programmi che leggono il traffico cifrato: legittimi se li usi tu per sviluppare.
const MITM_TOOLS: &[&str] = &["mitmproxy", "fiddler", "charles proxy", "portswigger", "burp", "proxyman", "httptoolkit", "http toolkit", "zscaler", "netskope"];

pub(crate) fn cert_verdict(added: &[String], all: &[String]) -> Finding {
    let lower = |s: &String| s.to_lowercase();
    let mut bad: Vec<&String> = all.iter().chain(added).filter(|c| BAD_CERTS.iter().any(|b| lower(c).contains(b))).collect();
    bad.dedup();
    if !bad.is_empty() {
        return f(Severity::Critical, tr!("certs.bad.title"))
            .detail(format!("{}\n\n{}", bad.iter().map(|c| format!("• {c}")).collect::<Vec<_>>().join("\n"), tr!("certs.bad.detail")))
            .advice(tr!(certs_advice()))
            .advice(tr!("hosts.a_scan"));
    }
    if added.is_empty() {
        return f(Severity::Ok, tr!("certs.ok"));
    }
    let mitm = added.iter().any(|c| MITM_TOOLS.iter().any(|t| lower(c).contains(t)));
    let sev = if mitm { Severity::Warning } else { Severity::Info };
    f(sev, tr!(crate::i18n::plural("certs.added.title", added.len()), n = added.len()))
        .detail(format!("{}\n\n{}", added.iter().map(|c| format!("• {c}")).collect::<Vec<_>>().join("\n"), tr!(if mitm { "certs.mitm.detail" } else { "certs.added.detail" })))
        .advice(tr!(certs_advice()))
}

fn certs_advice() -> &'static str {
    if cfg!(windows) {
        "certs.a_win"
    } else if cfg!(target_os = "macos") {
        "certs.a_mac"
    } else {
        "certs.a_linux"
    }
}

/// Nome leggibile di un certificato dal suo soggetto ("CN=Nome, O=…").
#[allow(dead_code)]
pub(crate) fn subject_name(subject: &str) -> String {
    subject
        .split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("CN=").or_else(|| p.strip_prefix("O=")))
        .unwrap_or(subject)
        .trim_matches('"')
        .to_string()
}

#[cfg(target_os = "linux")]
fn certificates() -> Option<Finding> {
    let mut added = Vec::new();
    for d in ["/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors", "/etc/ca-certificates/trust-source/anchors"] {
        let mut stack = vec![std::path::PathBuf::from(d)];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    added.push(e.file_name().to_string_lossy().to_string());
                }
            }
        }
    }
    added.sort();
    Some(cert_verdict(&added, &[]))
}

#[cfg(windows)]
fn certificates() -> Option<Finding> {
    let out = crate::util::powershell(
        r"$u = @(Get-ChildItem 'HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
        $all = @(Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root -ErrorAction SilentlyContinue)
        [pscustomobject]@{ user = @($all | Where-Object { $u -contains $_.Thumbprint } | ForEach-Object { $_.Subject } | Select-Object -Unique); all = @($all | ForEach-Object { $_.Subject } | Select-Object -Unique) } | ConvertTo-Json -Compress",
    )?;
    let v: serde_json::Value = serde_json::from_str(out.trim()).ok()?;
    let list = |k: &str| -> Vec<String> {
        match &v[k] {
            serde_json::Value::Array(a) => a.iter().filter_map(|x| x.as_str()).map(subject_name).collect(),
            serde_json::Value::String(s) => vec![subject_name(s)],
            _ => vec![],
        }
    };
    Some(cert_verdict(&list("user"), &list("all")))
}

/// `security dump-trust-settings` → nomi dei certificati con fiducia personalizzata.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_trust_settings(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim().strip_prefix("Cert ").and_then(|r| r.split_once(':')).map(|(_, n)| n.trim().to_string())).filter(|n| !n.is_empty()).collect()
}

#[cfg(target_os = "macos")]
fn certificates() -> Option<Finding> {
    let mut added = parse_trust_settings(&run("security", &["dump-trust-settings"]).unwrap_or_default());
    added.extend(parse_trust_settings(&run("security", &["dump-trust-settings", "-d"]).unwrap_or_default()));
    added.sort();
    added.dedup();
    Some(cert_verdict(&added, &[]))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn certificates() -> Option<Finding> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_hosts() {
        let t = "127.0.0.1 localhost\n127.0.1.1 pc-marco\n::1 localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\n\
0.0.0.0 ads.example.com tracker.example.net\n192.168.1.10 nas.casa\n# 1.2.3.4 paypal.com\n0.0.0.0 update.microsoft.com\n";
        let r = analyze_hosts(t);
        assert_eq!(r.blocked, 2);
        assert_eq!(r.redirected, vec!["nas.casa → 192.168.1.10".to_string()]);
        assert_eq!(r.sensitive_blocked, vec!["update.microsoft.com".to_string()]);
        assert!(r.sensitive_redirected.is_empty());
        assert_eq!(analyze_hosts("6.6.6.6 www.paypal.com\n").sensitive_redirected, vec!["www.paypal.com → 6.6.6.6".to_string()]);
    }

    #[test]
    fn proxy() {
        assert_eq!(proxy_verdict(&[], None).severity, Severity::Ok);
        assert_eq!(proxy_verdict(&["10.0.0.1:3128".into()], None).severity, Severity::Info);
        assert_eq!(proxy_verdict(&[], Some("http://wpad.azienda.local/proxy.pac")).severity, Severity::Info);
        assert_eq!(proxy_verdict(&[], Some("https://cdn.strano-sito.xyz/p.pac")).severity, Severity::Warning);
        assert_eq!(redact("http://utente:segreta@proxy:8080"), "http://***@proxy:8080");
        let (s, pac) = parse_scutil_proxy("<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : 10.0.0.2\n  ProxyAutoConfigEnable : 0\n}");
        assert_eq!(s, vec!["10.0.0.2:8080".to_string()]);
        assert_eq!(pac, None);
    }

    #[test]
    fn certificati() {
        assert_eq!(cert_verdict(&[], &["CN=ISRG Root X1".into()]).severity, Severity::Ok);
        assert_eq!(cert_verdict(&["CA aziendale.crt".into()], &[]).severity, Severity::Info);
        assert_eq!(cert_verdict(&["mitmproxy-ca-cert.crt".into()], &[]).severity, Severity::Warning);
        assert_eq!(cert_verdict(&[], &["CN=Superfish, Inc.".into()]).severity, Severity::Critical);
        assert_eq!(subject_name("CN=DigiCert Global Root G2, OU=www.digicert.com, O=DigiCert Inc"), "DigiCert Global Root G2");
        assert_eq!(parse_trust_settings("Number of trusted certs = 1\nCert 0: Charles Proxy CA\n   Number of trust settings : 1\n"), vec!["Charles Proxy CA".to_string()]);
    }
}
