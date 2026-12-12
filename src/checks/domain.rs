//! Controllo di un dominio email: SPF, DKIM, DMARC, MX e DNSSEC.
//!
//! Senza questi record chiunque può spedire email che sembrano arrivare dal tuo dominio
//! (phishing, truffe ai clienti). Si interrogano solo record DNS pubblici, tramite DNS su
//! HTTPS (Cloudflare, poi Google).

use serde_json::Value;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Leaks, sev, title)
}

/// Selettori DKIM più usati dai servizi di posta (Google, Microsoft, Aruba, Register, Zoho…).
const DKIM_SELECTORS: &[&str] = &[
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "dkim", "mail", "smtp", "mx", "email", "zoho", "zmail",
    "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3", "mandrill", "mailjet", "sendgrid", "smtpapi", "everlytickey1", "aruba",
    "register", "ovh", "ionos", "key1", "key2", "sig1", "dkim1", "202301", "mxvault", "titan1", "hostinger",
];

/// Estrae il dominio da quello che scrive l'utente (indirizzo email, sito, dominio).
pub fn normalize(input: &str) -> Option<String> {
    let s = input.trim().to_lowercase();
    let s = s.rsplit('@').next().unwrap_or(&s);
    let s = s.trim_start_matches("https://").trim_start_matches("http://");
    let s = s.split(['/', '?', '#', ':']).next().unwrap_or("");
    let s = s.trim_start_matches("www.").trim_end_matches('.');
    let ok = s.contains('.')
        && s.len() <= 253
        && s.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    ok.then(|| s.to_string())
}

pub fn valid(input: &str) -> bool {
    normalize(input).is_some()
}

/// Risposta DNS: record trovati e firma DNSSEC verificata (flag AD).
#[derive(Default)]
struct Answer {
    records: Vec<String>,
    ad: bool,
}

fn query(name: &str, kind: &str) -> Option<Answer> {
    for base in ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"] {
        let Ok(resp) = http().get(format!("{base}?name={name}&type={kind}&do=1")).header("Accept", "application/dns-json").send() else { continue };
        let Ok(v) = resp.json::<Value>() else { continue };
        match v["Status"].as_u64() {
            Some(0) | Some(3) => {
                return Some(Answer {
                    records: v["Answer"].as_array().into_iter().flatten().filter_map(|a| a["data"].as_str()).map(|s| s.trim_matches('"').replace("\" \"", "")).collect(),
                    ad: v["AD"].as_bool() == Some(true),
                });
            }
            _ => continue,
        }
    }
    None
}

/// Valutazione del record SPF.
pub(crate) fn spf_finding(txt: &[String], has_mx: bool) -> Finding {
    let spf: Vec<&String> = txt.iter().filter(|t| t.to_lowercase().starts_with("v=spf1")).collect();
    match spf.as_slice() {
        [] => f(if has_mx { Severity::Warning } else { Severity::Info }, tr!("domain.spf.none")).detail(tr!("domain.spf.none.detail")).advice(tr!(if has_mx { "domain.spf.a1" } else { "domain.spf.a_nomail" })),
        [one] => {
            let r = one.to_lowercase();
            let all = r.split_whitespace().find(|w| w.ends_with("all")).unwrap_or("");
            match all {
                "+all" | "all" => f(Severity::Critical, tr!("domain.spf.plus")).detail(format!("{one}\n\n{}", tr!("domain.spf.plus.detail"))).advice(tr!("domain.spf.a_strict")),
                "?all" | "" => f(Severity::Warning, tr!("domain.spf.weak")).detail(format!("{one}\n\n{}", tr!("domain.spf.weak.detail"))).advice(tr!("domain.spf.a_strict")),
                "~all" => f(Severity::Ok, tr!("domain.spf.ok")).detail(format!("{one}\n\n{}", tr!("domain.spf.soft"))),
                _ => f(Severity::Ok, tr!("domain.spf.ok")).detail(one.to_string()),
            }
        }
        _ => f(Severity::Warning, tr!("domain.spf.multi")).detail(spf.iter().map(|s| format!("• {s}")).collect::<Vec<_>>().join("\n")).advice(tr!("domain.spf.a_multi")),
    }
}

/// Valore di un tag DMARC ("p=reject; rua=…").
fn tag<'a>(rec: &'a str, name: &str) -> Option<&'a str> {
    rec.split(';').map(str::trim).find_map(|p| p.split_once('=').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
}

/// Valutazione del record DMARC.
pub(crate) fn dmarc_finding(txt: &[String]) -> Finding {
    let Some(rec) = txt.iter().find(|t| t.to_lowercase().starts_with("v=dmarc1")) else {
        return f(Severity::Warning, tr!("domain.dmarc.none")).detail(tr!("domain.dmarc.none.detail")).advice(tr!("domain.dmarc.a1"));
    };
    let policy = tag(rec, "p").unwrap_or("").to_lowercase();
    let pct: u32 = tag(rec, "pct").and_then(|v| v.parse().ok()).unwrap_or(100);
    match policy.as_str() {
        "reject" | "quarantine" if pct >= 100 => f(Severity::Ok, tr!("domain.dmarc.ok", policy = policy)).detail(rec.clone()),
        "reject" | "quarantine" => f(Severity::Info, tr!("domain.dmarc.partial", pct = pct)).detail(rec.clone()).advice(tr!("domain.dmarc.a_pct")),
        _ => f(Severity::Warning, tr!("domain.dmarc.monitor")).detail(format!("{rec}\n\n{}", tr!("domain.dmarc.monitor.detail"))).advice(tr!("domain.dmarc.a_enforce")),
    }
}

pub fn check(input: &str) -> Vec<Finding> {
    let Some(domain) = normalize(input) else {
        return vec![f(Severity::Info, tr!("domain.invalid"))];
    };
    // Le richieste sono indipendenti: in parallelo.
    let (base, mx, txt, dmarc, dkim) = std::thread::scope(|s| {
        let base = s.spawn(|| query(&domain, "SOA"));
        let mx = s.spawn(|| query(&domain, "MX"));
        let txt = s.spawn(|| query(&domain, "TXT"));
        let dmarc = s.spawn(|| query(&format!("_dmarc.{domain}"), "TXT"));
        let dkim = s.spawn(|| {
            let found: Vec<&str> = std::thread::scope(|s2| {
                let hs: Vec<_> = DKIM_SELECTORS
                    .iter()
                    .map(|sel| {
                        let d = &domain;
                        s2.spawn(move || query(&format!("{sel}._domainkey.{d}"), "TXT").is_some_and(|a| a.records.iter().any(|r| r.contains("p=") || r.to_lowercase().contains("v=dkim1"))).then_some(*sel))
                    })
                    .collect();
                hs.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
            });
            found
        });
        (base.join().ok().flatten(), mx.join().ok().flatten(), txt.join().ok().flatten(), dmarc.join().ok().flatten(), dkim.join().unwrap_or_default())
    });
    let (Some(base), Some(mx), Some(txt), Some(dmarc)) = (base, mx, txt, dmarc) else {
        return vec![f(Severity::Info, tr!("domain.unavailable"))];
    };
    if base.records.is_empty() && mx.records.is_empty() && txt.records.is_empty() {
        return vec![f(Severity::Info, tr!("domain.notfound", domain = domain))];
    }
    // "0 ." (MX nullo) indica che il dominio non riceve posta.
    let has_mx = mx.records.iter().any(|r| r.split_whitespace().nth(1).is_some_and(|h| h != "."));
    let mut out = vec![
        if has_mx {
            let servers: Vec<String> = mx.records.iter().filter_map(|r| r.split_whitespace().nth(1)).map(|s| s.trim_end_matches('.').to_string()).collect();
            f(Severity::Ok, tr!("domain.mx.ok", domain = domain)).detail(servers.join(", "))
        } else {
            f(Severity::Info, tr!("domain.mx.none", domain = domain)).detail(tr!("domain.mx.none.detail"))
        },
        spf_finding(&txt.records, has_mx),
        dmarc_finding(&dmarc.records),
    ];
    if has_mx {
        out.push(if dkim.is_empty() {
            f(Severity::Info, tr!("domain.dkim.unknown")).detail(tr!("domain.dkim.unknown.detail")).advice(tr!("domain.dkim.a1"))
        } else {
            f(Severity::Ok, tr!("domain.dkim.ok")).detail(tr!("domain.dkim.selectors", list = dkim.join(", ")))
        });
    }
    out.push(if base.ad || mx.ad || txt.ad {
        f(Severity::Ok, tr!("domain.dnssec.ok"))
    } else {
        f(Severity::Info, tr!("domain.dnssec.off")).detail(tr!("domain.dnssec.off.detail")).advice(tr!("domain.dnssec.a1"))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dominio_inserito() {
        assert_eq!(normalize("Marco@MarcosBox.com").as_deref(), Some("marcosbox.com"));
        assert_eq!(normalize("https://www.studiotecnicogiannini.it/contatti").as_deref(), Some("studiotecnicogiannini.it"));
        assert_eq!(normalize("esempio"), None);
        assert_eq!(normalize("bad_domain.it"), None);
    }

    #[test]
    fn spf_e_dmarc() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(spf_finding(&s(&["v=spf1 include:_spf.google.com ~all"]), true).severity, Severity::Ok);
        assert_eq!(spf_finding(&s(&["v=spf1 include:x -all"]), true).severity, Severity::Ok);
        assert_eq!(spf_finding(&s(&["v=spf1 +all"]), true).severity, Severity::Critical);
        assert_eq!(spf_finding(&s(&["v=spf1 a mx ?all"]), true).severity, Severity::Warning);
        assert_eq!(spf_finding(&s(&["google-site-verification=x"]), true).severity, Severity::Warning);
        assert_eq!(spf_finding(&s(&["v=spf1 -all", "v=spf1 mx -all"]), true).severity, Severity::Warning);
        assert_eq!(dmarc_finding(&s(&["v=DMARC1; p=reject; rua=mailto:x@y.it"])).severity, Severity::Ok);
        assert_eq!(dmarc_finding(&s(&["v=DMARC1; p=none"])).severity, Severity::Warning);
        assert_eq!(dmarc_finding(&s(&["v=DMARC1; p=quarantine; pct=20"])).severity, Severity::Info);
        assert_eq!(dmarc_finding(&[]).severity, Severity::Warning);
    }
}
