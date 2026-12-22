//! Test della VPN: da quale rete esce il traffico IPv4, quello IPv6 e da quale rete arrivano
//! le richieste DNS. Se una delle tre esce da una rete diversa, con la VPN accesa c'è una
//! "perdita" (leak): il tuo operatore vede i siti che visiti o il tuo vero indirizzo.
//!
//! Il resolver DNS si scopre chiedendo `whoami.akamai.net`, che risponde con l'indirizzo di chi
//! ha fatto la domanda (cioè il server DNS che stai usando davvero).

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

/// Reti dei principali DNS pubblici: usarli senza VPN non è una perdita verso l'operatore.
const PUBLIC_DNS_ASN: &[u32] = &[13335, 15169, 19281, 36692, 42, 3356, 34939, 212772, 209242, 25697];

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Net {
    pub ip: String,
    pub asn: Option<u32>,
    pub name: Option<String>,
    pub cc: Option<String>,
}

impl Net {
    fn describe(&self) -> String {
        let mut s = self.ip.clone();
        if let Some(n) = &self.name {
            s.push_str(&format!(" — {n}"));
        }
        if let Some(a) = self.asn {
            s.push_str(&format!(" (AS{a})"));
        }
        if let Some(c) = &self.cc {
            s.push_str(&format!(", {}", flag(c)));
        }
        s
    }
}

fn flag(cc: &str) -> String {
    let f: String = cc.chars().filter_map(|c| char::from_u32(0x1F1E6 + (c.to_ascii_uppercase() as u32).checked_sub('A' as u32)?)).collect();
    format!("{f} {cc}")
}

fn lookup(ip: String) -> Net {
    match super::netinfo::network_of(&ip) {
        Some((asn, name, cc)) => Net { ip, asn: Some(asn), name, cc },
        None => Net { ip, asn: None, name: None, cc: None },
    }
}

fn public_ip(url: &str) -> Option<String> {
    let t = http().get(url).send().ok()?.error_for_status().ok()?.text().ok()?;
    let t = t.trim().to_string();
    t.parse::<std::net::IpAddr>().is_ok().then_some(t)
}

/// Indirizzo con cui il server DNS in uso si presenta su Internet.
fn resolver_ip() -> Option<String> {
    use std::net::ToSocketAddrs;
    ("whoami.akamai.net", 0).to_socket_addrs().ok()?.find(|a| a.is_ipv4()).map(|a| a.ip().to_string())
}

pub fn check() -> Vec<Finding> {
    let v4 = public_ip("https://api.ipify.org").map(lookup);
    let v6 = public_ip("https://api6.ipify.org").filter(|ip| ip.contains(':')).map(lookup);
    let dns = resolver_ip().map(lookup);
    verdict(v4.as_ref(), v6.as_ref(), dns.as_ref())
}

pub(crate) fn verdict(v4: Option<&Net>, v6: Option<&Net>, dns: Option<&Net>) -> Vec<Finding> {
    let f = |sev, title| Finding::new(Category::Network, sev, title);
    let Some(v4) = v4 else {
        return vec![f(Severity::Info, tr!("vpn.offline"))];
    };
    let mut out = Vec::new();
    let mut lines = vec![tr!("vpn.line.v4", net = v4.describe())];
    if let Some(v6) = v6 {
        lines.push(tr!("vpn.line.v6", net = v6.describe()));
    } else {
        lines.push(tr!("vpn.line.nov6"));
    }
    if let Some(d) = dns {
        let known = super::netinfo::known_dns(&d.ip).map(|n| format!(" [{n}]")).unwrap_or_default();
        lines.push(tr!("vpn.line.dns", net = format!("{}{known}", d.describe())));
    }
    let different = |a: &Net, b: &Net| a.asn.is_some() && b.asn.is_some() && a.asn != b.asn;

    if let Some(v6) = v6
        && different(v4, v6)
    {
        out.push(
            f(Severity::Warning, tr!("vpn.v6leak.title"))
                .detail(tr!("vpn.v6leak.detail", v4 = v4.name.clone().unwrap_or_default(), v6 = v6.name.clone().unwrap_or_default()))
                .advice(tr!("vpn.v6leak.a1"))
                .advice(tr!("vpn.a_app")),
        );
    }
    if let Some(d) = dns
        && different(v4, d)
        && !d.asn.is_some_and(|a| PUBLIC_DNS_ASN.contains(&a))
    {
        out.push(
            f(Severity::Warning, tr!("vpn.dnsleak.title"))
                .detail(tr!("vpn.dnsleak.detail", dns = d.name.clone().unwrap_or_else(|| d.ip.clone()), net = v4.name.clone().unwrap_or_else(|| v4.ip.clone())))
                .advice(tr!("vpn.dnsleak.a1"))
                .advice(tr!("vpn.a_app")),
        );
    }
    if out.is_empty() {
        out.push(f(Severity::Ok, tr!("vpn.ok.title")).detail(tr!("vpn.ok.detail")));
    }
    out.push(f(Severity::Info, tr!("vpn.seen.title")).detail(format!("{}\n\n{}", lines.join("\n"), tr!("vpn.seen.detail"))));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(ip: &str, asn: u32, name: &str) -> Net {
        Net { ip: ip.into(), asn: Some(asn), name: Some(name.into()), cc: Some("IT".into()) }
    }

    #[test]
    fn perdite() {
        let vpn = n("185.1.1.1", 9009, "M247");
        let isp = n("79.1.1.1", 3269, "Telecom Italia");
        let isp6 = n("2a01:1::1", 3269, "Telecom Italia");
        let cf = n("172.70.1.1", 13335, "Cloudflare");
        // Tutto dalla VPN.
        let ok = verdict(Some(&vpn), None, Some(&n("185.1.1.2", 9009, "M247")));
        assert_eq!(ok[0].severity, Severity::Ok);
        // DNS dall'operatore.
        let leak = verdict(Some(&vpn), None, Some(&isp));
        assert!(leak[0].title.contains("DNS") || leak[0].severity == Severity::Warning);
        assert_eq!(leak.iter().filter(|f| f.severity == Severity::Warning).count(), 1);
        // IPv6 fuori dalla VPN.
        let v6 = verdict(Some(&vpn), Some(&isp6), Some(&cf));
        assert_eq!(v6.iter().filter(|f| f.severity == Severity::Warning).count(), 1);
        // DNS pubblico (Cloudflare) senza VPN: non è una perdita.
        assert_eq!(verdict(Some(&isp), None, Some(&cf))[0].severity, Severity::Ok);
        assert_eq!(flag("IT"), "🇮🇹 IT");
    }
}
