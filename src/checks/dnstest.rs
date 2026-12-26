//! Prova pratica del DNS: funziona con qualunque DNS (server di casa come Pi-hole o AdGuard Home,
//! router, DNS impostato nel sistema, VPN), perché non guarda chi è il server ma come risponde.
//!
//! Si prendono alcuni siti di phishing dalle liste che BoxSentry scarica già (OpenPhish,
//! Phishing Army). Con un DNS non filtrato (DNS su HTTPS di Cloudflare o Google) si controlla quali
//! esistono davvero; poi si chiede al DNS del sistema: se la maggior parte non si risolve, o
//! risponde 0.0.0.0 / una pagina di blocco, il DNS blocca i siti truffa. Nessun sito viene aperto
//! e non si invia niente dell'utente: solo nomi di siti truffa pubblici.

use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::time::Duration;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Filters,
    NoFilter,
    Unclear,
}

/// Esito: verdetto, siti truffa esistenti provati, quanti il DNS ha bloccato.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    pub live: usize,
    pub blocked: usize,
}

const MAX_CANDIDATES: usize = 40;
const WANT_LIVE: usize = 16;
const MIN_LIVE: usize = 4;

pub(crate) use super::netinfo::is_sinkhole;

/// `answers`: per ogni sito truffa esistente, indirizzi veri e risposta del DNS del sistema
/// (`None` = non risolto). Un indirizzo uguale per più siti diversi e diverso da quelli veri è una
/// pagina di blocco (es. OpenDNS, CleanBrowsing).
pub(crate) fn verdict(answers: &[(Vec<String>, Option<Vec<String>>)]) -> Outcome {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for (real, got) in answers {
        let mut own: Vec<&str> = got.iter().flatten().filter(|ip| !real.contains(ip)).map(|s| s.as_str()).collect();
        own.sort_unstable();
        own.dedup();
        for ip in own {
            *seen.entry(ip).or_default() += 1;
        }
    }
    let block_page = |ip: &str| seen.get(ip).is_some_and(|n| *n >= 2);
    let blocked = answers
        .iter()
        .filter(|(_, got)| match got {
            None => true,
            Some(g) => g.is_empty() || g.iter().all(|ip| is_sinkhole(ip) || block_page(ip)),
        })
        .count();
    let n = answers.len();
    let verdict = if n < MIN_LIVE {
        Verdict::Unclear
    } else if blocked * 10 >= n * 6 {
        Verdict::Filters
    } else if blocked * 4 <= n {
        Verdict::NoFilter
    } else {
        Verdict::Unclear
    };
    Outcome { verdict, live: n, blocked }
}

fn system(host: &str) -> Option<Vec<String>> {
    let v: Vec<String> = (host, 0u16).to_socket_addrs().ok()?.filter(|a| a.is_ipv4()).map(|a| a.ip().to_string()).collect();
    (!v.is_empty()).then_some(v)
}

/// Indirizzi IPv4 secondo un DNS su HTTPS non filtrato (Cloudflare, poi Google).
fn doh(host: &str) -> Option<Vec<String>> {
    let client = http();
    for base in ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"] {
        let Ok(url) = reqwest::Url::parse_with_params(base, &[("name", host), ("type", "A")]) else { continue };
        let Ok(r) = client.get(url).header("Accept", "application/dns-json").timeout(Duration::from_secs(6)).send() else { continue };
        if !r.status().is_success() {
            continue;
        }
        let v: serde_json::Value = r.json().ok()?;
        return Some(
            v["Answer"].as_array().map(|a| a.iter().filter(|x| x["type"].as_u64() == Some(1)).filter_map(|x| x["data"].as_str().map(str::to_string)).collect()).unwrap_or_default(),
        );
    }
    None
}

fn shuffle(v: &mut [String]) {
    let mut seed = [0u8; 8];
    let _ = getrandom::fill(&mut seed);
    let mut x = u64::from_le_bytes(seed) | 1;
    for i in (1..v.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.swap(i, (x % (i as u64 + 1)) as usize);
    }
}

/// Esegue la prova (rete, qualche secondo). `None` se le liste di phishing non sono raggiungibili.
pub fn run() -> Option<Outcome> {
    let mut cands = super::link::phish_domains()?;
    shuffle(&mut cands);
    cands.truncate(MAX_CANDIDATES);
    // In parallelo, 8 alla volta: prima la verità (DoH), poi il DNS del sistema.
    let mut answers: Vec<(Vec<String>, Option<Vec<String>>)> = Vec::new();
    for chunk in cands.chunks(8) {
        if answers.len() >= WANT_LIVE {
            break;
        }
        let part: Vec<(Vec<String>, Option<Vec<String>>)> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|d| {
                    s.spawn(move || {
                        let real = doh(d).filter(|ips| !ips.is_empty() && !ips.iter().any(|ip| is_sinkhole(ip)))?;
                        Some((real, system(d)))
                    })
                })
                .collect();
            hs.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
        });
        answers.extend(part);
    }
    Some(verdict(&answers))
}

/// Risultato da mostrare nel controllo della rete.
pub(crate) fn finding(o: Option<Outcome>) -> Option<Finding> {
    let o = o?;
    match o.verdict {
        Verdict::Filters => Some(
            Finding::new(Category::Network, Severity::Ok, tr!("dnstest.ok.title")).detail(tr!("dnstest.result", blocked = o.blocked, live = o.live)),
        ),
        Verdict::NoFilter => Some(
            Finding::new(Category::Network, Severity::Info, tr!("dnstest.no.title"))
                .detail(format!("{}\n\n{}", tr!("dnstest.result", blocked = o.blocked, live = o.live), tr!("dnstest.no.detail")))
                .advice(tr!("dnstest.no.a1")),
        ),
        Verdict::Unclear => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        let real = vec!["203.0.113.5".to_string()];
        let r = |got: Vec<Option<Vec<&str>>>| verdict(&got.into_iter().map(|g| (real.clone(), g.map(|v| v.into_iter().map(String::from).collect()))).collect::<Vec<_>>());
        assert_eq!(r(vec![None, None, Some(vec!["0.0.0.0"]), None, Some(vec!["203.0.113.5"])]).verdict, Verdict::Filters);
        assert_eq!(r(vec![Some(vec!["203.0.113.5"]); 4].into_iter().chain([None]).collect()).verdict, Verdict::NoFilter);
        assert_eq!(r(vec![Some(vec!["146.112.61.106"]), Some(vec!["146.112.61.106"]), Some(vec!["146.112.61.106"]), Some(vec!["203.0.113.5"])]).verdict, Verdict::Filters);
        assert_eq!(r(vec![None, None]).verdict, Verdict::Unclear);
    }
}
