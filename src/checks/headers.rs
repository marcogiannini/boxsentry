//! Analisi di un'email sospetta a partire dal messaggio originale (intestazioni complete e, se
//! c'è, il testo): da quale server è partita davvero, se ha superato i controlli SPF, DKIM e
//! DMARC del server che l'ha ricevuta, se le risposte vanno a un indirizzo diverso dal
//! mittente, e quali link contiene. I link non vengono mai aperti.

use crate::model::{Category, Finding, Severity};
use crate::tr;

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Message {
    /// Intestazioni (nome in minuscolo, valore), nell'ordine del messaggio.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Message {
    fn first(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }
}

/// Divide il messaggio in intestazioni (con le righe di continuazione riunite) e testo.
pub(crate) fn parse(text: &str) -> Message {
    let text = text.replace("\r\n", "\n");
    let mut m = Message::default();
    let mut lines = text.lines();
    let mut in_headers = true;
    let mut body = Vec::new();
    for line in lines.by_ref() {
        if !in_headers {
            body.push(line);
            continue;
        }
        if line.trim().is_empty() {
            if !m.headers.is_empty() {
                in_headers = false;
            }
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !m.headers.is_empty() {
            let last = m.headers.last_mut().expect("non vuoto");
            last.1.push(' ');
            last.1.push_str(line.trim());
            continue;
        }
        match line.split_once(':') {
            Some((name, value)) if !name.is_empty() && !name.contains(' ') && name.is_ascii() => {
                m.headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
            }
            _ => {
                // Non è un'intestazione: è stato incollato solo il testo.
                in_headers = false;
                body.push(line);
            }
        }
    }
    m.body = body.join("\n");
    m
}

/// Indirizzo email contenuto in un'intestazione ("Nome <a@b.it>" o "a@b.it").
pub(crate) fn address(value: &str) -> Option<String> {
    let v = value.trim();
    let inner = match (v.rfind('<'), v.rfind('>')) {
        (Some(a), Some(b)) if b > a => &v[a + 1..b],
        _ => v,
    };
    let addr = inner.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    (addr.contains('@') && !addr.contains(' ')).then_some(addr)
}

fn domain(addr: &str) -> String {
    super::link::registrable(addr.rsplit('@').next().unwrap_or(""))
}

/// Esito di SPF, DKIM e DMARC dall'intestazione Authentication-Results del server che ha
/// ricevuto il messaggio (la prima, cioè la più recente).
pub(crate) fn auth_results(m: &Message) -> Vec<(&'static str, String)> {
    let Some(v) = m.first("authentication-results").or_else(|| m.first("arc-authentication-results")) else { return vec![] };
    let low = v.to_ascii_lowercase();
    let mut out = Vec::new();
    for key in ["spf", "dkim", "dmarc"] {
        let pat = format!("{key}=");
        let mut found = None;
        let mut from = 0;
        while let Some(i) = low[from..].find(&pat) {
            let at = from + i;
            // "spf=" deve iniziare una parola (non "header.spf=…").
            let ok_start = at == 0 || (!low.as_bytes()[at - 1].is_ascii_alphanumeric() && low.as_bytes()[at - 1] != b'.');
            if ok_start {
                let res: String = low[at + pat.len()..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
                found = Some(res);
                break;
            }
            from = at + pat.len();
        }
        if let Some(r) = found {
            out.push((key, r));
        }
    }
    out
}

/// Primo server da cui è partito il messaggio (l'ultima intestazione Received).
pub(crate) fn origin(m: &Message) -> Option<String> {
    let last = m.all("received").into_iter().last()?;
    let from = last.strip_prefix("from ").or_else(|| last.find(" from ").map(|i| &last[i + 6..]))?;
    let host = from.split_whitespace().next().unwrap_or("").to_string();
    // Indirizzo IP tra parentesi quadre, se c'è.
    let ip = from.find('[').and_then(|a| from[a + 1..].find(']').map(|b| from[a + 1..a + 1 + b].to_string()));
    let ip = ip.map(|i| i.trim_start_matches("IPv6:").to_string());
    Some(match ip {
        Some(ip) if !host.contains(&ip) => format!("{host} [{ip}]"),
        _ => host,
    })
}

/// Decodifica il "quoted-printable" più comune (a capo morbidi e "=3D"), per trovare i link.
fn soft_decode(body: &str) -> String {
    body.replace("=\n", "").replace("=3D", "=").replace("=3d", "=").replace("=20", " ").replace("&amp;", "&")
}

/// Link nel testo (al massimo 30, senza doppioni).
pub(crate) fn links(body: &str) -> Vec<String> {
    let text = soft_decode(body);
    let mut out: Vec<String> = Vec::new();
    let mut from = 0;
    let low = text.to_ascii_lowercase();
    while let Some(i) = low[from..].find("http") {
        let at = from + i;
        let rest = &text[at..];
        if rest.to_ascii_lowercase().starts_with("http://") || rest.to_ascii_lowercase().starts_with("https://") {
            let end = rest.find(|c: char| c.is_whitespace() || "\"'<>()[]{}".contains(c)).unwrap_or(rest.len());
            let url = rest[..end].trim_end_matches(['.', ',', ';', ':', '!', '?']).to_string();
            if !out.contains(&url) {
                out.push(url);
            }
            if out.len() >= 30 {
                break;
            }
            from = at + end.max(4);
        } else {
            from = at + 4;
        }
    }
    out
}

/// Link il cui testo visibile mostra un sito diverso da quello dove porta davvero
/// (`<a href="https://truffa.example">https://www.poste.it</a>`).
pub(crate) fn mismatched_links(body: &str) -> Vec<(String, String)> {
    let text = soft_decode(body);
    let low = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = low[from..].find("<a ") {
        let at = from + i;
        from = at + 3;
        let Some(close) = low[at..].find('>') else { break };
        let tag = &text[at..at + close];
        let Some(h) = tag.to_ascii_lowercase().find("href=") else { continue };
        let val = tag[h + 5..].trim_start_matches(['"', '\'']);
        let href: String = val.chars().take_while(|c| *c != '"' && *c != '\'' && !c.is_whitespace()).collect();
        let Some(end) = low[at + close..].find("</a>") else { continue };
        let visible = strip_tags(&text[at + close + 1..at + close + end]);
        let visible = visible.trim();
        let (Some(real), Some(shown)) = (super::link::normalize(&href), super::link::normalize(visible)) else { continue };
        if !visible.contains('.') || visible.contains(' ') {
            continue;
        }
        let (Some(rh), Some(sh)) = (real.host_str(), shown.host_str()) else { continue };
        if super::link::registrable(rh) != super::link::registrable(sh) {
            out.push((visible.to_string(), href));
        }
    }
    out
}

fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in s.chars() {
        match c {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(c),
            _ => {}
        }
    }
    out
}

pub fn valid(input: &str) -> bool {
    input.trim().len() > 10
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Leaks, sev, title)
}

/// Analisi completa (il controllo del mittente usa anche i servizi online di [`super::sender`]).
pub fn check(input: &str) -> Vec<Finding> {
    let m = parse(input);
    let mut out = analyze(&m);
    if let Some(from) = m.first("from")
        && super::sender::valid(from)
    {
        out.extend(super::sender::check(from));
    }
    out
}

/// Parte dell'analisi che non usa la rete.
pub(crate) fn analyze(m: &Message) -> Vec<Finding> {
    let mut out = Vec::new();
    let from = m.first("from").and_then(address);
    if from.is_none() {
        out.push(f(Severity::Info, tr!("headers.missing.title")).detail(tr!("headers.missing.detail")).advice(tr!("headers.how")));
    }

    // SPF, DKIM e DMARC.
    let auth = auth_results(m);
    if !auth.is_empty() {
        let get = |k: &str| auth.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str()).unwrap_or("none");
        let (spf, dkim, dmarc) = (get("spf"), get("dkim"), get("dmarc"));
        let summary = tr!("headers.auth.summary", spf = spf, dkim = dkim, dmarc = dmarc);
        let bad = |r: &str| matches!(r, "fail" | "softfail" | "permerror" | "temperror" | "neutral");
        if dmarc == "fail" || (bad(spf) && bad(dkim)) {
            out.push(f(Severity::Critical, tr!("headers.auth.fail.title")).detail(format!("{summary}\n\n{}", tr!("headers.auth.fail.detail"))).advice(tr!("headers.a_dont")));
        } else if bad(spf) || bad(dkim) || (dmarc == "none" && spf != "pass" && dkim != "pass") {
            out.push(f(Severity::Warning, tr!("headers.auth.weak.title")).detail(format!("{summary}\n\n{}", tr!("headers.auth.weak.detail"))).advice(tr!("headers.a_check")));
        } else if dmarc == "pass" || (spf == "pass" && dkim == "pass") {
            out.push(f(Severity::Ok, tr!("headers.auth.ok.title")).detail(format!("{summary}\n\n{}", tr!("headers.auth.ok.detail"))));
        } else {
            out.push(f(Severity::Info, tr!("headers.auth.partial.title")).detail(summary));
        }
    } else if from.is_some() {
        out.push(f(Severity::Info, tr!("headers.auth.none.title")).detail(tr!("headers.auth.none.detail")).advice(tr!("headers.how")));
    }

    // Risposte verso un altro indirizzo.
    if let (Some(fr), Some(rt)) = (&from, m.first("reply-to").and_then(address))
        && domain(fr) != domain(&rt)
    {
        out.push(f(Severity::Warning, tr!("headers.replyto.title")).detail(tr!("headers.replyto.detail", from = fr, reply = rt)).advice(tr!("headers.a_dont")));
    }
    // Mittente "tecnico" (Return-Path) diverso: normale per newsletter e servizi di invio.
    if let (Some(fr), Some(rp)) = (&from, m.first("return-path").and_then(address))
        && domain(fr) != domain(&rp)
    {
        out.push(f(Severity::Info, tr!("headers.returnpath.title")).detail(tr!("headers.returnpath.detail", from = fr, rp = rp)));
    }

    // Percorso.
    let hops = m.all("received").len();
    if let Some(o) = origin(m) {
        let mut detail = tr!("headers.origin.detail", origin = o, hops = hops);
        if let Some(d) = m.first("date") {
            detail.push('\n');
            detail.push_str(&tr!("headers.date", date = d));
        }
        if let Some(x) = m.first("x-mailer").or_else(|| m.first("user-agent")) {
            detail.push('\n');
            detail.push_str(&tr!("headers.mailer", mailer = x));
        }
        out.push(f(Severity::Info, tr!("headers.origin.title")).detail(detail));
    }

    // Link nel testo.
    let mismatched = mismatched_links(&m.body);
    if !mismatched.is_empty() {
        let list: Vec<String> = mismatched.iter().take(10).map(|(shown, real)| tr!("headers.mismatch.item", shown = shown, real = short(real))).collect();
        out.push(f(Severity::Critical, tr!("headers.mismatch.title")).detail(list.join("\n")).advice(tr!("headers.a_dont")));
    }
    let urls = links(&m.body);
    if !urls.is_empty() {
        let mut suspicious = Vec::new();
        let mut domains: Vec<String> = Vec::new();
        for u in &urls {
            let Some(url) = super::link::normalize(u) else { continue };
            let a = super::link::analyze(&url);
            if !domains.contains(&a.domain) {
                domains.push(a.domain.clone());
            }
            let mut why = Vec::new();
            if let Some((b, _)) = &a.brand {
                why.push(tr!("headers.links.brand", brand = b));
            }
            if a.punycode {
                why.push(tr!("headers.links.puny"));
            }
            if a.ip_host {
                why.push(tr!("headers.links.ip"));
            }
            if a.userinfo {
                why.push(tr!("headers.links.at"));
            }
            if a.shortener {
                why.push(tr!("headers.links.short"));
            }
            if !why.is_empty() {
                suspicious.push(format!("• {} — {}", short(u), why.join(", ")));
            }
        }
        if !suspicious.is_empty() {
            out.push(
                f(Severity::Warning, tr!(crate::i18n::plural("headers.links.bad", suspicious.len()), n = suspicious.len()))
                    .detail(suspicious.join("\n"))
                    .advice(tr!("headers.a_dont"))
                    .advice(tr!("headers.links.a_tool")),
            );
        }
        domains.sort();
        out.push(
            f(Severity::Info, tr!(crate::i18n::plural("headers.links.list", urls.len()), n = urls.len()))
                .detail(tr!("headers.links.domains", list = domains.join(", ")))
                .advice(tr!("headers.links.a_tool")),
        );
    }
    out
}

fn short(s: &str) -> String {
    if s.chars().count() > 90 { format!("{}…", s.chars().take(90).collect::<String>()) } else { s.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &str = "Delivered-To: marco@example.org\r\nReceived: by 2002:a05:6000:1:b0:1 with SMTP id x;\r\n        Tue, 15 Dec 2026 10:00:00 -0800\r\nAuthentication-Results: mx.google.com;\r\n       spf=softfail (google.com: domain of transitioning avviso@poste.it does not designate 185.1.2.3 as permitted sender) smtp.mailfrom=avviso@poste.it;\r\n       dkim=none; dmarc=fail (p=REJECT sp=REJECT dis=QUARANTINE) header.from=poste.it\r\nReceived: from mail.truffa.example (mail.truffa.example [185.1.2.3])\r\n        by mx.google.com with ESMTP id y\r\nFrom: \"Poste Italiane\" <avviso@poste.it>\r\nReply-To: assistenza@gmail.com\r\nReturn-Path: <bounce@truffa.example>\r\nSubject: Il tuo conto è bloccato\r\nDate: Tue, 15 Dec 2026 19:00:00 +0100\r\n\r\n<p>Accedi qui: <a href=\"https://poste-verifica.example/login\">https://www.poste.it/accesso</a></p>\r\nOppure https://bit.ly/abc123.\r\n";

    #[test]
    fn intestazioni() {
        let m = parse(MSG);
        assert_eq!(m.first("from"), Some("\"Poste Italiane\" <avviso@poste.it>"));
        assert_eq!(address(m.first("from").unwrap()).as_deref(), Some("avviso@poste.it"));
        let auth = auth_results(&m);
        assert_eq!(auth, vec![("spf", "softfail".to_string()), ("dkim", "none".to_string()), ("dmarc", "fail".to_string())]);
        assert_eq!(origin(&m).as_deref(), Some("mail.truffa.example [185.1.2.3]"));
        assert_eq!(m.all("received").len(), 2);
        assert!(m.body.contains("Accedi qui"));
    }

    #[test]
    fn link_nel_testo() {
        let m = parse(MSG);
        let l = links(&m.body);
        assert!(l.contains(&"https://poste-verifica.example/login".to_string()));
        assert!(l.contains(&"https://bit.ly/abc123".to_string()));
        let mm = mismatched_links(&m.body);
        assert_eq!(mm, vec![("https://www.poste.it/accesso".to_string(), "https://poste-verifica.example/login".to_string())]);
    }

    #[test]
    fn verdetti() {
        let f = analyze(&parse(MSG));
        let titles: Vec<Severity> = f.iter().map(|x| x.severity).collect();
        assert!(titles.contains(&Severity::Critical)); // DMARC fallito e link camuffato
        assert!(f.iter().any(|x| x.severity == Severity::Warning && x.detail.contains("assistenza@gmail.com")));
        // Solo il testo, senza intestazioni.
        let only_body = analyze(&parse("Ciao, guarda qui https://example.org/x"));
        assert!(only_body.iter().any(|x| x.severity == Severity::Info));
        let ok = parse("From: a@b.it\nAuthentication-Results: mx; spf=pass smtp.mailfrom=b.it; dkim=pass header.d=b.it; dmarc=pass header.from=b.it\n\nciao");
        assert_eq!(analyze(&ok).iter().filter(|x| x.severity == Severity::Ok).count(), 1);
    }
}
