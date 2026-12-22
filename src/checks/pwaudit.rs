//! Controllo delle password esportate dal browser o dal password manager (file CSV di Chrome,
//! Edge, Brave, Firefox, Bitwarden, KeePass, 1Password, Proton Pass…): password deboli,
//! riutilizzate e già rubate. Tutto avviene sul computer: delle password rubate si invia solo
//! l'inizio dell'impronta SHA-1 a Have I Been Pwned (k-anonimato), come nel controllo singolo.
//! Le password non vengono mai mostrate né salvate.

use std::collections::BTreeMap;

use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

/// Oltre questo numero di password diverse non si interroga Have I Been Pwned.
const MAX_PWNED_LOOKUPS: usize = 3000;

pub(crate) struct Entry {
    pub site: String,
    pub user: String,
    pub password: Zeroizing<String>,
}

/// CSV secondo RFC 4180 (virgolette, virgolette raddoppiate, a capo dentro i campi). Riconosce
/// anche il punto e virgola come separatore (export di Excel in italiano).
pub(crate) fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let text = text.trim_start_matches('\u{feff}');
    let first = text.lines().next().unwrap_or("");
    let sep = if first.matches(';').count() > first.matches(',').count() { ';' } else { ',' };
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            c if c == sep => row.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|f| !f.is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn find_col(header: &[String], names: &[&str]) -> Option<usize> {
    let h: Vec<String> = header.iter().map(|c| c.trim().to_lowercase()).collect();
    names.iter().find_map(|n| h.iter().position(|c| c == n))
}

/// Voci con password dal CSV; errore se le colonne non si riconoscono.
pub(crate) fn entries(rows: &[Vec<String>]) -> Result<Vec<Entry>, String> {
    let header = rows.first().ok_or_else(|| tr!("pwaudit.err.empty"))?;
    let pw = find_col(header, &["password", "login_password", "pass", "passwort", "contraseña", "mot de passe"]).ok_or_else(|| tr!("pwaudit.err.columns"))?;
    let url = find_col(header, &["url", "login_uri", "web site", "website", "origin_url", "urls", "uri", "hostname"]);
    let name = find_col(header, &["name", "title", "account", "titolo"]);
    let user = find_col(header, &["username", "login_username", "login name", "user name", "email", "login", "user"]);
    let mut out = Vec::new();
    for r in &rows[1..] {
        let Some(p) = r.get(pw).filter(|p| !p.is_empty()) else { continue };
        let url_v = url.and_then(|i| r.get(i)).map(|s| s.trim()).unwrap_or("");
        let site = reqwest::Url::parse(url_v)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_string()))
            .or_else(|| (!url_v.is_empty()).then(|| url_v.to_string()))
            .or_else(|| name.and_then(|i| r.get(i)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "?".into());
        out.push(Entry { site, user: user.and_then(|i| r.get(i)).cloned().unwrap_or_default(), password: Zeroizing::new(p.clone()) });
    }
    Ok(out)
}

/// "marco.rossi@gmail.com" → "ma•••@gmail.com", "marcorossi" → "ma•••".
pub(crate) fn mask_user(u: &str) -> String {
    let u = u.trim();
    if u.is_empty() {
        return String::new();
    }
    let (name, domain) = u.split_once('@').map(|(a, b)| (a, Some(b))).unwrap_or((u, None));
    let head: String = name.chars().take(2).collect();
    match domain {
        Some(d) => format!("{head}•••@{d}"),
        None => format!("{head}•••"),
    }
}

fn label(e: &Entry) -> String {
    let u = mask_user(&e.user);
    if u.is_empty() { e.site.clone() } else { format!("{} ({u})", e.site) }
}

fn list(items: &[String], max: usize) -> String {
    let mut out: Vec<String> = items.iter().take(max).map(|i| format!("• {i}")).collect();
    if items.len() > max {
        out.push(format!("• … (+{})", items.len() - max));
    }
    out.join("\n")
}

/// Quante volte compare ogni impronta (in maiuscolo) negli archivi di Have I Been Pwned.
/// `None` se il servizio non risponde.
fn pwned_counts(hashes: &[String]) -> Option<BTreeMap<String, u64>> {
    let mut by_prefix: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for h in hashes.iter().take(MAX_PWNED_LOOKUPS) {
        by_prefix.entry(&h[..5]).or_default().push(&h[5..]);
    }
    let mut out = BTreeMap::new();
    let mut failures = 0;
    for (prefix, suffixes) in by_prefix {
        let body = http()
            .get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
            .header("Add-Padding", "true")
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.text());
        let Ok(body) = body else {
            failures += 1;
            if failures >= 3 {
                return None;
            }
            continue;
        };
        for line in body.lines() {
            if let Some((s, c)) = line.trim().split_once(':')
                && suffixes.iter().any(|x| x.eq_ignore_ascii_case(s))
                && let Ok(c) = c.trim().parse::<u64>()
                && c > 0
            {
                out.insert(format!("{prefix}{}", s.to_uppercase()), c);
            }
        }
    }
    Some(out)
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Leaks, sev, title)
}

pub fn check(path: &str) -> Vec<Finding> {
    let text = match std::fs::read(path) {
        Ok(b) => Zeroizing::new(String::from_utf8_lossy(&b).into_owned()),
        Err(e) => return vec![f(Severity::Info, tr!("pwaudit.err.read")).detail(e.to_string())],
    };
    let rows = parse_csv(&text);
    drop(text);
    let entries = match entries(&rows) {
        Ok(e) => e,
        Err(e) => return vec![f(Severity::Info, tr!("pwaudit.err.title")).detail(e).advice(tr!("pwaudit.how"))],
    };
    drop(rows);
    if entries.is_empty() {
        return vec![f(Severity::Info, tr!("pwaudit.err.title")).detail(tr!("pwaudit.err.empty"))];
    }
    let pwned = |hashes: &[String]| pwned_counts(hashes);
    analyze(&entries, path, pwned)
}

/// Analisi delle voci (la ricerca nelle password rubate è passata da fuori per i test).
pub(crate) fn analyze(entries: &[Entry], path: &str, pwned: impl Fn(&[String]) -> Option<BTreeMap<String, u64>>) -> Vec<Finding> {
    let mut out = Vec::new();
    // Gruppi di voci con la stessa password, identificati dall'impronta SHA-1.
    let mut groups: BTreeMap<String, Vec<&Entry>> = BTreeMap::new();
    for e in entries {
        let h = hex::encode_upper(Sha1::digest(e.password.as_bytes()));
        groups.entry(h).or_default().push(e);
    }
    let hashes: Vec<String> = groups.keys().cloned().collect();

    // Già rubate.
    match pwned(&hashes) {
        Some(found) => {
            let mut stolen: Vec<(u64, String)> = Vec::new();
            for (h, es) in &groups {
                if let Some(c) = found.get(h) {
                    for e in es {
                        stolen.push((*c, tr!("pwaudit.stolen.item", site = label(e), count = c)));
                    }
                }
            }
            stolen.sort_by_key(|b| std::cmp::Reverse(b.0));
            if !stolen.is_empty() {
                let items: Vec<String> = stolen.into_iter().map(|(_, s)| s).collect();
                out.push(
                    f(Severity::Critical, tr!(crate::i18n::plural("pwaudit.stolen.title", items.len()), n = items.len()))
                        .detail(format!("{}\n\n{}", tr!("pwaudit.stolen.detail"), list(&items, 40)))
                        .advice(tr!("pwaudit.stolen.a1"))
                        .advice(tr!("leak.2fa")),
                );
            }
        }
        None => out.push(f(Severity::Info, tr!("leak.service_down")).detail(tr!("leak.service_down.detail"))),
    }

    // Riutilizzate.
    let mut reused: Vec<(usize, String)> = groups
        .values()
        .filter(|es| {
            let mut sites: Vec<&str> = es.iter().map(|e| e.site.as_str()).collect();
            sites.sort();
            sites.dedup();
            sites.len() > 1
        })
        .map(|es| {
            let mut sites: Vec<String> = es.iter().map(|e| e.site.clone()).collect();
            sites.sort();
            sites.dedup();
            (sites.len(), tr!("pwaudit.reused.item", n = sites.len(), sites = sites.join(", ")))
        })
        .collect();
    reused.sort_by_key(|b| std::cmp::Reverse(b.0));
    if !reused.is_empty() {
        let accounts: usize = reused.iter().map(|(n, _)| n).sum();
        let items: Vec<String> = reused.into_iter().map(|(_, s)| s).collect();
        out.push(
            f(Severity::Warning, tr!(crate::i18n::plural("pwaudit.reused.title", items.len()), n = items.len(), accounts = accounts))
                .detail(format!("{}\n\n{}", tr!("pwaudit.reused.detail"), list(&items, 30)))
                .advice(tr!("pwaudit.reused.a1")),
        );
    }

    // Deboli (punteggio zxcvbn 0-1).
    let mut weak: Vec<String> = Vec::new();
    for es in groups.values() {
        let (score, _) = super::leaks::strength(&es[0].password);
        if score <= 1 {
            weak.extend(es.iter().map(|e| label(e)));
        }
    }
    weak.sort();
    if !weak.is_empty() {
        out.push(
            f(Severity::Warning, tr!(crate::i18n::plural("pwaudit.weak.title", weak.len()), n = weak.len()))
                .detail(format!("{}\n\n{}", tr!("pwaudit.weak.detail"), list(&weak, 40)))
                .advice(tr!("leak.pwstr.a1"))
                .advice(tr!("leak.pwstr.a2")),
        );
    }

    if out.iter().all(|x| x.severity < Severity::Warning) {
        out.push(f(Severity::Ok, tr!("pwaudit.ok.title")));
    }
    out.push(f(Severity::Info, tr!("pwaudit.summary", accounts = entries.len(), unique = groups.len())));
    // Il file contiene tutte le password in chiaro.
    out.push(f(Severity::Warning, tr!("pwaudit.delete.title")).detail(tr!("pwaudit.delete.detail", path = path)).advice(tr!("pwaudit.delete.a1")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "name,url,username,password,note\r\nbanca.it,https://www.banca.it/login,marco.rossi@gmail.com,password,\r\nshop,https://shop.example/,marco,\"Corr,ect\"\"Horse\nBattery\",nota\r\nforum,https://forum.example/,marco,password,\r\n";

    #[test]
    fn csv() {
        let rows = parse_csv(CHROME);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[2][3], "Corr,ect\"Horse\nBattery");
        let e = entries(&rows).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].site, "banca.it");
        assert_eq!(mask_user(&e[0].user), "ma•••@gmail.com");
        // Bitwarden e KeePass.
        let bw = parse_csv("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Posta,,,0,https://mail.example,m@x.it,Segreta123!,\n");
        assert_eq!(entries(&bw).unwrap()[0].site, "mail.example");
        let kp = parse_csv("\"Account\";\"Login Name\";\"Password\";\"Web Site\";\"Comments\"\n\"Banca\";\"marco\";\"abc\";\"\";\"\"\n");
        assert_eq!(entries(&kp).unwrap()[0].site, "Banca");
        assert!(entries(&parse_csv("a,b\n1,2\n")).is_err());
    }

    #[test]
    fn verdetti() {
        let rows = parse_csv(CHROME);
        let e = entries(&rows).unwrap();
        let hash_password = hex::encode_upper(Sha1::digest(b"password"));
        let f = analyze(&e, "/tmp/x.csv", |_| Some(BTreeMap::from([(hash_password.clone(), 52_000_000u64)])));
        let crit: Vec<&Finding> = f.iter().filter(|x| x.severity == Severity::Critical).collect();
        assert_eq!(crit.len(), 1);
        assert!(crit[0].detail.contains("banca.it") && crit[0].detail.contains("forum.example"));
        assert!(!f.iter().any(|x| x.detail.contains("Corr,ect")), "le password non vanno mai mostrate");
        assert!(f.iter().any(|x| x.severity == Severity::Warning && x.detail.contains("banca.it, forum.example")));
        // Servizio non raggiungibile: restano riutilizzo e debolezza.
        let g = analyze(&e, "/tmp/x.csv", |_| None);
        assert!(g.iter().any(|x| x.severity == Severity::Warning));
    }
}
