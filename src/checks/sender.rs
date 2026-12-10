//! Controllo di un indirizzo email sospetto (per esempio il mittente di un messaggio ricevuto).
//!
//! Controlli fatti sul computer, senza inviare nulla:
//! * nome visualizzato ("PayPal <avviso@pay-pal.xyz>") che finge di essere un'azienda;
//! * domini che imitano un marchio noto: lettere scambiate (paypa1.com), caratteri di altri
//!   alfabeti (раypal.com con la "р" cirillica), errori di battitura (amazom.it),
//!   nome del marchio dentro un dominio non ufficiale (poste-italiane-verifica.com),
//!   marchio nascosto nella parte iniziale (poste.it.accesso-sicuro.com);
//! * marchio nel nome utente di un indirizzo gratuito (assistenza.poste@gmail.com);
//! * domini di primo livello molto usati per le truffe (.top, .xyz, .zip...).
//!
//! Controlli online, con servizi gratuiti e senza chiave:
//! * elenco open source dei domini per email usa e getta (disposable-email-domains su GitHub);
//! * DNS tramite DNS-over-HTTPS di Cloudflare (Google come riserva): il dominio esiste?
//!   Può ricevere email (MX)? Ha le protezioni SPF e DMARC contro la falsificazione?
//! * data di registrazione del dominio con RDAP (rdap.org): i domini creati da pochi giorni
//!   sono tipici del phishing;
//! * segnalazioni nel database antispam StopForumSpam.

use serde_json::Value;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

/// Indirizzo scomposto: nome visualizzato (se c'è), nome utente e dominio.
#[derive(Debug, PartialEq)]
pub(crate) struct Address {
    pub display: String,
    pub local: String,
    pub domain: String,
}

/// Accetta "nome@dominio.it", "Nome Cognome <nome@dominio.it>", "mailto:nome@dominio.it".
pub(crate) fn parse(input: &str) -> Option<Address> {
    let t = input.trim();
    let (display, addr) = match (t.rfind('<'), t.rfind('>')) {
        (Some(a), Some(b)) if a < b => (t[..a].trim().trim_matches('"').trim().to_string(), t[a + 1..b].trim()),
        _ => (String::new(), t),
    };
    let addr = addr.strip_prefix("mailto:").unwrap_or(addr).trim();
    let (local, domain) = addr.rsplit_once('@')?;
    let domain = domain.trim().trim_end_matches('.').to_lowercase();
    let ok = !local.is_empty()
        && !local.contains(char::is_whitespace)
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.contains("..")
        && domain.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '-');
    ok.then(|| Address { display, local: local.to_lowercase(), domain })
}

pub fn valid(input: &str) -> bool {
    parse(input).is_some()
}

// ---------------------------------------------------------------------------
// Dati di riferimento
// ---------------------------------------------------------------------------

/// Marchi imitati spesso nel phishing: nome da cercare e domini ufficiali.
const BRANDS: &[(&str, &[&str])] = &[
    // Pagamenti e banche
    ("paypal", &["paypal.com", "paypal.it", "paypal.fr", "paypal.de", "paypal.es", "paypal-communication.com", "paypal.me"]),
    ("poste", &["poste.it", "posteitaliane.it", "postevita.it", "posteassicura.it", "postepay.it"]),
    ("posteitaliane", &["poste.it", "posteitaliane.it"]),
    ("postepay", &["poste.it", "postepay.it"]),
    ("bancoposta", &["poste.it", "bancoposta.it"]),
    ("intesasanpaolo", &["intesasanpaolo.com", "intesasanpaolo.it", "isybank.com"]),
    ("unicredit", &["unicredit.it", "unicredit.eu", "unicreditgroup.eu"]),
    ("mediolanum", &["bancamediolanum.it", "mediolanum.it", "mediolanum.com"]),
    ("fineco", &["finecobank.com", "fineco.it"]),
    ("bancobpm", &["bancobpm.it"]),
    ("credem", &["credem.it"]),
    ("nexi", &["nexi.it", "nexigroup.com"]),
    ("satispay", &["satispay.com"]),
    ("revolut", &["revolut.com"]),
    ("hype", &["hype.it"]),
    ("n26", &["n26.com"]),
    ("visa", &["visa.com", "visa.it", "visaeurope.com"]),
    ("mastercard", &["mastercard.com", "mastercard.it"]),
    ("americanexpress", &["americanexpress.com", "aexp.com"]),
    ("santander", &["santander.com", "santander.es", "santander.de", "santanderconsumer.it"]),
    ("bbva", &["bbva.com", "bbva.es"]),
    ("caixabank", &["caixabank.com", "caixabank.es"]),
    ("sparkasse", &["sparkasse.de", "sparkasse.at"]),
    ("commerzbank", &["commerzbank.de", "commerzbank.com"]),
    ("deutschebank", &["db.com", "deutsche-bank.de"]),
    ("creditagricole", &["credit-agricole.fr", "credit-agricole.it", "credit-agricole.com"]),
    ("bnpparibas", &["bnpparibas.com", "bnpparibas.fr", "bnl.it"]),
    ("societegenerale", &["societegenerale.fr", "societegenerale.com"]),
    // Enti pubblici
    ("agenziaentrate", &["agenziaentrate.gov.it", "agenziaentrate.it"]),
    ("inps", &["inps.it", "postacert.inps.gov.it"]),
    ("pagopa", &["pagopa.gov.it", "pagopa.it"]),
    ("spid", &["spid.gov.it", "agid.gov.it"]),
    ("impots", &["impots.gouv.fr"]),
    ("ameli", &["ameli.fr", "assurance-maladie.fr"]),
    ("agenciatributaria", &["agenciatributaria.es", "aeat.es"]),
    // Tecnologia e servizi online
    ("apple", &["apple.com", "icloud.com", "me.com", "mac.com", "apple.it"]),
    ("icloud", &["icloud.com", "apple.com"]),
    ("microsoft", &["microsoft.com", "outlook.com", "live.com", "hotmail.com", "office.com", "microsoftonline.com", "office365.com", "xbox.com"]),
    ("outlook", &["outlook.com", "outlook.it", "microsoft.com", "live.com"]),
    ("office365", &["office365.com", "microsoft.com", "office.com"]),
    ("google", &["google.com", "google.it", "gmail.com", "googlemail.com", "youtube.com", "accounts.google.com"]),
    ("gmail", &["gmail.com", "google.com", "googlemail.com"]),
    ("amazon", &["amazon.com", "amazon.it", "amazon.fr", "amazon.de", "amazon.es", "amazon.co.uk", "amazonaws.com", "amazonses.com", "primevideo.com"]),
    ("netflix", &["netflix.com"]),
    ("spotify", &["spotify.com"]),
    ("disneyplus", &["disneyplus.com", "disney.com"]),
    ("facebook", &["facebook.com", "facebookmail.com", "fb.com", "meta.com"]),
    ("instagram", &["instagram.com", "mail.instagram.com", "facebookmail.com", "meta.com"]),
    ("whatsapp", &["whatsapp.com", "whatsapp.net", "meta.com"]),
    ("linkedin", &["linkedin.com"]),
    ("dropbox", &["dropbox.com", "dropboxmail.com"]),
    ("adobe", &["adobe.com"]),
    ("steam", &["steampowered.com", "steamcommunity.com"]),
    ("binance", &["binance.com"]),
    ("coinbase", &["coinbase.com"]),
    ("ebay", &["ebay.com", "ebay.it", "ebay.fr", "ebay.de", "ebay.es", "ebay.co.uk"]),
    ("aliexpress", &["aliexpress.com", "aliexpress.it", "alibaba.com"]),
    ("booking", &["booking.com"]),
    ("airbnb", &["airbnb.com", "airbnb.it", "airbnb.fr", "airbnb.de", "airbnb.es"]),
    ("aruba", &["aruba.it", "staff.aruba.it", "pec.aruba.it"]),
    // Spedizioni
    ("dhl", &["dhl.com", "dhl.it", "dhl.de", "dhl.fr", "dhl.es"]),
    ("fedex", &["fedex.com"]),
    ("ups", &["ups.com"]),
    ("brt", &["brt.it"]),
    ("gls", &["gls-italy.com", "gls-group.eu", "gls-group.com", "gls-spain.es", "gls-france.com"]),
    ("sda", &["sda.it"]),
    ("laposte", &["laposte.fr", "laposte.net", "lapostemobile.fr"]),
    ("chronopost", &["chronopost.fr"]),
    ("correos", &["correos.es"]),
    ("deutschepost", &["deutschepost.de", "dhl.de"]),
    // Telefonia ed energia
    ("tim", &["tim.it", "telecomitalia.it", "timgroup.com"]),
    ("vodafone", &["vodafone.it", "vodafone.com", "vodafone.de", "vodafone.es"]),
    ("windtre", &["windtre.it"]),
    ("iliad", &["iliad.it", "iliad.fr"]),
    ("fastweb", &["fastweb.it"]),
    ("enel", &["enel.it", "enel.com", "enelenergia.it"]),
    ("eni", &["eni.com", "eniplenitude.com"]),
    ("orange", &["orange.fr", "orange.com"]),
    ("telekom", &["telekom.de", "t-online.de"]),
    ("movistar", &["movistar.es", "telefonica.com"]),
];

/// Servizi di posta gratuiti: chiunque può creare un indirizzo in pochi secondi.
const FREE_PROVIDERS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "outlook.it",
    "hotmail.com",
    "hotmail.it",
    "live.com",
    "live.it",
    "msn.com",
    "yahoo.com",
    "yahoo.it",
    "yahoo.fr",
    "yahoo.de",
    "yahoo.es",
    "ymail.com",
    "icloud.com",
    "me.com",
    "libero.it",
    "virgilio.it",
    "tiscali.it",
    "alice.it",
    "email.it",
    "inwind.it",
    "gmx.com",
    "gmx.de",
    "gmx.net",
    "gmx.fr",
    "web.de",
    "t-online.de",
    "freenet.de",
    "orange.fr",
    "wanadoo.fr",
    "free.fr",
    "laposte.net",
    "sfr.fr",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "aol.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "zoho.com",
    "tutanota.com",
    "tuta.io",
    "mail.com",
];

/// Domini di primo livello con molto phishing in proporzione agli usi legittimi.
const RISKY_TLDS: &[&str] = &[
    "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "support", "rest", "cam", "icu", "buzz", "monster", "sbs", "cfd",
    "lol", "quest", "bond", "cyou", "beauty", "hair", "skin", "mom",
];

/// Suffissi di secondo livello: "agenziaentrate.gov.it" è il dominio registrato, non "gov.it".
const SECOND_LEVEL: &[&str] = &[
    "gov.it", "edu.it", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "com.br", "co.nz", "co.za", "com.mx", "com.ar", "com.tr",
    "com.es", "gouv.fr", "co.in", "com.cn", "com.hk",
];

/// Dominio registrato: "mail.poste.it" → "poste.it", "x.agenziaentrate.gov.it" → "agenziaentrate.gov.it".
pub(crate) fn registrable(domain: &str) -> String {
    let labels: Vec<&str> = domain.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return domain.to_string();
    }
    let last2 = labels[n - 2..].join(".");
    let take = if SECOND_LEVEL.contains(&last2.as_str()) { 3 } else { 2 };
    labels[n.saturating_sub(take)..].join(".")
}

/// Nome del dominio senza suffisso: "poste-italiane.com" → "poste-italiane".
fn core(reg: &str) -> &str {
    reg.split('.').next().unwrap_or(reg)
}

fn tld(domain: &str) -> &str {
    domain.rsplit('.').next().unwrap_or("")
}

/// Il dominio è ufficiale per il marchio (anche come sottodominio: "mail.paypal.com").
fn is_official(domain: &str, official: &[&str]) -> bool {
    official.iter().any(|o| domain == *o || domain.ends_with(&format!(".{o}")))
}

/// "Scheletro" del testo: sostituisce i caratteri che si somigliano con un'unica lettera latina,
/// così "paypa1", "pаypal" (а cirillica) e "paypal" diventano uguali.
pub(crate) fn skeleton(s: &str) -> String {
    let mapped: String = s
        .to_lowercase()
        .chars()
        .map(|c| match c {
            '0' | 'о' | 'ο' | 'օ' => 'o',
            '1' | 'i' | 'ı' | 'í' | 'ì' | 'і' | 'ӏ' | '|' | 'l' | 'ⅼ' => 'l',
            '3' | 'е' | 'ё' | 'ε' | 'è' | 'é' => 'e',
            '4' | 'а' | 'α' | 'à' | 'á' | '@' => 'a',
            '5' | 'ѕ' | '$' => 's',
            '6' | 'б' => 'b',
            '7' => 't',
            '8' => 'b',
            '9' | 'ԛ' => 'q',
            'р' | 'ρ' => 'p',
            'с' | 'ϲ' => 'c',
            'у' | 'ү' => 'y',
            'х' | 'χ' => 'x',
            'ј' => 'j',
            'ԁ' => 'd',
            'һ' => 'h',
            'к' | 'κ' => 'k',
            'м' => 'm',
            'т' | 'τ' => 't',
            'ν' => 'v',
            'ω' | 'ш' => 'w',
            'п' => 'n',
            'ú' | 'ù' | 'υ' => 'u',
            'ó' | 'ò' => 'o',
            c => c,
        })
        .filter(|c| c.is_alphanumeric())
        .collect();
    mapped.replace("rn", "m").replace("vv", "w").replace("cl", "d")
}

/// Distanza di Damerau-Levenshtein (versione "optimal string alignment").
pub(crate) fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[n][m]
}

/// Un indizio trovato: gravità e spiegazione.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Signal {
    pub sev: Severity,
    pub text: String,
}

fn sig(sev: Severity, text: String) -> Signal {
    Signal { sev, text }
}

/// Marchi con nomi che sono anche nomi di persona o parole comuni: nel nome visualizzato
/// ("Tim Cook", "Ups, scusa") non bastano per parlare di imitazione.
const AMBIGUOUS: &[&str] = &["tim", "eni", "ups", "hype", "orange", "apple", "booking", "steam"];

/// Marchio con il nome più lungo presente nel testo (così "tim" non vince su "timberland").
/// Il nome deve iniziare all'inizio di una parola: "posteitaliane" e "poste italiane" sì,
/// "ups team" non contiene "steam". I nomi corti (fino a 4 lettere: "ups", "visa", "inps")
/// contano solo come parola intera.
fn brand_in(text: &str, min_len: usize, skip: &[&str]) -> Option<(&'static str, &'static [&'static str])> {
    let words: Vec<String> = text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(skeleton).collect();
    // Ogni parola, e ogni parola unita alle successive: "poste italiane" → "posteitaliane".
    let tails: Vec<String> = (0..words.len()).map(|i| words[i..].concat()).collect();
    BRANDS
        .iter()
        .filter(|(b, _)| b.len() >= min_len && !skip.contains(b))
        .filter(|(b, _)| {
            let b = skeleton(b);
            if b.len() <= 4 { words.contains(&b) } else { words.iter().any(|w| w.contains(&b)) || tails.iter().any(|t| t.starts_with(&b)) }
        })
        .max_by_key(|(b, _)| b.len())
        .map(|(b, o)| (*b, *o))
}

/// Nome leggibile del marchio: il suo primo dominio ufficiale.
fn brand_label(name: &str) -> String {
    BRANDS.iter().find(|(b, _)| *b == name).map(|(_, o)| o[0].to_string()).unwrap_or_else(|| name.to_string())
}

/// Controlli fatti sul computer, senza rete.
pub(crate) fn offline_signals(a: &Address) -> Vec<Signal> {
    let mut out = Vec::new();
    let domain = a.domain.as_str();
    let reg = registrable(domain);
    let core = core(&reg);
    let free = FREE_PROVIDERS.contains(&reg.as_str()) || FREE_PROVIDERS.contains(&domain);
    let official = if free { None } else { BRANDS.iter().find(|(_, o)| is_official(domain, o)).map(|(b, _)| *b) };

    // Caratteri non latini o punycode nel dominio: tipico degli attacchi "omografi".
    if !domain.is_ascii() || domain.split('.').any(|l| l.starts_with("xn--")) {
        out.push(sig(Severity::Critical, tr!("sender.sig.homograph", domain = domain)));
    }

    // Imitazione di un marchio nel dominio.
    let mut impersonated: Option<&str> = None;
    if let Some(b) = official {
        out.push(sig(Severity::Ok, tr!("sender.ok.official", brand = brand_label(b))));
    } else if !free {
        let core_sk = skeleton(core);
        for (brand, _) in BRANDS {
            let b_sk = skeleton(brand);
            if b_sk.len() < 4 {
                continue;
            }
            if core == *brand {
                // Stesso nome ma estensione diversa: "paypal.net", "intesasanpaolo.info".
                out.push(sig(Severity::Warning, tr!("sender.sig.other_tld", domain = domain, brand = brand_label(brand))));
            } else if core_sk == b_sk {
                // Lettere sostituite da caratteri simili: "paypa1", "arnazon", "pаypal".
                out.push(sig(Severity::Critical, tr!("sender.sig.lookalike", domain = domain, brand = brand_label(brand))));
            } else {
                let d = distance(&core_sk, &b_sk);
                let sev = match (d, b_sk.len()) {
                    (1, 6..) => Severity::Critical,
                    (2, 8..) => Severity::Warning,
                    _ => continue,
                };
                out.push(sig(sev, tr!("sender.sig.typo", domain = domain, brand = brand_label(brand))));
            }
            impersonated = Some(brand);
            break;
        }
        // Marchio nella parte iniziale: "poste.it.accesso-sicuro.com" o "paypal.com-verifica.net".
        let sub = domain.strip_suffix(reg.as_str()).unwrap_or("");
        if impersonated.is_none()
            && let Some((brand, _)) = BRANDS.iter().find(|(_, off)| off.iter().any(|o| sub.contains(&format!("{o}.")) || domain.starts_with(&format!("{o}-"))))
        {
            out.push(sig(Severity::Critical, tr!("sender.sig.brand_subdomain", domain = domain, brand = brand_label(brand))));
            impersonated = Some(brand);
        }
        // Marchio dentro un dominio non ufficiale: "poste-italiane-verifica.com".
        if impersonated.is_none()
            && let Some((brand, _)) = brand_in(core, 3, &[])
        {
            out.push(sig(Severity::Warning, tr!("sender.sig.brand_in_domain", domain = domain, brand = brand_label(brand))));
            impersonated = Some(brand);
        }
    }

    // Marchio nel nome utente di un indirizzo non ufficiale: "assistenza.poste@gmail.com".
    if impersonated.is_none()
        && official.is_none()
        && let Some((brand, off)) = brand_in(&a.local, 3, AMBIGUOUS)
        && !is_official(domain, off)
    {
        let key = if free { "sender.sig.brand_free" } else { "sender.sig.brand_local" };
        out.push(sig(Severity::Warning, tr!(key, brand = brand_label(brand), domain = domain)));
        impersonated = Some(brand);
    }

    // Nome visualizzato che finge di essere un'azienda o mostra un altro indirizzo.
    if !a.display.is_empty() {
        let shown = a.display.to_lowercase();
        let other = shown
            .split(|c: char| c.is_whitespace() || "()[]<>\"',;".contains(c))
            .find(|w| w.contains('@') && w.contains('.') && !w.ends_with(&format!("@{domain}")))
            .map(String::from);
        if let Some(other) = other {
            out.push(sig(Severity::Critical, tr!("sender.sig.display_other", shown = other, domain = domain)));
        } else if official.is_none()
            && let Some((brand, off)) = brand_in(&shown, 3, AMBIGUOUS)
            && !is_official(domain, off)
        {
            if impersonated.map(brand_label) == Some(brand_label(brand)) {
                // Nome e dominio imitano lo stesso marchio: quasi certamente phishing.
                for s in out.iter_mut().filter(|s| s.sev == Severity::Warning) {
                    s.sev = Severity::Critical;
                }
            } else {
                out.push(sig(Severity::Critical, tr!("sender.sig.display_brand", name = a.display.clone(), brand = brand_label(brand), domain = domain)));
            }
        }
    }

    if free && !out.iter().any(|s| s.sev >= Severity::Warning) {
        out.push(sig(Severity::Info, tr!("sender.sig.free", domain = reg)));
    }
    if RISKY_TLDS.contains(&tld(domain)) {
        out.push(sig(Severity::Warning, tr!("sender.sig.tld", tld = tld(domain))));
    }
    // Nome utente lungo e pieno di cifre: tipico degli indirizzi creati in massa.
    let digits = a.local.chars().filter(char::is_ascii_digit).count();
    if a.local.len() >= 12 && digits * 3 >= a.local.len() {
        out.push(sig(Severity::Info, tr!("sender.sig.random_local")));
    }
    out
}

// ---------------------------------------------------------------------------
// Controlli online
// ---------------------------------------------------------------------------

/// Esito di una richiesta DNS: risposte, dominio inesistente o servizio non raggiungibile.
enum Dns {
    Answers(Vec<String>),
    NxDomain,
    Unavailable,
}

fn dns(name: &str, kind: &str) -> Dns {
    for base in ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"] {
        let Ok(resp) = http().get(format!("{base}?name={}&type={kind}", super::leaks::encode(name))).header("Accept", "application/dns-json").send() else {
            continue;
        };
        let Ok(v) = resp.json::<Value>() else {
            continue;
        };
        match v["Status"].as_u64() {
            Some(0) => {
                return Dns::Answers(
                    v["Answer"].as_array().into_iter().flatten().filter_map(|a| a["data"].as_str()).map(|s| s.trim_matches('"').replace("\" \"", "")).collect(),
                );
            }
            Some(3) => return Dns::NxDomain,
            _ => continue,
        }
    }
    Dns::Unavailable
}

fn dns_signals(domain: &str, reg: &str, out: &mut Vec<Signal>) -> bool {
    let mx = dns(domain, "MX");
    match &mx {
        Dns::Unavailable => return false,
        Dns::NxDomain => {
            out.push(sig(Severity::Critical, tr!("sender.sig.nxdomain", domain = domain)));
            return true;
        }
        Dns::Answers(a) if a.is_empty() || a.iter().any(|r| r.trim() == "0 ." || r.trim() == "0") => {
            out.push(sig(Severity::Warning, tr!("sender.sig.no_mx", domain = domain)));
        }
        Dns::Answers(_) => out.push(sig(Severity::Ok, tr!("sender.ok.mx"))),
    }
    let spf = match dns(domain, "TXT") {
        Dns::Answers(a) => a.iter().any(|t| t.to_lowercase().starts_with("v=spf1")),
        _ => false,
    };
    let dmarc_for = |d: &str| match dns(&format!("_dmarc.{d}"), "TXT") {
        Dns::Answers(a) => a.iter().any(|t| t.to_lowercase().starts_with("v=dmarc1")),
        _ => false,
    };
    let dmarc = dmarc_for(domain) || (reg != domain && dmarc_for(reg));
    if spf && dmarc {
        out.push(sig(Severity::Ok, tr!("sender.ok.auth")));
    } else {
        out.push(sig(Severity::Info, tr!("sender.sig.no_auth", domain = domain)));
    }
    true
}

/// Data di registrazione da una risposta RDAP.
pub(crate) fn rdap_registration(v: &Value) -> Option<chrono::NaiveDate> {
    let ev = v["events"].as_array()?.iter().find(|e| e["eventAction"].as_str() == Some("registration"))?;
    let date = ev["eventDate"].as_str()?;
    chrono::NaiveDate::parse_from_str(date.get(..10)?, "%Y-%m-%d").ok()
}

fn age_signal(reg: &str, out: &mut Vec<Signal>) -> bool {
    let Ok(resp) = http().get(format!("https://rdap.org/domain/{reg}")).header("Accept", "application/rdap+json").send() else {
        return false;
    };
    if !resp.status().is_success() {
        // Molti registri (per esempio quello di .it) non offrono RDAP: nessuna informazione.
        return false;
    }
    let Some(created) = resp.json::<Value>().ok().as_ref().and_then(rdap_registration) else {
        return false;
    };
    let days = (chrono::Local::now().date_naive() - created).num_days();
    let date = created.format("%d/%m/%Y").to_string();
    out.push(match days {
        d if d < 30 => sig(Severity::Critical, tr!("sender.sig.new_domain", domain = reg, date = date, days = d.max(0))),
        d if d < 180 => sig(Severity::Warning, tr!("sender.sig.young_domain", domain = reg, date = date)),
        _ => sig(Severity::Ok, tr!("sender.ok.age", date = date)),
    });
    true
}

fn disposable_signal(domain: &str, reg: &str, out: &mut Vec<Signal>) -> bool {
    let url = "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf";
    let Ok(text) = http().get(url).send().and_then(|r| r.error_for_status()).and_then(|r| r.text()) else {
        return false;
    };
    if text.lines().map(str::trim).any(|l| l == domain || l == reg) {
        out.push(sig(Severity::Warning, tr!("sender.sig.disposable", domain = reg)));
    }
    true
}

/// Segnalazioni nel database antispam StopForumSpam: (volte segnalato, ultima volta, affidabilità).
pub(crate) fn sfs_parse(v: &Value) -> Option<(u64, String, f64)> {
    if v["success"].as_u64() != Some(1) {
        return None;
    }
    let e = &v["email"];
    let appears = e["appears"].as_u64().unwrap_or(0);
    let freq = e["frequency"].as_u64().unwrap_or(appears);
    let last = e["lastseen"].as_str().unwrap_or("").chars().take(10).collect();
    let conf = e["confidence"].as_f64().unwrap_or(0.0);
    Some((if appears > 0 { freq.max(1) } else { 0 }, last, conf))
}

fn spam_signal(email: &str, out: &mut Vec<Signal>) -> bool {
    let Ok(resp) = http().get(format!("https://api.stopforumspam.org/api?json&email={}", super::leaks::encode(email))).send() else {
        return false;
    };
    let Some((n, last, conf)) = resp.json::<Value>().ok().as_ref().and_then(sfs_parse) else {
        return false;
    };
    if n == 0 {
        out.push(sig(Severity::Ok, tr!("sender.ok.spam")));
    } else {
        let sev = if conf >= 50.0 { Severity::Critical } else { Severity::Warning };
        out.push(sig(sev, tr!("sender.sig.spam", n = n, last = last)));
    }
    true
}

// ---------------------------------------------------------------------------
// Risultato
// ---------------------------------------------------------------------------

/// Giudizio complessivo a partire dagli indizi.
pub(crate) fn verdict(signals: &[Signal]) -> Severity {
    let crit = signals.iter().filter(|s| s.sev == Severity::Critical).count();
    let warn = signals.iter().filter(|s| s.sev == Severity::Warning).count();
    match (crit, warn) {
        (c, _) if c > 0 => Severity::Critical,
        (_, w) if w >= 2 => Severity::Critical,
        (_, 1) => Severity::Warning,
        _ => Severity::Ok,
    }
}

pub fn check(input: &str) -> Vec<Finding> {
    let Some(a) = parse(input) else {
        return vec![Finding::new(Category::Leaks, Severity::Info, tr!("sender.invalid"))];
    };
    let email = format!("{}@{}", a.local, a.domain);
    let reg = registrable(&a.domain);
    let mut signals = offline_signals(&a);

    // Le richieste online partono insieme.
    let ascii = a.domain.is_ascii();
    let (mut s_dns, mut s_age, mut s_disp, mut s_spam) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (ok_dns, ok_age, ok_disp, ok_spam) = std::thread::scope(|s| {
        let h_dns = s.spawn(|| ascii && dns_signals(&a.domain, &reg, &mut s_dns));
        let h_age = s.spawn(|| ascii && age_signal(&reg, &mut s_age));
        let h_disp = s.spawn(|| disposable_signal(&a.domain, &reg, &mut s_disp));
        let h_spam = s.spawn(|| ascii && spam_signal(&email, &mut s_spam));
        (h_dns.join().unwrap_or(false), h_age.join().unwrap_or(false), h_disp.join().unwrap_or(false), h_spam.join().unwrap_or(false))
    });
    // Un dominio inesistente rende inutili gli altri controlli online.
    if s_dns.iter().any(|s| s.sev == Severity::Critical) {
        s_age.clear();
    }
    signals.extend(s_dns);
    signals.extend(s_age);
    signals.extend(s_disp);
    signals.extend(s_spam);
    let offline = ascii && !(ok_dns || ok_age || ok_disp || ok_spam);

    let sev = verdict(&signals);
    let mut problems: Vec<&Signal> = signals.iter().filter(|s| s.sev != Severity::Ok).collect();
    problems.sort_by_key(|s| std::cmp::Reverse(s.sev));
    let mut lines: Vec<String> = problems.iter().map(|s| format!("• {}", s.text)).collect();
    lines.extend(signals.iter().filter(|s| s.sev == Severity::Ok).map(|s| format!("✓ {}", s.text)));
    if offline {
        lines.push(format!("ⓘ {}", tr!("sender.offline")));
    }
    let detail = lines.join("\n");

    let finding = match sev {
        Severity::Critical => Finding::new(Category::Leaks, Severity::Critical, tr!("sender.title.danger", email = email))
            .detail(detail)
            .advice(tr!("sender.a.no_click"))
            .advice(tr!("sender.a.no_data"))
            .advice(tr!("sender.a.official"))
            .advice(tr!("sender.a.report"))
            .advice(tr!("sender.a.already")),
        Severity::Warning => Finding::new(Category::Leaks, Severity::Warning, tr!("sender.title.suspect", email = email))
            .detail(detail)
            .advice(tr!("sender.a.no_click"))
            .advice(tr!("sender.a.official"))
            .advice(tr!("sender.a.report")),
        _ => {
            let f = Finding::new(Category::Leaks, if problems.is_empty() { Severity::Ok } else { Severity::Info }, tr!("sender.title.ok", email = email))
                .detail(detail);
            f.advice(tr!("sender.a.spoof")).advice(tr!("sender.a.links"))
        }
    };
    vec![finding]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worst(input: &str) -> Severity {
        crate::i18n::set("it");
        let a = parse(input).expect("indirizzo valido");
        verdict(&offline_signals(&a))
    }

    #[test]
    fn analisi_indirizzo() {
        assert_eq!(
            parse("PayPal Assistenza <Avviso@Pay-Pal.XYZ>"),
            Some(Address { display: "PayPal Assistenza".into(), local: "avviso".into(), domain: "pay-pal.xyz".into() })
        );
        assert_eq!(parse("mailto:a@b.it").map(|a| a.domain), Some("b.it".into()));
        assert!(parse("ciao").is_none());
        assert!(parse("a@b").is_none());
        assert!(parse("a b@c.it").is_none());
        assert!(valid("\"Mario\" <mario@esempio.it>"));
    }

    #[test]
    fn dominio_registrato() {
        assert_eq!(registrable("mail.poste.it"), "poste.it");
        assert_eq!(registrable("pec.agenziaentrate.gov.it"), "agenziaentrate.gov.it");
        assert_eq!(registrable("shop.amazon.co.uk"), "amazon.co.uk");
        assert_eq!(registrable("esempio.it"), "esempio.it");
    }

    #[test]
    fn somiglianze() {
        assert_eq!(skeleton("paypa1"), skeleton("paypal"));
        assert_eq!(skeleton("pаypal"), skeleton("paypal")); // "а" cirillica
        assert_eq!(skeleton("arnazon"), skeleton("amazon"));
        assert_eq!(distance("amazom", "amazon"), 1);
        assert_eq!(distance("ntelfix", "netflix"), 2);
        assert_eq!(distance("netlfix", "netflix"), 1);
    }

    #[test]
    fn indirizzi_ufficiali() {
        assert_eq!(worst("service@paypal.it"), Severity::Ok);
        assert_eq!(worst("noreply@notifiche.poste.it"), Severity::Ok);
        assert_eq!(worst("PayPal <service@mail.paypal.com>"), Severity::Ok);
        assert_eq!(worst("mario.rossi@esempio.it"), Severity::Ok);
        assert_eq!(worst("Mario Rossi <mario.rossi@gmail.com>"), Severity::Ok);
        // Indirizzi normali che contengono parole simili a un marchio.
        assert_eq!(worst("info@timberland.com"), Severity::Ok);
        assert_eq!(worst("ufficio@studiotecnico.it"), Severity::Ok);
        assert_eq!(worst("Tim Cook <tim@apple.com>"), Severity::Ok);
        assert_eq!(worst("Tim Rossi <tim@gmail.com>"), Severity::Ok);
        assert_eq!(worst("Ups team <info@esempio.it>"), Severity::Ok);
        assert_eq!(worst("info@upstream.it"), Severity::Ok);
        assert_eq!(worst("support@stream.com"), Severity::Ok);
    }

    #[test]
    fn indirizzi_falsi() {
        assert_eq!(worst("service@paypa1.com"), Severity::Critical);
        assert_eq!(worst("service@pаypal.com"), Severity::Critical); // cirillico
        assert_eq!(worst("info@amazom.it"), Severity::Critical);
        assert_eq!(worst("avviso@poste.it.accesso-sicuro.com"), Severity::Critical);
        assert_eq!(worst("PayPal <avviso@servizio-clienti.com>"), Severity::Critical);
        assert_eq!(worst("\"service@paypal.com\" <x@y-z.com>"), Severity::Critical);
        assert!(worst("assistenza.poste@gmail.com") >= Severity::Warning);
        assert!(worst("verifica@poste-italiane-sicurezza.com") >= Severity::Warning);
        assert!(worst("info@offerte-banca.top") >= Severity::Warning);
        assert_eq!(worst("DHL <tracking@dhl-consegne.top>"), Severity::Critical);
        assert_eq!(worst("Intesa Sanpaolo <avvisi@intesa-sanpaolo-sicurezza.com>"), Severity::Critical);
    }

    #[test]
    fn risposte_dei_servizi() {
        let rdap = serde_json::json!({"events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}, {"eventAction": "registration", "eventDate": "2024-05-17T10:00:00Z"}]});
        assert_eq!(rdap_registration(&rdap), chrono::NaiveDate::from_ymd_opt(2024, 5, 17));
        let sfs = serde_json::json!({"success": 1, "email": {"value": "x@y.com", "appears": 1, "frequency": 12, "lastseen": "2026-11-30 08:00:00", "confidence": 93.2}});
        assert_eq!(sfs_parse(&sfs), Some((12, "2026-11-30".to_string(), 93.2)));
        let clean = serde_json::json!({"success": 1, "email": {"value": "x@y.com", "appears": 0, "frequency": 0}});
        assert_eq!(sfs_parse(&clean).map(|r| r.0), Some(0));
    }
}
