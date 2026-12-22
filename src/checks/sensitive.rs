//! Documenti sensibili dimenticati: scansioni di documenti d'identità, file con dati bancari,
//! export di password e chiavi private lasciati in chiaro in Download, Desktop, Documenti e
//! Immagini. Si guarda il nome dei file e, per i file di testo piccoli, il contenuto. Tutto
//! resta sul computer e i dati trovati non vengono mai mostrati.

use std::path::{Path, PathBuf};

use crate::model::{Category, Finding, Severity};
use crate::tr;

const MAX_ENTRIES: usize = 60_000;
const MAX_DEPTH: usize = 5;
const MAX_TEXT_FILES: usize = 1500;
const MAX_TEXT_SIZE: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Identity,
    Finance,
    Secret,
}

/// Parole nel nome del file (già in minuscolo, senza accenti e con spazi al posto di _ - .).
const IDENTITY: &[&str] = &[
    "carta identita", "carta d identita", "cartaidentita", "documento identita", "documento di identita", "passaporto", "patente", "permesso di soggiorno",
    "codice fiscale", "tessera sanitaria", "passport", "driving licen", "drivers licen", "driver licen", "id card", "identity card", "personalausweis",
    "reisepass", "fuhrerschein", "pasaporte", "carnet de conducir", "carte d identite", "carte identite", "permis de conduire", "dni ", "nie ", "cie ",
];
const FINANCE: &[&str] = &[
    "iban", "estratto conto", "busta paga", "buste paga", "cedolino", "modello 730", "730 precompilato", "certificazione unica", "bank statement", "payslip",
    "kontoauszug", "lohnabrechnung", "releve bancaire", "bulletin de paie", "extracto bancario", "nomina ", "carta di credito", "credit card",
];
const SECRET: &[&str] = &[
    "password", "passwords", "passwort", "contrasena", "mot de passe", "credenziali", "credentials", "recovery code", "codici di backup", "codici di recupero",
    "backup codes", "seed phrase", "mnemonic", "private key", "chiave privata", "recovery key", "chiave di ripristino", "bitlocker recovery",
];

/// Estensioni già cifrate (archivi di password, contenitori): non sono un problema.
const ENCRYPTED: &[&str] = &["kdbx", "kdb", "gpg", "pgp", "age", "1pux", "hc", "tc", "aes", "axx"];

pub(crate) fn normalize(name: &str) -> String {
    let mut s = String::with_capacity(name.len() + 2);
    s.push(' ');
    for c in name.to_lowercase().chars() {
        let c = match c {
            'à' | 'á' | 'â' | 'ä' => 'a',
            'è' | 'é' | 'ê' | 'ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' => 'i',
            'ò' | 'ó' | 'ô' | 'ö' => 'o',
            'ù' | 'ú' | 'û' | 'ü' => 'u',
            'ñ' => 'n',
            '_' | '-' | '.' | '\'' | '’' | '(' | ')' | '[' | ']' => ' ',
            c => c,
        };
        if c == ' ' && s.ends_with(' ') {
            continue;
        }
        s.push(c);
    }
    s.push(' ');
    s
}

/// Tipo di dato sensibile suggerito dal nome del file.
pub(crate) fn by_name(file_name: &str) -> Option<Kind> {
    let ext = Path::new(file_name).extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    if ENCRYPTED.contains(&ext.as_str()) {
        return None;
    }
    let n = normalize(file_name);
    // La parola deve iniziare dopo uno spazio ("patente" sì, "brevettopatente" no).
    let has = |words: &[&str]| words.iter().any(|w| n.contains(&format!(" {w}")));
    if has(SECRET) {
        Some(Kind::Secret)
    } else if has(IDENTITY) {
        Some(Kind::Identity)
    } else if has(FINANCE) {
        Some(Kind::Finance)
    } else {
        None
    }
}

/// IBAN valido (controllo modulo 97) in un testo.
pub(crate) fn has_iban(text: &str) -> bool {
    let compact: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    let n = compact.len();
    let mut i = 0;
    while i + 15 <= n {
        if compact[i].is_ascii_uppercase() && compact[i + 1].is_ascii_uppercase() && compact[i + 2].is_ascii_digit() && compact[i + 3].is_ascii_digit() {
            let cc: String = compact[i..i + 2].iter().collect();
            if let Some(len) = iban_length(&cc)
                && i + len <= n
            {
                let cand: String = compact[i..i + len].iter().collect();
                if cand.chars().all(|c| c.is_ascii_alphanumeric()) && iban_ok(&cand) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Lunghezza dell'IBAN nei paesi più comuni (con meno lunghezze possibili, meno falsi allarmi).
fn iban_length(cc: &str) -> Option<usize> {
    Some(match cc {
        "IT" | "SM" | "FR" | "MC" | "GR" => 27,
        "DE" | "GB" | "IE" => 22,
        "ES" | "SE" | "RO" => 24,
        "CH" | "LI" => 21,
        "AT" | "LU" => 20,
        "NL" => 18,
        "BE" => 16,
        "PT" => 25,
        "PL" => 28,
        _ => return None,
    })
}

fn iban_ok(iban: &str) -> bool {
    let rearranged = format!("{}{}", &iban[4..], &iban[..4]);
    let mut rem: u32 = 0;
    for c in rearranged.chars() {
        let v = if c.is_ascii_digit() { c as u32 - '0' as u32 } else if c.is_ascii_uppercase() { c as u32 - 'A' as u32 + 10 } else { return false };
        for d in v.to_string().chars() {
            rem = (rem * 10 + (d as u32 - '0' as u32)) % 97;
        }
    }
    rem == 1
}

/// Numero di carta di pagamento (13-19 cifre, controllo di Luhn, prefisso dei circuiti).
pub(crate) fn has_card(text: &str) -> bool {
    let mut digits = String::new();
    let flush = |d: &str| -> bool {
        (13..=19).contains(&d.len()) && matches!(d.as_bytes()[0], b'3' | b'4' | b'5' | b'6') && luhn(d) && !d.chars().all(|c| c == d.as_bytes()[0] as char)
    };
    for c in text.chars().chain(std::iter::once('x')) {
        if c.is_ascii_digit() {
            digits.push(c);
        } else if c == ' ' || c == '-' {
            if digits.len() > 19 {
                digits.clear();
            }
        } else {
            if flush(&digits) {
                return true;
            }
            digits.clear();
        }
    }
    false
}

fn luhn(d: &str) -> bool {
    let mut sum = 0;
    for (i, c) in d.chars().rev().enumerate() {
        let mut v = c as u32 - '0' as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// Codice fiscale italiano (struttura e carattere di controllo).
pub(crate) fn has_codice_fiscale(text: &str) -> bool {
    const ODD: [u32; 36] = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23];
    let up = text.to_uppercase();
    let b: Vec<char> = up.chars().collect();
    for w in b.windows(16) {
        let pattern = "LLLLLLNNLNNLNNNL";
        if !w.iter().zip(pattern.chars()).all(|(c, p)| if p == 'L' { c.is_ascii_uppercase() } else { c.is_ascii_digit() }) {
            continue;
        }
        let mut sum = 0;
        for (i, c) in w[..15].iter().enumerate() {
            let idx = if c.is_ascii_digit() { *c as usize - '0' as usize } else { *c as usize - 'A' as usize + 10 };
            sum += if i % 2 == 0 { ODD[idx] } else if c.is_ascii_digit() { *c as u32 - '0' as u32 } else { *c as u32 - 'A' as u32 };
        }
        if (b'A' + (sum % 26) as u8) as char == w[15] {
            return true;
        }
    }
    false
}

/// Tipo di dato sensibile trovato nel testo di un file.
pub(crate) fn by_content(text: &str) -> Option<Kind> {
    if text.contains("PRIVATE KEY-----") && !text.contains("ENCRYPTED") {
        return Some(Kind::Secret);
    }
    let first = text.lines().next().unwrap_or("").to_lowercase();
    if (first.contains("password") || first.contains("login_password")) && first.contains(',') && text.lines().count() > 2 {
        return Some(Kind::Secret);
    }
    if has_card(text) || has_iban(text) {
        return Some(Kind::Finance);
    }
    if has_codice_fiscale(text) {
        return Some(Kind::Identity);
    }
    None
}

fn is_text(p: &Path) -> bool {
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| matches!(e.to_lowercase().as_str(), "txt" | "csv" | "md" | "json" | "log" | "ini" | "conf" | "pem" | "key" | "tsv"))
}

fn folders() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = [dirs::download_dir(), dirs::desktop_dir(), dirs::document_dir(), dirs::picture_dir()].into_iter().flatten().collect();
    // Su Linux senza user-dirs.dirs le cartelle standard non sono configurate: si cercano per nome.
    if let Some(home) = dirs::home_dir() {
        for name in ["Downloads", "Desktop", "Documents", "Pictures", "Scaricati", "Scrivania", "Documenti", "Immagini", "Download"] {
            let p = home.join(name);
            if p.is_dir() {
                v.push(p);
            }
        }
    }
    v.sort();
    v.dedup();
    // Una cartella dentro l'altra (es. Desktop dentro Documenti) si guarda una volta sola.
    let all = v.clone();
    v.retain(|p| !all.iter().any(|o| o != p && p.starts_with(o)));
    v
}

fn skip_dir(name: &str) -> bool {
    name.starts_with('.') || matches!(name, "node_modules" | "target" | "venv" | "__pycache__" | "AppData" | "Library" | "My Music" | "My Videos")
}

pub fn scan() -> Vec<Finding> {
    let mut found: Vec<(Kind, PathBuf)> = Vec::new();
    let mut entries = 0usize;
    let mut texts = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = folders().into_iter().map(|p| (p, 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            entries += 1;
            if entries > MAX_ENTRIES {
                break;
            }
            let path = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if depth < MAX_DEPTH && !skip_dir(&name) {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if let Some(k) = by_name(&name) {
                found.push((k, path));
                continue;
            }
            if is_text(&path) && texts < MAX_TEXT_FILES && e.metadata().is_ok_and(|m| m.len() <= MAX_TEXT_SIZE) {
                texts += 1;
                if let Ok(bytes) = std::fs::read(&path)
                    && let Some(k) = by_content(&String::from_utf8_lossy(&bytes))
                {
                    found.push((k, path));
                }
            }
        }
    }
    findings(&found)
}

fn shown(p: &Path) -> String {
    match dirs::home_dir().and_then(|h| p.strip_prefix(h).ok().map(|r| r.to_path_buf())) {
        Some(r) => format!("~{}{}", std::path::MAIN_SEPARATOR, r.display()),
        None => p.display().to_string(),
    }
}

fn encrypt_advice() -> &'static str {
    if cfg!(windows) {
        "sensitive.a_encrypt.win"
    } else if cfg!(target_os = "macos") {
        "sensitive.a_encrypt.mac"
    } else {
        "sensitive.a_encrypt.linux"
    }
}

pub(crate) fn findings(found: &[(Kind, PathBuf)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (kind, key, sev) in [(Kind::Secret, "secret", Severity::Critical), (Kind::Identity, "identity", Severity::Warning), (Kind::Finance, "finance", Severity::Warning)] {
        let mut files: Vec<String> = found.iter().filter(|(k, _)| *k == kind).map(|(_, p)| format!("• {}", shown(p))).collect();
        if files.is_empty() {
            continue;
        }
        files.sort();
        let n = files.len();
        if n > 30 {
            files.truncate(30);
            files.push(format!("• … (+{})", n - 30));
        }
        out.push(
            Finding::new(Category::Privacy, sev, tr!(crate::i18n::plural(&format!("sensitive.{key}.title"), n), n = n))
                .detail(format!("{}\n\n{}", tr!(format!("sensitive.{key}.detail")), files.join("\n")))
                .advice(tr!(format!("sensitive.{key}.a1")))
                .advice(tr!(encrypt_advice())),
        );
    }
    if out.is_empty() {
        out.push(Finding::new(Category::Privacy, Severity::Ok, tr!("sensitive.ok.title")).detail(tr!("sensitive.ok.detail")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nomi() {
        assert_eq!(by_name("Carta d'identità fronte.jpg"), Some(Kind::Identity));
        assert_eq!(by_name("scan_passaporto_2023.pdf"), Some(Kind::Identity));
        assert_eq!(by_name("CIE_retro.png"), Some(Kind::Identity));
        assert_eq!(by_name("Estratto conto marzo.pdf"), Some(Kind::Finance));
        assert_eq!(by_name("Chrome Passwords.csv"), Some(Kind::Secret));
        assert_eq!(by_name("Passwords.kdbx"), None);
        assert_eq!(by_name("vacanze.jpg"), None);
        assert_eq!(by_name("patentino.pdf"), None);
        assert_eq!(by_name("science.pdf"), None);
    }

    #[test]
    fn contenuti() {
        assert!(has_iban("Bonifico su IT60 X054 2811 1010 0000 0123 456 grazie"));
        assert!(!has_iban("IT60X0542811101000000123457"));
        assert!(has_card("carta 4111 1111 1111 1111 scad 12/29"));
        assert!(!has_card("telefono 3331234567, ordine 1234567890123"));
        assert!(has_codice_fiscale("cf: RSSMRA80A01H501U"));
        assert!(!has_codice_fiscale("RSSMRA80A01H501X"));
        assert_eq!(by_content("-----BEGIN OPENSSH PRIVATE KEY-----\nabc"), Some(Kind::Secret));
        assert_eq!(by_content("name,url,username,password\na,b,c,d\ne,f,g,h\n"), Some(Kind::Secret));
        assert_eq!(by_content("lista della spesa: latte, pane"), None);
    }

    #[test]
    fn risultati() {
        let f = findings(&[(Kind::Identity, PathBuf::from("/x/a.jpg")), (Kind::Secret, PathBuf::from("/x/p.csv"))]);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(findings(&[])[0].severity, Severity::Ok);
    }
}
