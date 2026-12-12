//! Password salvate nei browser: sono protette?
//!
//! * Firefox, LibreWolf e Thunderbird: se non è impostata una password principale, chiunque
//!   copi la cartella del profilo (o un programma malevolo) può leggere tutte le password
//!   salvate. Per saperlo BoxSentry fa la stessa prova che fa Firefox all'avvio: prova ad
//!   aprire con una password vuota il valore di controllo "password-check" del file key4.db.
//!   Le password salvate non vengono mai lette.
//! * Chrome, Chromium, Edge, Brave e Vivaldi su Linux: senza un portachiavi (GNOME Keyring,
//!   KWallet) le password sono cifrate con una chiave fissa uguale per tutti.

use std::path::Path;

use crate::model::{Category, Finding, Severity};
use crate::tr;

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::Access, sev, title)
}

/// Lettura minima di DER (ASN.1): (tag, contenuto, resto).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let first = *b.get(1)? as usize;
    let (len, start) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = start.checked_add(len)?;
    Some((tag, b.get(start..end)?, b.get(end..)?))
}

fn children(mut b: &[u8]) -> Vec<(u8, &[u8])> {
    let mut v = Vec::new();
    while let Some((t, c, rest)) = tlv(b) {
        v.push((t, c));
        b = rest;
    }
    v
}

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];

/// `Some(true)` se il valore di controllo si apre con la password vuota (nessuna password
/// principale), `Some(false)` se serve una password, `None` se il formato non è riconosciuto
/// (profili molto vecchi).
pub(crate) fn opens_without_password(global_salt: &[u8], item2: &[u8]) -> Option<bool> {
    use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
    use sha1::Digest;

    let (_, outer, _) = tlv(item2)?;
    let top = children(outer);
    let (alg, ct) = (top.first()?.1, top.get(1)?.1);
    let alg = children(alg);
    if alg.first()?.1 != OID_PBES2 {
        return None;
    }
    let params = children(alg.get(1)?.1);
    let kdf = children(params.first()?.1);
    let kdf_params = children(kdf.get(1)?.1);
    let salt = kdf_params.first()?.1;
    let iter = kdf_params.get(1)?.1.iter().fold(0u32, |a, b| (a << 8) | *b as u32);
    let enc = children(params.get(1)?.1);
    let iv_raw = enc.get(1)?.1;
    // NSS salva solo 14 byte dell'IV: i primi due sono l'intestazione DER (04 0e).
    let iv: Vec<u8> = if iv_raw.len() == 14 { [&[0x04, 0x0e][..], iv_raw].concat() } else { iv_raw.to_vec() };
    if iv.len() != 16 || iter == 0 || iter > 10_000_000 {
        return None;
    }

    let mut h = sha1::Sha1::new();
    h.update(global_salt);
    h.update(b""); // la password principale da provare: vuota
    let pass = h.finalize();
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&pass, salt, iter, &mut key);

    let mut buf = ct.to_vec();
    let dec = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv).ok()?;
    Some(dec.decrypt_padded::<Pkcs7>(&mut buf).is_ok_and(|pt| pt.starts_with(b"password-check")))
}

/// Apre una copia del database (il browser aperto lo tiene bloccato).
fn open_copy(db: &Path) -> Option<(rusqlite::Connection, std::path::PathBuf)> {
    let tmp = std::env::temp_dir().join(format!("boxsentry-{}-{}.db", std::process::id(), db.file_name()?.to_string_lossy().replace(' ', "_")));
    std::fs::copy(db, &tmp).ok()?;
    let conn = rusqlite::Connection::open_with_flags(&tmp, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    Some((conn, tmp))
}

/// Il profilo ha una password principale? `None` se non ci sono password salvate o se non si
/// riesce a stabilirlo.
fn mozilla_profile(profile: &Path) -> Option<bool> {
    let logins: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(profile.join("logins.json")).ok()?).ok()?;
    if logins["logins"].as_array().is_none_or(|a| a.is_empty()) {
        return None;
    }
    let (conn, tmp) = open_copy(&profile.join("key4.db"))?;
    let row: Option<(Vec<u8>, Vec<u8>)> = conn.query_row("SELECT item1, item2 FROM metaData WHERE id = 'password'", [], |r| Ok((r.get(0)?, r.get(1)?))).ok();
    drop(conn);
    let _ = std::fs::remove_file(tmp);
    let (salt, item2) = row?;
    opens_without_password(&salt, &item2).map(|open| !open)
}

/// Quante password salvate di un profilo Chromium usano la chiave fissa "v10" invece del
/// portachiavi ("v11"). Solo Linux.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn chromium_fixed_key(values: &[Vec<u8>]) -> bool {
    let v10 = values.iter().filter(|v| v.starts_with(b"v10")).count();
    v10 > 0 && v10 >= values.len() / 2
}

#[cfg(target_os = "linux")]
fn chromium_unprotected() -> Vec<String> {
    let mut out = Vec::new();
    for c in super::browser::chromium_dirs() {
        let Ok(rd) = std::fs::read_dir(&c.dir) else { continue };
        for e in rd.flatten() {
            let pname = e.file_name().to_string_lossy().to_string();
            let db = e.path().join("Login Data");
            if !(pname == "Default" || pname.starts_with("Profile ")) || !db.is_file() {
                continue;
            }
            let Some((conn, tmp)) = open_copy(&db) else { continue };
            let values: Vec<Vec<u8>> = conn
                .prepare("SELECT password_value FROM logins WHERE length(password_value) > 0 LIMIT 200")
                .and_then(|mut st| st.query_map([], |r| r.get::<_, Vec<u8>>(0)).map(|rows| rows.flatten().collect()))
                .unwrap_or_default();
            drop(conn);
            let _ = std::fs::remove_file(tmp);
            if chromium_fixed_key(&values) {
                out.push(format!("{} – {}", c.name, pname));
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn chromium_unprotected() -> Vec<String> {
    Vec::new()
}

pub fn scan() -> Vec<Finding> {
    let mut open = Vec::new();
    let mut protected = 0;
    let mut mail = false;
    let dirs = super::browser::firefox_dirs().into_iter().chain(super::browser::thunderbird_dirs());
    for (name, base) in dirs {
        for profile in super::browser::firefox_profiles(&base) {
            let pname = profile.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            match mozilla_profile(&profile) {
                Some(false) => {
                    mail |= name.starts_with("Thunderbird");
                    open.push(format!("{name} – {pname}"));
                }
                Some(true) => protected += 1,
                None => {}
            }
        }
    }
    let mut out = Vec::new();
    if !open.is_empty() {
        let mut finding = f(Severity::Warning, tr!(crate::i18n::plural("mozpass.title", open.len()), n = open.len()))
            .detail(format!("{}\n\n{}", open.iter().map(|o| format!("• {o}")).collect::<Vec<_>>().join("\n"), tr!("mozpass.detail")))
            .advice(tr!("mozpass.a_firefox"));
        if mail {
            finding = finding.advice(tr!("mozpass.a_thunderbird"));
        }
        out.push(finding.advice(tr!("mozpass.a_manager")));
    } else if protected > 0 {
        out.push(f(Severity::Ok, tr!("mozpass.ok")));
    }
    let chromium = chromium_unprotected();
    if !chromium.is_empty() {
        out.push(
            f(Severity::Warning, tr!("chromepass.title"))
                .detail(format!("{}\n\n{}", chromium.iter().map(|o| format!("• {o}")).collect::<Vec<_>>().join("\n"), tr!("chromepass.detail")))
                .advice(tr!("chromepass.a1"))
                .advice(tr!("mozpass.a_manager")),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
    use sha1::Digest;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if content.len() < 0x80 {
            v.push(content.len() as u8);
        } else {
            v.extend([0x81, content.len() as u8]);
        }
        v.extend_from_slice(content);
        v
    }

    /// Costruisce il valore di controllo come fa NSS, con la password principale indicata.
    fn item2(global_salt: &[u8], primary: &[u8]) -> Vec<u8> {
        let salt = [7u8; 32];
        let iv14 = [9u8; 14];
        let iter = 1000u32;
        let mut h = sha1::Sha1::new();
        h.update(global_salt);
        h.update(primary);
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&h.finalize(), &salt, iter, &mut key);
        let iv: Vec<u8> = [&[0x04, 0x0e][..], &iv14].concat();
        let pt = b"password-check";
        let mut buf = [0u8; 32];
        let ct = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv).unwrap().encrypt_padded_b2b::<Pkcs7>(pt, &mut buf).unwrap().to_vec();

        let hmac = der(0x30, &der(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09]));
        let kdf_params = der(0x30, &[der(0x04, &salt), der(0x02, &[0x03, 0xe8]), der(0x02, &[0x20]), hmac].concat());
        let kdf = der(0x30, &[der(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]), kdf_params].concat());
        let enc = der(0x30, &[der(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]), der(0x04, &iv14)].concat());
        let alg = der(0x30, &[der(0x06, OID_PBES2), der(0x30, &[kdf, enc].concat())].concat());
        der(0x30, &[alg, der(0x04, &ct)].concat())
    }

    #[test]
    fn password_principale() {
        let gs = b"sale-globale-di-prova";
        assert_eq!(opens_without_password(gs, &item2(gs, b"")), Some(true));
        assert_eq!(opens_without_password(gs, &item2(gs, b"una password lunga")), Some(false));
        assert_eq!(opens_without_password(gs, b"\x30\x03\x02\x01\x00"), None);
    }

    #[test]
    fn chiave_fissa_chromium() {
        assert!(chromium_fixed_key(&[b"v10abc".to_vec(), b"v10def".to_vec()]));
        assert!(!chromium_fixed_key(&[b"v11abc".to_vec()]));
        assert!(!chromium_fixed_key(&[]));
    }
}
