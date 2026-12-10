//! Lingua dell'interfaccia.
//!
//! I testi sono nei file `locales/*.yml` (italiano, inglese, francese, tedesco, spagnolo).
//! Se la lingua del sistema non è tra queste, si usa l'inglese.

pub const LANGUAGES: &[(&str, &str)] = &[
    ("it", "Italiano"),
    ("en", "English"),
    ("fr", "Français"),
    ("de", "Deutsch"),
    ("es", "Español"),
];

/// Imposta la lingua in base al sistema (o a `BOXSENTRY_LANG`, utile per i test).
pub fn init() {
    let sys = std::env::var("BOXSENTRY_LANG").ok().or_else(sys_locale::get_locale).unwrap_or_default();
    set(&detect(&sys));
}

/// Codice lingua supportato a partire da un locale di sistema ("it-IT", "de_CH", "fr"...).
pub fn detect(locale: &str) -> String {
    let code = locale.to_lowercase().chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>();
    if LANGUAGES.iter().any(|(c, _)| *c == code) { code } else { "en".into() }
}

pub fn set(code: &str) {
    rust_i18n::set_locale(code);
}

pub fn current() -> String {
    rust_i18n::locale().to_string()
}

/// Chiave al singolare quando `n` è 1 e la traduzione "<chiave>.one" esiste:
/// `tr!(plural("count.ok", n), n = n)` → "1 superato" invece di "1 superati".
pub fn plural(key: &str, n: usize) -> String {
    if n == 1 {
        let one = format!("{key}.one");
        if rust_i18n::t!(one.as_str()) != one.as_str() {
            return one;
        }
    }
    key.to_string()
}

/// Traduce una chiave e restituisce una `String`: `tr!("chiave")`, `tr!("chiave", nome = valore)`.
#[macro_export]
macro_rules! tr {
    ($($t:tt)*) => { rust_i18n::t!($($t)*).to_string() };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn language_detection() {
        assert_eq!(detect("it-IT"), "it");
        assert_eq!(detect("de_CH.UTF-8"), "de");
        assert_eq!(detect("es"), "es");
        assert_eq!(detect("pt-BR"), "en");
        assert_eq!(detect("ja"), "en");
        assert_eq!(detect(""), "en");
    }

    #[test]
    fn singolare() {
        assert_eq!(plural("count.ok", 1), "count.ok.one");
        assert_eq!(plural("count.ok", 2), "count.ok");
        assert_eq!(plural("chiave.inesistente", 1), "chiave.inesistente");
    }
}
