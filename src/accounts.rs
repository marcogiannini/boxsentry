//! Lista di controllo della sicurezza degli account più usati: per ognuno, le pagine dove
//! attivare la verifica in due passaggi, controllare i dati di recupero e i dispositivi
//! collegati. Le spunte restano sul computer, nelle impostazioni di BoxSentry.

/// Servizio: identificativo, nome, pagina della sicurezza (se c'è) e voci da controllare.
pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    pub url: Option<&'static str>,
    pub items: &'static [&'static str],
}

/// Voci comuni: verifica in due passaggi, dati di recupero, dispositivi e accessi,
/// password unica, app e siti collegati.
pub const SERVICES: &[Service] = &[
    Service { id: "google", name: "Google", url: Some("https://myaccount.google.com/security"), items: &["2fa", "recovery", "devices", "password", "apps"] },
    Service { id: "microsoft", name: "Microsoft", url: Some("https://account.microsoft.com/security"), items: &["2fa", "recovery", "devices", "password"] },
    Service { id: "apple", name: "Apple", url: Some("https://account.apple.com/account/manage"), items: &["2fa", "recovery", "devices", "password"] },
    Service { id: "meta", name: "Facebook / Instagram", url: Some("https://accountscenter.facebook.com/password_and_security"), items: &["2fa", "recovery", "devices", "password", "apps"] },
    Service { id: "whatsapp", name: "WhatsApp", url: None, items: &["wa_pin", "wa_devices"] },
    Service { id: "amazon", name: "Amazon", url: Some("https://www.amazon.it/ax/account/manage"), items: &["2fa", "recovery", "devices", "password"] },
    Service { id: "paypal", name: "PayPal", url: Some("https://www.paypal.com/myaccount/security"), items: &["2fa", "recovery", "password", "apps"] },
    Service { id: "spid", name: "SPID / CIE", url: Some("https://www.spid.gov.it/cos-e-spid/"), items: &["spid_notify", "spid_access", "recovery"] },
    Service { id: "bank", name: "Banca / Bank", url: None, items: &["bank_app", "bank_notify", "password"] },
    Service { id: "email", name: "Email", url: None, items: &["2fa", "recovery", "forward", "password"] },
];

pub fn total() -> usize {
    SERVICES.iter().map(|s| s.items.len()).sum()
}

pub fn key(service: &str, item: &str) -> String {
    format!("{service}:{item}")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chiavi_uniche() {
        let mut keys: Vec<String> = SERVICES.iter().flat_map(|s| s.items.iter().map(move |i| key(s.id, i))).collect();
        let n = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), n);
        assert_eq!(total(), n);
    }
}
