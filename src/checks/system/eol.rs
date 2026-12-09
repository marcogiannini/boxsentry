//! Fine del supporto di macOS e delle distribuzioni Linux, secondo endoflife.date.
//! Le date sono quelle ufficiali dei produttori, raccolte in un unico elenco pubblico.

use chrono::NaiveDate;
use serde_json::Value;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::http;

/// Giorni prima della fine del supporto in cui si inizia ad avvisare.
const SOON_DAYS: i64 = 90;

/// Sistema da controllare.
pub struct Os {
    /// Nome del prodotto su endoflife.date (es. "ubuntu").
    pub product: &'static str,
    /// Nome da mostrare (es. "Ubuntu 22.04").
    pub label: String,
    /// Versioni da cercare nell'elenco, dalla più precisa alla più generica.
    pub cycles: Vec<String>,
    /// Comando o istruzione per passare alla versione successiva.
    pub how: Upgrade,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub enum Upgrade {
    Mac,
    Command(String),
    Guide,
}

/// Sistema Linux in uso, letto da /etc/os-release.
#[cfg(target_os = "linux")]
pub fn current() -> Option<Os> {
    from_os_release(&std::fs::read_to_string("/etc/os-release").ok()?)
}

/// macOS in uso.
#[cfg(target_os = "macos")]
pub fn current() -> Option<Os> {
    let v = crate::util::run("sw_vers", &["-productVersion"])?;
    mac(v.trim())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn mac(version: &str) -> Option<Os> {
    let parts: Vec<&str> = version.split('.').collect();
    let major = *parts.first()?;
    // Fino a macOS 10.15 la versione principale era "10.x".
    let cycle = if major == "10" { format!("10.{}", parts.get(1)?) } else { major.to_string() };
    Some(Os { product: "macos", label: format!("macOS {version}"), cycles: vec![cycle], how: Upgrade::Mac })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn from_os_release(rel: &str) -> Option<Os> {
    let get = |k: &str| {
        rel.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim().trim_matches('"').to_string())
    };
    let id = get("ID")?;
    let version = get("VERSION_ID")?;
    let name = get("NAME").unwrap_or_else(|| id.clone());
    let major = version.split('.').next().unwrap_or(&version).to_string();
    let major_minor = version.split('.').take(2).collect::<Vec<_>>().join(".");
    let (product, cycles, how) = match id.as_str() {
        "ubuntu" => ("ubuntu", vec![version.clone()], Upgrade::Command("sudo do-release-upgrade".into())),
        "pop" => ("pop-os", vec![version.clone()], Upgrade::Guide),
        "fedora" => ("fedora", vec![major.clone()], Upgrade::Command("sudo dnf system-upgrade download --releasever=%{next}".into())),
        "debian" => ("debian", vec![major.clone()], Upgrade::Guide),
        "linuxmint" => ("linuxmint", vec![version.clone(), major.clone()], Upgrade::Guide),
        "rhel" => ("rhel", vec![major.clone()], Upgrade::Guide),
        "rocky" => ("rocky-linux", vec![major.clone()], Upgrade::Guide),
        "almalinux" => ("almalinux", vec![major.clone()], Upgrade::Guide),
        "centos" => ("centos-stream", vec![major.clone()], Upgrade::Guide),
        "opensuse-leap" => ("opensuse", vec![version.clone(), major_minor.clone()], Upgrade::Guide),
        "alpine" => ("alpine", vec![major_minor.clone()], Upgrade::Guide),
        "mx" => ("mx-linux", vec![major.clone()], Upgrade::Guide),
        _ => return None, // distribuzioni rolling (Arch, Tumbleweed…) o non presenti nell'elenco
    };
    Some(Os { product, label: format!("{name} {version}"), cycles, how })
}

/// Scarica le date e prepara il risultato.
pub fn check(os: &Os) -> Option<Finding> {
    let list: Value = http()
        .get(format!("https://endoflife.date/api/{}.json", os.product))
        .send()
        .ok()?
        .json()
        .ok()?;
    evaluate(os, &list, chrono::Local::now().date_naive())
}

fn date(v: &Value) -> Option<NaiveDate> {
    v.as_str().and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
}

/// Logica separata dalla rete, per poterla verificare nei test.
pub fn evaluate(os: &Os, list: &Value, today: NaiveDate) -> Option<Finding> {
    let all = list.as_array()?;
    let entry = os.cycles.iter().find_map(|c| all.iter().find(|e| e["cycle"].as_str() == Some(c)))?;
    let f = |sev, title: String| Finding::new(Category::System, sev, title);

    // "eol" può essere una data oppure true/false.
    let eol = date(&entry["eol"]);
    let ended = match &entry["eol"] {
        Value::Bool(b) => *b,
        _ => eol.is_some_and(|d| d <= today),
    };
    let newest = all.first().and_then(|e| e["cycle"].as_str()).unwrap_or("");
    let fmt = |d: NaiveDate| d.format("%d/%m/%Y").to_string();

    let upgrade_advice = |finding: Finding| -> Finding {
        let finding = match &os.how {
            Upgrade::Mac => finding.advice(tr!("os.eol.a.mac")),
            Upgrade::Command(cmd) => finding.advice(tr!("os.eol.a.command", cmd = cmd.replace("%{next}", newest))),
            Upgrade::Guide => finding.advice(tr!("os.eol.a.guide")),
        };
        finding.advice(tr!("os.eol.a.backup"))
    };

    if ended {
        // Ubuntu LTS: dopo il supporto standard restano gli aggiornamenti di Ubuntu Pro.
        if let Some(ext) = date(&entry["extendedSupport"]).filter(|d| *d > today) {
            let when = eol.map(fmt).unwrap_or_default();
            return Some(upgrade_advice(
                f(Severity::Warning, tr!("os.eol.past.title", os = os.label))
                    .detail(tr!("os.eol.esm.detail", date = when, ext = fmt(ext)))
                    .advice(tr!("os.eol.a.pro")),
            ));
        }
        let detail = match eol {
            Some(d) => tr!("os.eol.past.detail", date = fmt(d)),
            None => tr!("os.eol.past.detail_nodate"),
        };
        return Some(upgrade_advice(f(Severity::Critical, tr!("os.eol.past.title", os = os.label)).detail(detail)));
    }
    match eol {
        Some(d) if (d - today).num_days() <= SOON_DAYS => Some(upgrade_advice(
            f(Severity::Warning, tr!("os.eol.soon.title", os = os.label, date = fmt(d))).detail(tr!("os.eol.soon.detail")),
        )),
        Some(d) => Some(f(Severity::Ok, tr!("os.eol.until", os = os.label, date = fmt(d)))),
        None => Some(f(Severity::Ok, tr!("os.eol.ok", os = os.label))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn distribuzioni_e_macos() {
        let ubuntu = json!([
            {"cycle": "26.04", "eol": "2031-05-29", "extendedSupport": "2036-04-01"},
            {"cycle": "25.04", "eol": "2026-01-17", "extendedSupport": false},
            {"cycle": "24.04", "eol": "2029-05-31", "extendedSupport": "2034-04-25"},
            {"cycle": "20.04", "eol": "2025-05-31", "extendedSupport": "2030-04-02"}
        ]);
        let today = day("2026-12-09");
        let os = |v: &str| from_os_release(&format!("ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"{v}\"\n")).unwrap();
        assert_eq!(evaluate(&os("24.04"), &ubuntu, today).unwrap().severity, Severity::Ok);
        assert_eq!(evaluate(&os("25.04"), &ubuntu, today).unwrap().severity, Severity::Critical);
        assert_eq!(evaluate(&os("20.04"), &ubuntu, today).unwrap().severity, Severity::Warning); // Ubuntu Pro

        let fedora = json!([{"cycle": "45", "eol": "2027-12-08"}, {"cycle": "44", "eol": "2027-06-02"}, {"cycle": "43", "eol": "2026-12-01"}]);
        let fed = |v: &str| from_os_release(&format!("ID=fedora\nVERSION_ID={v}\n")).unwrap();
        assert_eq!(evaluate(&fed("43"), &fedora, today).unwrap().severity, Severity::Critical);
        assert_eq!(evaluate(&fed("44"), &fedora, today).unwrap().severity, Severity::Ok);
        assert_eq!(evaluate(&fed("44"), &fedora, day("2027-04-01")).unwrap().severity, Severity::Warning);

        let macos = json!([{"cycle": "27", "eol": false}, {"cycle": "15", "eol": false}, {"cycle": "14", "eol": "2026-09-14"}, {"cycle": "10.15", "eol": "2022-09-12"}]);
        assert_eq!(evaluate(&mac("15.8.3").unwrap(), &macos, today).unwrap().severity, Severity::Ok);
        assert_eq!(evaluate(&mac("14.7").unwrap(), &macos, today).unwrap().severity, Severity::Critical);
        assert_eq!(evaluate(&mac("10.15.7").unwrap(), &macos, today).unwrap().severity, Severity::Critical);

        // Arch è rolling: nessun controllo.
        assert!(from_os_release("ID=arch\n").is_none());
    }
}
