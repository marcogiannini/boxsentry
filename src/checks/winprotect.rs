//! Due protezioni di Windows che i malware cercano di spegnere per primi (solo Windows):
//! - la protezione antimanomissioni di Microsoft Defender, che impedisce ai programmi di
//!   disattivare l'antivirus o di aggiungere esclusioni;
//! - SmartScreen, che avvisa prima di aprire programmi e file scaricati poco conosciuti.
//!
//! Le regole sono qui, separate dalla lettura del registro, così si provano su ogni sistema.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::model::{Category, Finding, Severity};
use crate::tr;

pub fn scan() -> Vec<Finding> {
    #[cfg(windows)]
    {
        use crate::util::{reg_str, reg_u64};
        let mut out = Vec::new();
        // AMRunningMode: «Normal» se Defender è l'antivirus attivo, «Passive» se c'è un altro
        // antivirus (in quel caso l'antimanomissioni dipende dall'altro prodotto).
        if let Some(s) = crate::util::powershell("$s = Get-MpComputerStatus; \"$($s.AMRunningMode)|$($s.IsTamperProtected)\"") {
            let (mode, tamper) = s.trim().split_once('|').unwrap_or(("", ""));
            out.extend(tamper_verdict(mode, tamper));
        }
        let explorer = reg_str(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
        let policy = reg_u64(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
        let edge = reg_u64(r"HKLM:\SOFTWARE\Policies\Microsoft\Edge", "SmartScreenEnabled")
            .or_else(|| reg_u64(r"HKCU:\SOFTWARE\Policies\Microsoft\Edge", "SmartScreenEnabled"));
        let store = reg_u64(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\AppHost", "EnableWebContentEvaluation");
        out.push(smartscreen_verdict(explorer.as_deref(), policy, edge, store));
        out
    }
    #[cfg(not(windows))]
    vec![]
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

/// Antimanomissioni: si giudica solo se Defender è l'antivirus attivo.
pub fn tamper_verdict(mode: &str, protected: &str) -> Option<Finding> {
    if !mode.trim().eq_ignore_ascii_case("normal") {
        return None;
    }
    Some(match protected.trim().to_ascii_lowercase().as_str() {
        "true" => f(Severity::Ok, tr!("winprot.tamper.ok")),
        "false" => f(Severity::Warning, tr!("winprot.tamper.title")).detail(tr!("winprot.tamper.detail")).advice(tr!("winprot.tamper.a1")),
        _ => return None,
    })
}

/// SmartScreen. `explorer` = valore «SmartScreenEnabled» (Off, Warn, RequireAdmin, Prompt),
/// `policy` = criterio EnableSmartScreen, `edge` = criterio di Edge, `store` = filtro per le
/// app dello Store. Un valore assente vuol dire impostazione predefinita, cioè attivo.
pub fn smartscreen_verdict(explorer: Option<&str>, policy: Option<u64>, edge: Option<u64>, store: Option<u64>) -> Finding {
    let mut off = Vec::new();
    if policy == Some(0) || explorer.is_some_and(|v| v.trim().eq_ignore_ascii_case("off")) {
        off.push(tr!("winprot.ss.apps"));
    }
    if edge == Some(0) {
        off.push(tr!("winprot.ss.edge"));
    }
    if store == Some(0) {
        off.push(tr!("winprot.ss.store"));
    }
    if off.is_empty() {
        return f(Severity::Ok, tr!("winprot.ss.ok"));
    }
    let sev = if off.len() == 1 && store == Some(0) { Severity::Info } else { Severity::Warning };
    f(sev, tr!("winprot.ss.title"))
        .detail(format!("{}\n\n{}", off.iter().map(|o| format!("• {o}")).collect::<Vec<_>>().join("\n"), tr!("winprot.ss.detail")))
        .advice(tr!("winprot.ss.a1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antimanomissioni() {
        assert_eq!(tamper_verdict("Normal", "True").unwrap().severity, Severity::Ok);
        assert_eq!(tamper_verdict("Normal", "False").unwrap().severity, Severity::Warning);
        // Con un altro antivirus Defender è passivo: non si giudica.
        assert!(tamper_verdict("Passive", "False").is_none());
        assert!(tamper_verdict("Normal", "").is_none());
    }

    #[test]
    fn smartscreen() {
        assert_eq!(smartscreen_verdict(None, None, None, None).severity, Severity::Ok);
        assert_eq!(smartscreen_verdict(Some("Warn"), None, None, None).severity, Severity::Ok);
        assert_eq!(smartscreen_verdict(Some("Off"), None, None, None).severity, Severity::Warning);
        assert_eq!(smartscreen_verdict(None, Some(0), None, None).severity, Severity::Warning);
        assert_eq!(smartscreen_verdict(None, None, Some(0), None).severity, Severity::Warning);
        // Solo il filtro per le app dello Store spento: poco rischioso.
        assert_eq!(smartscreen_verdict(None, None, None, Some(0)).severity, Severity::Info);
    }
}
