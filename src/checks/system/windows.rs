//! Controlli specifici per Windows (senza permessi di amministratore).

use serde_json::Value;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::powershell;

pub fn scan() -> Vec<Finding> {
    [version(), defender(), firewall(), bitlocker(), secure_boot(), uac(), rdp(), smb1(), updates()]
        .into_iter()
        .flatten()
        .collect()
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

fn reg(path: &str, name: &str) -> Option<String> {
    powershell(&format!("(Get-ItemProperty -Path '{path}' -Name '{name}').'{name}'"))
}

fn json(script: &str) -> Option<Value> {
    serde_json::from_str(powershell(&format!("{script} | ConvertTo-Json -Compress"))?.trim()).ok()
}

fn version() -> Option<Finding> {
    let build: u32 = reg(r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild")?.parse().ok()?;
    Some(if build < 22000 {
        f(Severity::Critical, tr!("win.win10.title"))
            .detail(tr!("win.win10.detail"))
            .advice(tr!("win.win10.a1"))
            .advice(tr!("win.win10.a2"))
    } else {
        f(Severity::Ok, tr!("win.version.ok")).detail(format!("Build {build}"))
    })
}

fn defender() -> Option<Finding> {
    // Prodotti antivirus registrati nel Centro sicurezza.
    let av = json("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState")?;
    let list: Vec<Value> = match av {
        Value::Array(a) => a,
        v @ Value::Object(_) => vec![v],
        _ => vec![],
    };
    // productState: il secondo byte 0x10 indica protezione attiva, il primo 0x00 firme aggiornate.
    let active: Vec<(String, bool)> = list
        .iter()
        .filter_map(|v| {
            let name = v["displayName"].as_str()?.to_string();
            let state = v["productState"].as_u64()?;
            let on = (state >> 8) & 0xFF & 0x10 != 0;
            let up_to_date = state & 0xFF == 0;
            on.then_some((name, up_to_date))
        })
        .collect();
    Some(match active.first() {
        None => f(Severity::Critical, tr!("win.av.none")).advice(tr!("win.av.none_a1")),
        Some((name, true)) => f(Severity::Ok, tr!("win.av.ok")).detail(name.clone()),
        Some((name, false)) => f(Severity::Warning, tr!("win.av.outdated")).detail(name.clone()).advice(tr!("win.av.outdated_a1")),
    })
}

fn firewall() -> Option<Finding> {
    let v = json("Get-NetFirewallProfile | Select-Object Name,Enabled")?;
    let list = v.as_array()?.clone();
    let off: Vec<String> = list
        .iter()
        .filter(|p| p["Enabled"].as_bool() == Some(false) || p["Enabled"].as_u64() == Some(0))
        .filter_map(|p| p["Name"].as_str().map(String::from))
        .collect();
    Some(if off.is_empty() {
        f(Severity::Ok, tr!("win.firewall.ok"))
    } else {
        f(Severity::Warning, tr!("win.firewall.title")).detail(off.join(", ")).advice(tr!("win.firewall.a1"))
    })
}

fn bitlocker() -> Option<Finding> {
    // Lettura senza permessi di amministratore tramite la shell di Explorer.
    let s = powershell(
        "(New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection')",
    )?;
    let state: u32 = s.trim().parse().ok()?;
    Some(match state {
        1 | 3 => f(Severity::Ok, tr!("win.bitlocker.ok")),
        5 => f(Severity::Warning, tr!("win.bitlocker.suspended")).advice(tr!("win.bitlocker.suspended_a1")),
        _ => f(Severity::Warning, tr!("win.bitlocker.title"))
            .detail(tr!("sys.disk_unencrypted.detail"))
            .advice(tr!("win.bitlocker.a1"))
            .advice(tr!("win.bitlocker.a2")),
    })
}

fn secure_boot() -> Option<Finding> {
    let v = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")?;
    Some(if v == "1" {
        f(Severity::Ok, tr!("sys.secureboot.ok"))
    } else {
        f(Severity::Warning, tr!("sys.secureboot.off")).advice(tr!("win.secureboot.a1"))
    })
}

fn uac() -> Option<Finding> {
    let v = reg(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")?;
    Some(if v == "1" {
        f(Severity::Ok, tr!("win.uac.ok"))
    } else {
        f(Severity::Critical, tr!("win.uac.title")).detail(tr!("win.uac.detail")).advice(tr!("win.uac.a1"))
    })
}

fn rdp() -> Option<Finding> {
    let v = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")?;
    (v == "0").then(|| {
        f(Severity::Warning, tr!("win.rdp.title"))
            .detail(tr!("win.rdp.detail"))
            .advice(tr!("win.rdp.a1"))
            .advice(tr!("win.rdp.a2"))
    })
}

fn smb1() -> Option<Finding> {
    let v = reg(r"HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")?;
    (v != "4").then(|| f(Severity::Critical, tr!("win.smb1.title")).detail(tr!("win.smb1.detail")).advice(tr!("win.smb1.a1")))
}

fn updates() -> Option<Finding> {
    let s = powershell(
        "$s=New-Object -ComObject Microsoft.Update.Session; $r=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0 and Type=''Software'''); if ($r.Updates.Count -eq 0) { '__NONE__' } else { $r.Updates | ForEach-Object { $_.Title } }",
    )?;
    let titles: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty() && *l != "__NONE__").collect();
    Some(if titles.is_empty() {
        f(Severity::Ok, tr!("win.updates.ok"))
    } else {
        f(Severity::Warning, tr!("win.updates.title")).detail(titles.join("\n")).advice(tr!("win.updates.a1"))
    })
}
