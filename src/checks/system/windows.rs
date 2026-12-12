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

/// Impostazioni di privacy di Windows leggibili senza permessi di amministratore.
pub(crate) fn privacy() -> Option<Finding> {
    let v = json(
        r"function g($p,$n){ try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
        [pscustomobject]@{
          adid = g 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled'
          tailored = g 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' 'TailoredExperiencesWithDiagnosticDataEnabled'
          telemetry = g 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' 'AllowTelemetry'
          policy = g 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry'
          speech = g 'HKCU:\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' 'HasAccepted'
          location = g 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' 'Value'
        }",
    )?;
    let on = |k: &str| v[k].as_u64() == Some(1);
    // La politica aziendale, se presente, vince sull'impostazione dell'utente.
    let telemetry = v["policy"].as_u64().or(v["telemetry"].as_u64());
    let mut items: Vec<(String, String)> = Vec::new();
    if on("adid") {
        items.push((tr!("win.priv.adid"), tr!("win.priv.adid.a1")));
    }
    if telemetry.is_some_and(|t| t >= 3) {
        items.push((tr!("win.priv.diag"), tr!("win.priv.diag.a1")));
    }
    if on("tailored") {
        items.push((tr!("win.priv.tailored"), tr!("win.priv.tailored.a1")));
    }
    if on("speech") {
        items.push((tr!("win.priv.speech"), tr!("win.priv.speech.a1")));
    }
    if v["location"].as_str() == Some("Allow") {
        items.push((tr!("win.priv.location"), tr!("win.priv.location.a1")));
    }
    if items.is_empty() {
        return Some(f(Severity::Ok, tr!("win.priv.ok")));
    }
    let mut finding = f(Severity::Info, tr!(crate::i18n::plural("win.priv.title", items.len()), n = items.len()))
        .detail(items.iter().map(|(d, _)| format!("• {d}")).collect::<Vec<_>>().join("\n"));
    for (_, a) in items {
        finding = finding.advice(a);
    }
    Some(finding)
}

/// Programmi che hanno usato fotocamera o microfono negli ultimi 30 giorni.
pub(crate) fn camera_mic() -> Option<Finding> {
    let v = json(
        r"$out=@()
        foreach($cap in 'webcam','microphone','location'){
          $base='HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\' + $cap
          foreach($k in (Get-ChildItem $base -ErrorAction SilentlyContinue)){
            if($k.PSChildName -eq 'NonPackaged'){ $subs = Get-ChildItem $k.PSPath -ErrorAction SilentlyContinue } else { $subs = @($k) }
            foreach($s in $subs){
              $p = Get-ItemProperty $s.PSPath -ErrorAction SilentlyContinue
              if($p.LastUsedTimeStart){ $out += [pscustomobject]@{cap=$cap; key=$s.PSChildName; start=[int64]$p.LastUsedTimeStart; stop=[int64]$p.LastUsedTimeStop} }
            }
          }
        }
        ,$out",
    )?;
    let list = match v {
        Value::Array(a) => a,
        o @ Value::Object(_) => vec![o],
        _ => vec![],
    };
    let items: Vec<(String, String, i64, i64)> = list
        .iter()
        .filter_map(|x| Some((x["cap"].as_str()?.to_string(), x["key"].as_str()?.to_string(), x["start"].as_i64()?, x["stop"].as_i64().unwrap_or(0))))
        .collect();
    let now = chrono::Utc::now().timestamp();
    let uses = super::capability_usage(&items, now, 30);
    if uses.is_empty() {
        return None;
    }
    let cap_name = |c: &str| match c {
        "webcam" => tr!("win.cam.camera"),
        "location" => tr!("win.cam.location"),
        _ => tr!("win.cam.mic"),
    };
    let lines: Vec<String> = uses
        .iter()
        .map(|u| {
            let when = if u.active {
                tr!("win.cam.now")
            } else {
                chrono::DateTime::from_timestamp(u.last, 0).map(|d| d.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M").to_string()).unwrap_or_default()
            };
            format!("• {} ({}) — {}", u.app, u.caps.iter().map(|c| cap_name(c)).collect::<Vec<_>>().join(", "), when)
        })
        .collect();
    let odd: Vec<&super::CapUse> = uses.iter().filter(|u| crate::checks::startup::suspicious(&u.path).is_some()).collect();
    let sev = if odd.is_empty() { Severity::Info } else { Severity::Warning };
    let mut finding = f(sev, tr!(crate::i18n::plural("win.cam.title", uses.len()), n = uses.len())).detail(lines.join("\n")).advice(tr!("win.cam.a1")).advice(tr!("win.cam.a2"));
    if !odd.is_empty() {
        finding = finding.advice(tr!("win.cam.odd", list = odd.iter().map(|u| u.path.as_str()).collect::<Vec<_>>().join(", ")));
    }
    Some(finding)
}
