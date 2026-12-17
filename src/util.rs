//! Funzioni di supporto: esecuzione comandi e client HTTP.

use std::process::Command;
use std::time::Duration;

/// Esegue un comando e restituisce lo stdout (anche se il codice di uscita non è 0).
/// Restituisce `None` se il comando non esiste.
pub fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    let out = c.output().ok()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    if s.trim().is_empty() {
        s = String::from_utf8_lossy(&out.stderr).into_owned();
    }
    Some(s)
}

/// Esegue un comando e restituisce un errore leggibile se non riesce.
#[allow(dead_code)]
pub fn run_status(cmd: &str, args: &[&str]) -> Result<(), String> {
    let mut c = Command::new(cmd);
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = c.output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(if err.is_empty() { String::from_utf8_lossy(&out.stdout).trim().to_string() } else { err })
}

/// Chiave del registro di Windows da un percorso "HKLM:\\…" o "HKCU:\\…", letta direttamente
/// (senza avviare PowerShell: tanti processi PowerShell nascosti sono un segnale che gli
/// antivirus associano ai malware).
#[cfg(windows)]
fn reg_key(path: &str) -> Option<windows_registry::Key> {
    let (root, rest) = path.split_once(":\\")?;
    let hive = match root {
        "HKLM" => windows_registry::LOCAL_MACHINE,
        "HKCU" => windows_registry::CURRENT_USER,
        _ => return None,
    };
    hive.open(rest).ok()
}

/// Valore del registro come testo (numeri compresi). `None` se la chiave o il valore mancano.
#[cfg(windows)]
pub fn reg_str(path: &str, name: &str) -> Option<String> {
    let key = reg_key(path)?;
    key.get_string(name).ok().or_else(|| key.get_u64(name).ok().map(|n| n.to_string()))
}

/// Valore numerico del registro (DWORD o QWORD).
#[cfg(windows)]
pub fn reg_u64(path: &str, name: &str) -> Option<u64> {
    reg_key(path)?.get_u64(name).ok()
}

/// Sottochiavi di una chiave del registro.
#[cfg(windows)]
pub fn reg_subkeys(path: &str) -> Vec<String> {
    reg_key(path).and_then(|k| k.keys().ok().map(|it| it.collect())).unwrap_or_default()
}

/// Nomi dei valori di una chiave del registro.
#[cfg(windows)]
pub fn reg_value_names(path: &str) -> Vec<String> {
    reg_key(path).and_then(|k| k.values().ok().map(|it| it.map(|(n, _)| n).collect())).unwrap_or_default()
}

/// Esegue un comando PowerShell (solo Windows) e restituisce solo lo stdout.
/// Gli errori vengono soppressi, così un messaggio d'errore non viene scambiato per un valore.
#[cfg(windows)]
pub fn powershell(script: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let wrapped = format!(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; try {{ {script} }} catch {{ }}"
    );
    let out = Command::new("powershell")
        // Niente "-ExecutionPolicy Bypass": con -Command non serve (vale solo per i file di
        // script) ed è uno dei segnali che gli antivirus associano ai programmi malevoli.
        .args(["-NoProfile", "-NonInteractive", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Nome e versione del sistema operativo (per il report).
pub fn os_description() -> String {
    #[cfg(target_os = "linux")]
    {
        let rel = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        if let Some(name) = rel.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")) {
            return name.trim_matches('"').to_string();
        }
        "Linux".into()
    }
    #[cfg(target_os = "macos")]
    {
        let v = run("sw_vers", &["-productVersion"]).unwrap_or_default();
        format!("macOS {}", v.trim())
    }
    #[cfg(windows)]
    {
        powershell("(Get-CimInstance Win32_OperatingSystem).Caption").unwrap_or_else(|| "Windows".into())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        std::env::consts::OS.to_string()
    }
}

/// Apre un file o un indirizzo con il programma predefinito.
pub fn open_path(target: &str) {
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(target).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(target).spawn();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("cmd").args(["/C", "start", "", target]).creation_flags(0x0800_0000).spawn();
    }
}

/// Client HTTP condiviso, con timeout e user agent.
pub fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("BoxSentry/", env!("CARGO_PKG_VERSION"), " (+https://github.com/marcogiannini/boxsentry)"))
        .build()
        .expect("client HTTP")
}

/// Client HTTP per scaricare file grandi (aggiornamenti): niente limite di tempo totale.
pub fn http_download() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(1800))
        .user_agent(concat!("BoxSentry/", env!("CARGO_PKG_VERSION"), " (+https://github.com/marcogiannini/boxsentry)"))
        .build()
        .expect("client HTTP")
}

/// Confronta due versioni puntate ("147.0.7727.55"). Restituisce `true` se `a < b`.
pub fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> {
        v.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).filter_map(|p| p.parse().ok()).collect()
    };
    let (va, vb) = (parse(a), parse(b));
    for i in 0..va.len().max(vb.len()) {
        let (x, y) = (va.get(i).copied().unwrap_or(0), vb.get(i).copied().unwrap_or(0));
        if x != y {
            return x < y;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert!(version_lt("146.0.1", "147.0"));
        assert!(!version_lt("147.0.2", "147.0.1"));
        assert!(!version_lt("147.0", "147.0.0"));
        assert!(version_lt("128.5.0esr", "128.6.0"));
    }
}
