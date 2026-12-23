//! Programmi in esecuzione con nomi sospetti (Windows).
//!
//! Non è un antivirus: BoxSentry guarda solo il nome e la cartella di ogni programma aperto e
//! segnala i segnali tipici dei programmi malevoli:
//! - nomi di virus e strumenti di attacco noti (Mimikatz, njRAT, XMRig…);
//! - programmi con il nome di un processo di Windows (svchost.exe, lsass.exe…) che però non
//!   girano dalla cartella di Windows;
//! - nomi che imitano un processo di Windows (scvhost.exe, svch0st.exe, lsas.exe…);
//! - doppie estensioni (fattura.pdf.exe) e caratteri che invertono il testo del nome;
//! - programmi senza firma digitale valida avviati da cartelle temporanee, Download,
//!   Cestino o direttamente dentro AppData o ProgramData.
//!
//! Le ultime due verifiche valgono solo per i programmi senza firma digitale valida: i
//! programmi di installazione firmati partono spesso dalle cartelle temporanee.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::model::{Category, Finding, Severity};
use crate::tr;

/// Un programma in esecuzione.
#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    /// Percorso del file. Manca per i processi protetti o di altri utenti, che Windows non
    /// mostra senza permessi di amministratore.
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Ruba password e credenziali.
    Stealer,
    /// Controllo a distanza del computer.
    Rat,
    /// Usa il computer per generare criptovalute.
    Miner,
    /// Cifra i file e chiede un riscatto.
    Ransom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Temp,
    Downloads,
    Public,
    RecycleBin,
    /// Direttamente dentro AppData o ProgramData, senza una cartella del programma.
    Loose,
}

/// Perché un programma in esecuzione è sospetto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    Known(Kind, &'static str),
    FakeSystem(&'static str),
    LookAlike(&'static str),
    DoubleExt,
    Reversed,
    Place(Place),
}

impl Why {
    pub fn severity(&self) -> Severity {
        match self {
            Why::Known(Kind::Miner, _) | Why::Place(_) => Severity::Warning,
            _ => Severity::Critical,
        }
    }

    /// Va segnalato solo se il file non ha una firma digitale valida.
    pub fn needs_unsigned(&self) -> bool {
        matches!(self, Why::LookAlike(_) | Why::Place(_))
    }

    fn text(&self) -> String {
        match self {
            Why::Known(Kind::Stealer, n) => tr!("proc.why.stealer", name = n),
            Why::Known(Kind::Rat, n) => tr!("proc.why.rat", name = n),
            Why::Known(Kind::Miner, n) => tr!("proc.why.miner", name = n),
            Why::Known(Kind::Ransom, n) => tr!("proc.why.ransom", name = n),
            Why::FakeSystem(n) => tr!("proc.why.fake_system", name = format!("{n}.exe")),
            Why::LookAlike(n) => tr!("proc.why.lookalike", name = format!("{n}.exe")),
            Why::DoubleExt => tr!("proc.why.double_ext"),
            Why::Reversed => tr!("proc.why.reversed"),
            Why::Place(Place::Temp) => tr!("proc.why.temp"),
            Why::Place(Place::Downloads) => tr!("proc.why.downloads"),
            Why::Place(Place::Public) => tr!("proc.why.public"),
            Why::Place(Place::RecycleBin) => tr!("proc.why.recycle"),
            Why::Place(Place::Loose) => tr!("proc.why.loose"),
        }
    }
}

/// Nomi (senza .exe) di virus e strumenti di attacco noti. Valgono anche seguiti da un numero
/// o da un separatore (xmrig-6.21.exe, mimikatz64.exe), ma non da altre lettere; quelli di
/// meno di 5 lettere solo se identici.
const KNOWN: &[(&str, Kind, &str)] = &[
    // Furto di password e credenziali
    ("mimikatz", Kind::Stealer, "Mimikatz"),
    ("mimidrv", Kind::Stealer, "Mimikatz"),
    ("lazagne", Kind::Stealer, "LaZagne"),
    ("pwdump", Kind::Stealer, "pwdump"),
    ("gsecdump", Kind::Stealer, "gsecdump"),
    ("wce", Kind::Stealer, "Windows Credential Editor"),
    ("rubeus", Kind::Stealer, "Rubeus"),
    ("sharphound", Kind::Stealer, "SharpHound"),
    ("safetykatz", Kind::Stealer, "SafetyKatz"),
    ("redline", Kind::Stealer, "RedLine Stealer"),
    // Controllo a distanza (RAT)
    ("njrat", Kind::Rat, "njRAT"),
    ("darkcomet", Kind::Rat, "DarkComet"),
    ("nanocore", Kind::Rat, "NanoCore"),
    ("remcos", Kind::Rat, "Remcos"),
    ("asyncrat", Kind::Rat, "AsyncRAT"),
    ("asyncclient", Kind::Rat, "AsyncRAT"),
    ("quasar", Kind::Rat, "Quasar RAT"),
    ("netwire", Kind::Rat, "NetWire"),
    ("xworm", Kind::Rat, "XWorm"),
    ("dcrat", Kind::Rat, "DCRat"),
    ("venomrat", Kind::Rat, "VenomRAT"),
    ("poisonivy", Kind::Rat, "Poison Ivy"),
    ("meterpreter", Kind::Rat, "Meterpreter"),
    // Mining di criptovalute
    ("xmrig", Kind::Miner, "XMRig"),
    ("xmr-stak", Kind::Miner, "XMR-Stak"),
    ("minerd", Kind::Miner, "cpuminer"),
    ("cpuminer", Kind::Miner, "cpuminer"),
    ("cgminer", Kind::Miner, "CGMiner"),
    ("bfgminer", Kind::Miner, "BFGMiner"),
    ("ethminer", Kind::Miner, "Ethminer"),
    ("nbminer", Kind::Miner, "NBMiner"),
    ("t-rex", Kind::Miner, "T-Rex"),
    ("phoenixminer", Kind::Miner, "PhoenixMiner"),
    ("lolminer", Kind::Miner, "lolMiner"),
    ("nheqminer", Kind::Miner, "nheqminer"),
    ("ccminer", Kind::Miner, "ccminer"),
    ("srbminer", Kind::Miner, "SRBMiner"),
    ("teamredminer", Kind::Miner, "TeamRedMiner"),
    // Ransomware
    ("tasksche", Kind::Ransom, "WannaCry"),
    ("@wanadecryptor@", Kind::Ransom, "WannaCry"),
    ("wannacry", Kind::Ransom, "WannaCry"),
];

/// Programmi di Windows che i malware imitano più spesso. Girano sempre da System32 o
/// SysWOW64 (explorer.exe dalla cartella di Windows).
const SYSTEM: &[&str] = &[
    "svchost", "lsass", "csrss", "smss", "wininit", "winlogon", "services", "spoolsv", "taskhostw", "dllhost", "conhost",
    "rundll32", "regsvr32", "lsaiso", "dwm", "fontdrvhost", "sihost", "ctfmon", "runtimebroker", "searchindexer",
    "wuauclt", "taskmgr", "explorer",
];

/// Nomi legittimi che somigliano a un programma di Windows.
const LOOKALIKE_OK: &[&str] = &["service", "taskhost", "taskhostex", "explore", "dllhst3g", "consent"];

pub fn scan() -> Vec<Finding> {
    #[cfg(windows)]
    {
        let Some(procs) = processes() else { return vec![] };
        let me = std::process::id();
        let procs: Vec<Proc> = procs.into_iter().filter(|p| p.pid != me).collect();
        let candidates: Vec<String> = procs
            .iter()
            .filter(|p| analyze(p).is_some_and(|w| w.needs_unsigned()))
            .filter_map(|p| p.path.clone())
            .collect();
        let signed = signed(&candidates);
        report(&procs, |path| signed.contains(&path.to_lowercase()))
    }
    #[cfg(not(windows))]
    vec![]
}

/// Crea il risultato del controllo. `is_signed` dice se un file ha una firma digitale valida.
pub fn report(procs: &[Proc], is_signed: impl Fn(&str) -> bool) -> Vec<Finding> {
    let mut hits: Vec<(&Proc, Why)> = procs
        .iter()
        .filter_map(|p| analyze(p).map(|w| (p, w)))
        .filter(|(p, w)| !w.needs_unsigned() || !p.path.as_deref().is_some_and(&is_signed))
        .collect();
    // Più copie dello stesso programma: basta una riga.
    hits.sort_by(|a, b| b.1.severity().cmp(&a.1.severity()).then_with(|| a.0.name.to_lowercase().cmp(&b.0.name.to_lowercase())));
    hits.dedup_by(|a, b| a.0.name.eq_ignore_ascii_case(&b.0.name) && a.0.path == b.0.path);

    if hits.is_empty() {
        return vec![Finding::new(Category::System, Severity::Ok, tr!(crate::i18n::plural("proc.ok.title", procs.len()), n = procs.len()))
            .detail(tr!("proc.ok.detail"))];
    }
    let severity = hits.iter().map(|(_, w)| w.severity()).max().unwrap_or(Severity::Warning);
    let lines: Vec<String> = hits
        .iter()
        .map(|(p, w)| {
            let place = p.path.as_deref().map(|x| format!(" — {x}")).unwrap_or_default();
            format!("• {} (PID {}){place}\n   {}", p.name, p.pid, w.text())
        })
        .collect();
    let mut f = Finding::new(Category::System, severity, tr!(crate::i18n::plural("proc.sus.title", hits.len()), n = hits.len()))
        .detail(lines.join("\n"))
        .advice(tr!("proc.a1"))
        .advice(tr!("proc.a2"))
        .advice(tr!("proc.a3"));
    if hits.iter().any(|(_, w)| matches!(w, Why::Known(Kind::Miner, _))) {
        f = f.advice(tr!("proc.a_miner"));
    }
    vec![f.advice(tr!("proc.a4"))]
}

/// Il motivo più grave per cui un programma è sospetto, oppure None.
pub fn analyze(p: &Proc) -> Option<Why> {
    let name = p.name.trim();
    if name.contains('\u{202E}') {
        return Some(Why::Reversed);
    }
    let lower = name.to_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);

    if let Some(&(_, kind, label)) = KNOWN.iter().find(|(k, _, _)| {
        stem == *k || (k.len() >= 5 && stem.strip_prefix(k).is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphabetic())))
    }) {
        return Some(Why::Known(kind, label));
    }
    if double_extension(&lower) {
        return Some(Why::DoubleExt);
    }
    if let Some(sys) = SYSTEM.iter().find(|s| **s == stem) {
        // Senza percorso (processo protetto) non si può dire niente.
        if p.path.as_deref().is_some_and(|path| !system_path(sys, path)) {
            return Some(Why::FakeSystem(sys));
        }
        return None;
    }
    if let Some(sys) = look_alike(stem) {
        return Some(Why::LookAlike(sys));
    }
    p.path.as_deref().and_then(place).map(Why::Place)
}

/// fattura.pdf.exe, foto.jpg.scr…
fn double_extension(name: &str) -> bool {
    const RUN: &[&str] = &["exe", "scr", "com", "pif", "bat", "cmd"];
    const DOC: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "rtf", "mp3", "mp4", "avi", "zip", "rar"];
    let parts: Vec<&str> = name.rsplitn(3, '.').collect();
    parts.len() == 3 && RUN.contains(&parts[0]) && DOC.contains(&parts[1].trim())
}

/// Il programma di sistema gira dalla sua cartella? (C:\Windows\System32\…, qualunque disco)
fn system_path(sys: &str, path: &str) -> bool {
    let p = path.to_lowercase().replace('/', "\\");
    let Some(rest) = p.get(1..).and_then(|r| r.strip_prefix(":\\windows\\")) else { return false };
    if sys == "explorer" {
        return rest == "explorer.exe" || rest == "syswow64\\explorer.exe";
    }
    rest.starts_with("system32\\") || rest.starts_with("syswow64\\")
}

/// Un nome che imita un programma di Windows: una lettera diversa, in più, in meno o
/// scambiata, oppure cifre al posto delle lettere (svch0st).
fn look_alike(stem: &str) -> Option<&'static str> {
    if LOOKALIKE_OK.contains(&stem) {
        return None;
    }
    let plain: String = stem
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '5' => 's',
            _ => c,
        })
        .collect();
    // I nomi che hanno davvero delle cifre (rundll32, regsvr32) si confrontano anche così come sono.
    SYSTEM
        .iter()
        .filter(|s| s.len() >= 5)
        .find(|s| plain == **s || osa(stem, s) == 1 || (plain != stem && osa(&plain, s) <= 1))
        .copied()
}

/// Distanza tra due parole contando inserimenti, cancellazioni, sostituzioni e lettere
/// vicine scambiate (distanza di Damerau-Levenshtein ristretta).
fn osa(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    if n.abs_diff(m) > 1 {
        return 2;
    }
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    d[0] = (0..=m).collect();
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

/// Cartella insolita da cui gira il programma.
fn place(path: &str) -> Option<Place> {
    let p = path.to_lowercase().replace('\\', "/");
    if p.contains("/appdata/local/temp/") || p.contains("/windows/temp/") {
        return Some(Place::Temp);
    }
    if p.contains("/$recycle.bin/") {
        return Some(Place::RecycleBin);
    }
    if p.contains("/users/public/") {
        return Some(Place::Public);
    }
    if p.contains("/downloads/") {
        return Some(Place::Downloads);
    }
    // Il file è direttamente dentro AppData\Roaming, AppData\Local o ProgramData.
    let loose = ["/appdata/roaming/", "/appdata/local/", ":/programdata/"]
        .iter()
        .any(|d| p.find(d).is_some_and(|i| !p[i + d.len()..].contains('/')));
    loose.then_some(Place::Loose)
}

/// Legge l'elenco JSON di Win32_Process (ProcessId, Name, ExecutablePath).
pub fn parse_processes(json: &str) -> Option<Vec<Proc>> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let list = match v {
        serde_json::Value::Array(a) => a,
        o @ serde_json::Value::Object(_) => vec![o],
        _ => return None,
    };
    Some(
        list.iter()
            .filter_map(|e| {
                Some(Proc {
                    pid: e["ProcessId"].as_u64()? as u32,
                    name: e["Name"].as_str()?.to_string(),
                    path: e["ExecutablePath"].as_str().filter(|s| !s.is_empty()).map(String::from),
                })
            })
            .collect(),
    )
}

#[cfg(windows)]
fn processes() -> Option<Vec<Proc>> {
    let text = crate::util::powershell("Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress")?;
    parse_processes(&text)
}

/// I file (tra quelli indicati) con una firma digitale valida, in minuscolo.
#[cfg(windows)]
fn signed(paths: &[String]) -> std::collections::HashSet<String> {
    let mut paths: Vec<&String> = paths.iter().collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return Default::default();
    }
    let list = paths.iter().take(60).map(|p| format!("'{}'", p.replace('\'', "''"))).collect::<Vec<_>>().join(",");
    let script = format!(
        "@({list}) | ForEach-Object {{ try {{ if ((Get-AuthenticodeSignature -LiteralPath $_).Status -eq 'Valid') {{ $_ }} }} catch {{ }} }}"
    );
    crate::util::powershell(&script).unwrap_or_default().lines().map(|l| l.trim().to_lowercase()).filter(|l| !l.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, path: Option<&str>) -> Proc {
        Proc { pid: 100, name: name.into(), path: path.map(String::from) }
    }

    #[test]
    fn nomi_noti() {
        assert_eq!(analyze(&p("mimikatz.exe", None)), Some(Why::Known(Kind::Stealer, "Mimikatz")));
        assert_eq!(analyze(&p("XMRig-6.21.exe", Some(r"C:\x\xmrig.exe"))), Some(Why::Known(Kind::Miner, "XMRig")));
        assert_eq!(analyze(&p("wce.exe", None)), Some(Why::Known(Kind::Stealer, "Windows Credential Editor")));
        // I nomi corti valgono solo se identici.
        assert_eq!(analyze(&p("wcedit.exe", None)), None);
        assert_eq!(analyze(&p("wce64.exe", None)), None);
        assert_eq!(analyze(&p("mimikatz64.exe", None)), Some(Why::Known(Kind::Stealer, "Mimikatz")));
        // Altre lettere dopo il nome: è un altro programma.
        assert_eq!(analyze(&p("taskschedulerhelper.exe", None)), None);
        assert_eq!(analyze(&p("quasarapp.exe", None)), None);
        assert_eq!(Why::Known(Kind::Miner, "XMRig").severity(), Severity::Warning);
        assert_eq!(Why::Known(Kind::Rat, "njRAT").severity(), Severity::Critical);
    }

    #[test]
    fn finti_programmi_di_sistema() {
        let ok = r"C:\Windows\System32\svchost.exe";
        assert_eq!(analyze(&p("svchost.exe", Some(ok))), None);
        assert_eq!(analyze(&p("svchost.exe", Some(r"D:\WINDOWS\SysWOW64\svchost.exe"))), None);
        assert_eq!(analyze(&p("svchost.exe", None)), None);
        assert_eq!(analyze(&p("svchost.exe", Some(r"C:\Users\mario\AppData\Roaming\svchost.exe"))), Some(Why::FakeSystem("svchost")));
        assert_eq!(analyze(&p("explorer.exe", Some(r"C:\Windows\explorer.exe"))), None);
        assert_eq!(analyze(&p("explorer.exe", Some(r"C:\Windows\System32\explorer.exe"))), Some(Why::FakeSystem("explorer")));
        assert_eq!(analyze(&p("lsass.exe", Some(r"C:\Windows\lsass.exe"))), Some(Why::FakeSystem("lsass")));
    }

    #[test]
    fn nomi_che_imitano_windows() {
        for (n, sys) in [("scvhost.exe", "svchost"), ("svch0st.exe", "svchost"), ("svchosts.exe", "svchost"), ("lsas.exe", "lsass"), ("csrsss.exe", "csrss"), ("expl0rer.exe", "explorer"), ("rundl32.exe", "rundll32"), ("winl0g0n.exe", "winlogon")] {
            assert_eq!(analyze(&p(n, None)), Some(Why::LookAlike(sys)), "{n}");
        }
        for n in ["service.exe", "taskhost.exe", "chrome.exe", "Code.exe", "steam.exe", "spotify.exe", "dllhst3g.exe", "iexplore.exe", "msedge.exe", "Teams.exe"] {
            assert_eq!(analyze(&p(n, None)), None, "{n}");
        }
    }

    #[test]
    fn doppia_estensione_e_testo_invertito() {
        assert_eq!(analyze(&p("Fattura.pdf.exe", None)), Some(Why::DoubleExt));
        assert_eq!(analyze(&p("foto.jpg.scr", None)), Some(Why::DoubleExt));
        assert_eq!(analyze(&p("setup.1.2.exe", None)), None);
        assert_eq!(analyze(&p("fattura\u{202E}fdp.exe", None)), Some(Why::Reversed));
    }

    #[test]
    fn cartelle_insolite() {
        assert_eq!(analyze(&p("upd.exe", Some(r"C:\Users\mario\AppData\Local\Temp\upd.exe"))), Some(Why::Place(Place::Temp)));
        assert_eq!(analyze(&p("x.exe", Some(r"C:\Users\mario\AppData\Roaming\x.exe"))), Some(Why::Place(Place::Loose)));
        assert_eq!(analyze(&p("x.exe", Some(r"C:\ProgramData\x.exe"))), Some(Why::Place(Place::Loose)));
        assert_eq!(analyze(&p("a.exe", Some(r"C:\$Recycle.Bin\S-1-5\a.exe"))), Some(Why::Place(Place::RecycleBin)));
        assert_eq!(analyze(&p("Code.exe", Some(r"C:\Users\mario\AppData\Local\Programs\Microsoft VS Code\Code.exe"))), None);
        assert_eq!(analyze(&p("x.exe", Some(r"C:\ProgramData\Vendor\x.exe"))), None);
    }

    #[test]
    fn rapporto_e_firma() {
        let procs = vec![
            p("setup.exe", Some(r"C:\Users\m\AppData\Local\Temp\is-1\setup.exe")),
            p("upd.exe", Some(r"C:\Users\m\AppData\Local\Temp\upd.exe")),
            p("chrome.exe", Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
            p("chrome.exe", Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
        ];
        // L'installer firmato non viene segnalato, quello senza firma sì.
        let f = report(&procs, |x| x.contains("is-1"));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Warning);
        assert!(f[0].detail.contains("upd.exe") && !f[0].detail.contains("setup.exe"));
        // Tutti firmati: nessun problema.
        let f = report(&procs, |_| true);
        assert_eq!(f[0].severity, Severity::Ok);
        // Un finto svchost è grave anche se firmato.
        let procs = vec![p("svchost.exe", Some(r"C:\Users\m\svchost.exe")), p("svchost.exe", Some(r"C:\Users\m\svchost.exe"))];
        let f = report(&procs, |_| true);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].detail.matches("svchost.exe (PID").count(), 1);
    }

    #[test]
    fn lettura_elenco_processi() {
        let j = r#"[{"ProcessId":4,"Name":"System","ExecutablePath":null},{"ProcessId":812,"Name":"svchost.exe","ExecutablePath":"C:\\Windows\\System32\\svchost.exe"}]"#;
        let v = parse_processes(j).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].path, None);
        assert_eq!(v[1].path.as_deref(), Some(r"C:\Windows\System32\svchost.exe"));
        assert_eq!(parse_processes(r#"{"ProcessId":1,"Name":"a.exe","ExecutablePath":""}"#).unwrap()[0].path, None);
    }
}
