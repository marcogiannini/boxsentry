//! Controllo e installazione degli aggiornamenti dalle Release di GitHub.
//!
//! BoxSentry capisce come è stato installato (portabile, installer Windows, app macOS,
//! AppImage, pacchetto .deb/.rpm), scarica il file giusto, ne verifica l'impronta SHA-256
//! pubblicata da GitHub e lo installa. Senza impronta valida l'aggiornamento viene rifiutato.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::tr;
use crate::util::{http, http_download, version_lt};

pub const REPO: &str = "marcogiannini/boxsentry";
pub const RELEASES_URL: &str = "https://github.com/marcogiannini/boxsentry/releases/latest";

/// Chiave pubblica minisign con cui la GitHub Action firma i file delle Release. La chiave
/// segreta è solo nei segreti del repository: chi riuscisse a mettere un file falso nella
/// Release non potrebbe firmarlo.
pub const MINISIGN_PUBLIC_KEY: &str = "RWTJHwI6/aqZ7vapFOitxpCvfmuVRLKLI9e2iX/rAURy2loNr1x+KTqf";

/// Prima versione pubblicata con le firme: da qui in poi un aggiornamento senza firma valida
/// viene rifiutato.
const FIRST_SIGNED: &str = "0.9.1";

#[derive(Clone, Debug)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
    /// Impronta "sha256:..." fornita da GitHub, se disponibile.
    pub digest: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: String,
    pub page: String,
    pub assets: Vec<Asset>,
    /// Novità della versione (testo della Release, in Markdown).
    pub notes: String,
}

pub fn current_version() -> &'static str {
    // Solo nelle build di sviluppo: BOXSENTRY_FAKE_VERSION=0.0.1 per provare la notifica.
    if cfg!(debug_assertions)
        && let Ok(v) = std::env::var("BOXSENTRY_FAKE_VERSION")
    {
        return Box::leak(v.into_boxed_str());
    }
    env!("CARGO_PKG_VERSION")
}

/// Legge l'ultima Release pubblicata. Restituisce `Some` solo se è più recente di questa versione.
pub fn check() -> Result<Option<Release>, String> {
    let resp = http()
        .get(format!("https://api.github.com/repos/{REPO}/releases/latest"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("GitHub: HTTP {}", resp.status().as_u16()));
    }
    let v: Value = resp.json().map_err(|e| e.to_string())?;
    let tag = v["tag_name"].as_str().unwrap_or("");
    let version = tag.trim_start_matches('v').to_string();
    if version.is_empty() || !version_lt(current_version(), &version) {
        return Ok(None);
    }
    let assets = v["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| Asset {
                    name: x["name"].as_str().unwrap_or("").to_string(),
                    url: x["browser_download_url"].as_str().unwrap_or("").to_string(),
                    size: x["size"].as_u64().unwrap_or(0),
                    digest: x["digest"].as_str().map(String::from),
                })
                .collect()
        })
        .unwrap_or_default();
    let notes = plain_notes(v["body"].as_str().unwrap_or(""));
    Ok(Some(Release { version, page: v["html_url"].as_str().unwrap_or(RELEASES_URL).to_string(), assets, notes }))
}

/// Testo delle novità senza la sintassi Markdown più comune e senza la parte finale con le
/// istruzioni di download (che nella finestra non serve).
pub(crate) fn plain_notes(md: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in md.replace("\r\n", "\n").lines() {
        let t = line.trim_end();
        // Le Release finiscono con la tabella dei file da scaricare.
        if t.starts_with("| ") || t.starts_with("|-") || t.starts_with("---") || t.trim_start_matches('#').trim().eq_ignore_ascii_case("download") {
            break;
        }
        let indent = t.len() - t.trim_start().len();
        let mut l = t.trim_start().to_string();
        if let Some(h) = l.strip_prefix('#') {
            l = h.trim_start_matches('#').trim().to_uppercase();
        } else if let Some(b) = l.strip_prefix("- ").or_else(|| l.strip_prefix("* ")) {
            l = format!("{}• {}", " ".repeat(indent), b);
        }
        l = l.replace("**", "").replace('`', "");
        // [testo](link) → testo
        while let (Some(a), Some(m)) = (l.find('['), l.find("](")) {
            let Some(e) = l[m..].find(')').map(|e| m + e) else { break };
            if a > m {
                break;
            }
            l = format!("{}{}{}", &l[..a], &l[a + 1..m], &l[e + 1..]);
        }
        if l.is_empty() && out.last().is_some_and(|x: &String| x.is_empty()) {
            continue;
        }
        out.push(l);
    }
    out.join("\n").trim().to_string()
}

// ---------------------------------------------------------------------------
// Come è installato BoxSentry
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum InstallKind {
    WindowsPortable,
    WindowsInstalled,
    MacApp(PathBuf),
    AppImage(PathBuf),
    LinuxPortable,
    Deb,
    Rpm,
    /// Versione compilata a mano: si apre solo la pagina della Release.
    Manual,
    /// Installata dal Microsoft Store: gli aggiornamenti li fa lo Store.
    MicrosoftStore,
}

/// BoxSentry gira come pacchetto MSIX (Microsoft Store)? I pacchetti stanno in
/// `C:\Program Files\WindowsApps`.
pub fn is_msix() -> bool {
    cfg!(windows)
        && std::env::current_exe()
            .ok()
            .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains("\\windowsapps\\"))
}

pub fn install_kind() -> InstallKind {
    if cfg!(debug_assertions) {
        return InstallKind::Manual;
    }
    let exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).unwrap_or_default();
    let portable = crate::config::portable_dir().is_some();
    if is_msix() {
        return InstallKind::MicrosoftStore;
    }
    if cfg!(windows) {
        return if portable { InstallKind::WindowsPortable } else { InstallKind::WindowsInstalled };
    }
    if cfg!(target_os = "macos") {
        return exe
            .ancestors()
            .find(|p| p.extension().is_some_and(|e| e == "app"))
            .map(|p| InstallKind::MacApp(p.to_path_buf()))
            .unwrap_or(InstallKind::Manual);
    }
    // Linux
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        return InstallKind::AppImage(PathBuf::from(appimage));
    }
    if portable {
        return InstallKind::LinuxPortable;
    }
    if exe.starts_with("/usr") {
        let owns = |cmd: &str, args: &[&str]| Command::new(cmd).args(args).output().is_ok_and(|o| o.status.success());
        let path = exe.to_string_lossy().to_string();
        if owns("dpkg", &["-S", &path]) {
            return InstallKind::Deb;
        }
        if owns("rpm", &["-qf", &path]) {
            return InstallKind::Rpm;
        }
    }
    InstallKind::Manual
}

impl InstallKind {
    /// Nome del file della Release adatto a questa installazione.
    fn asset_name(&self, v: &str) -> Option<String> {
        Some(match self {
            InstallKind::WindowsPortable => format!("BoxSentry-{v}-windows-x64-portable.zip"),
            InstallKind::WindowsInstalled => format!("BoxSentry-{v}-windows-x64-setup.exe"),
            InstallKind::MacApp(_) => format!("BoxSentry-{v}-macos-universal.zip"),
            InstallKind::AppImage(_) => format!("BoxSentry-{v}-linux-x86_64.AppImage"),
            InstallKind::LinuxPortable => format!("BoxSentry-{v}-linux-x86_64.tar.gz"),
            InstallKind::Deb => format!("boxsentry_{v}-1_amd64.deb"),
            InstallKind::Rpm => format!("boxsentry-{v}-1.x86_64.rpm"),
            InstallKind::Manual | InstallKind::MicrosoftStore => return None,
        })
    }

    pub fn can_self_update(&self) -> bool {
        !matches!(self, InstallKind::Manual | InstallKind::MicrosoftStore)
    }
}

// ---------------------------------------------------------------------------
// Download con verifica dell'impronta
// ---------------------------------------------------------------------------

/// Impronta SHA-256 attesa: dal campo `digest` di GitHub o dal file SHA256SUMS.txt della Release.
fn expected_sha256(release: &Release, asset: &Asset) -> Option<String> {
    if let Some(d) = asset.digest.as_deref().and_then(|d| d.strip_prefix("sha256:")) {
        return Some(d.to_lowercase());
    }
    let sums = release.assets.iter().find(|a| a.name == "SHA256SUMS.txt")?;
    let text = http().get(&sums.url).send().ok()?.text().ok()?;
    text.lines().find_map(|l| {
        let (hash, name) = l.split_once(char::is_whitespace)?;
        (name.trim().trim_start_matches('*') == asset.name).then(|| hash.to_lowercase())
    })
}

/// L'aggiornamento a questa versione deve essere firmato?
fn signature_required(version: &str) -> bool {
    !version_lt(version, FIRST_SIGNED)
}

/// Verifica la firma minisign del file scaricato (`<file>.minisig` nella Release).
pub(crate) fn verify_signature(data: &[u8], signature: &str) -> Result<(), String> {
    let pk = minisign_verify::PublicKey::from_base64(MINISIGN_PUBLIC_KEY).map_err(|e| e.to_string())?;
    let sig = minisign_verify::Signature::decode(signature).map_err(|_| tr!("update.err.signature"))?;
    pk.verify(data, &sig, false).map_err(|_| tr!("update.err.signature"))
}

fn check_signature(release: &Release, asset: &Asset, path: &Path) -> Result<(), String> {
    let sig_name = format!("{}.minisig", asset.name);
    let Some(sig_asset) = release.assets.iter().find(|a| a.name == sig_name) else {
        return if signature_required(&release.version) { Err(tr!("update.err.nosignature")) } else { Ok(()) };
    };
    let text = http().get(&sig_asset.url).send().and_then(|r| r.error_for_status()).and_then(|r| r.text()).map_err(|e| e.to_string())?;
    let data = fs::read(path).map_err(|e| e.to_string())?;
    verify_signature(&data, &text)
}

/// Stato di avanzamento del download, condiviso con l'interfaccia.
#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    /// Fase: 0 scaricamento, 1 verifica (impronta e firma), 2 installazione, 3 nuovo tentativo.
    pub stage: std::sync::atomic::AtomicU8,
}

impl Progress {
    pub fn stage(&self) -> u8 {
        self.stage.load(Ordering::Relaxed)
    }
    fn set_stage(&self, s: u8) {
        self.stage.store(s, Ordering::Relaxed);
    }
    pub fn fraction(&self) -> f32 {
        let t = self.total.load(Ordering::Relaxed);
        if t == 0 { 0.0 } else { self.done.load(Ordering::Relaxed) as f32 / t as f32 }
    }
}

/// Tentativi di scaricamento se la connessione cade a metà.
const DOWNLOAD_ATTEMPTS: u32 = 3;

fn download(release: &Release, asset: &Asset, dir: &Path, progress: &Progress) -> Result<PathBuf, String> {
    let expected = expected_sha256(release, asset).ok_or_else(|| tr!("update.err.nochecksum"))?;
    let path = dir.join(&asset.name);
    let mut last_err = String::new();
    let mut got = None;
    for attempt in 1..=DOWNLOAD_ATTEMPTS {
        if attempt > 1 {
            progress.set_stage(3);
            std::thread::sleep(std::time::Duration::from_secs(2 * u64::from(attempt)));
            progress.set_stage(0);
        }
        progress.done.store(0, Ordering::Relaxed);
        match fetch(asset, &path, progress) {
            Ok(h) => {
                got = Some(h);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let Some(got) = got else {
        let _ = fs::remove_file(&path);
        return Err(tr!("update.err.network", error = last_err));
    };
    progress.set_stage(1);
    if got != expected {
        let _ = fs::remove_file(&path);
        return Err(tr!("update.err.checksum"));
    }
    if let Err(e) = check_signature(release, asset, &path) {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    progress.set_stage(2);
    Ok(path)
}

/// Scarica il file calcolando intanto l'impronta SHA-256.
fn fetch(asset: &Asset, path: &Path, progress: &Progress) -> Result<String, String> {
    let mut resp = http_download().get(&asset.url).send().and_then(|r| r.error_for_status()).map_err(|e| e.to_string())?;
    progress.total.store(resp.content_length().unwrap_or(asset.size), Ordering::Relaxed);
    let mut file = fs::File::create(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = resp.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        progress.done.fetch_add(n as u64, Ordering::Relaxed);
    }
    file.flush().map_err(|e| e.to_string())?;
    Ok(hex::encode(hasher.finalize()))
}

// ---------------------------------------------------------------------------
// Installazione
// ---------------------------------------------------------------------------

/// Cosa fare dopo l'installazione.
pub enum Restart {
    /// Avvia questo programma e chiudi BoxSentry.
    Launch(PathBuf, Vec<String>),
    /// Apri l'app macOS e chiudi BoxSentry.
    OpenMacApp(PathBuf),
}

impl Restart {
    pub fn run(self) -> ! {
        match self {
            Restart::Launch(p, args) => {
                let _ = Command::new(p).args(args).spawn();
            }
            Restart::OpenMacApp(app) => {
                let _ = Command::new("open").arg("-n").arg(app).spawn();
            }
        }
        std::process::exit(0);
    }
}

/// Scarica e installa l'aggiornamento. Gira in un thread separato.
pub fn install(release: &Release, kind: &InstallKind, progress: Arc<Progress>) -> Result<Restart, String> {
    let name = kind.asset_name(&release.version).ok_or_else(|| tr!("update.err.manual"))?;
    let asset = release.assets.iter().find(|a| a.name == name).ok_or_else(|| tr!("update.err.noasset", name = name))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Dove scaricare. Su Windows si evita la cartella temporanea: un programma che scarica un
    // eseguibile in %TEMP% e lo avvia è proprio il comportamento che gli antivirus associano
    // ai virus. L'installer va nella cartella Download, la versione portabile accanto a sé.
    let work = match kind {
        InstallKind::WindowsInstalled => dirs::download_dir().unwrap_or_else(std::env::temp_dir),
        InstallKind::WindowsPortable | InstallKind::LinuxPortable => {
            exe.parent().map(Path::to_path_buf).ok_or_else(|| tr!("update.err.manual"))?
        }
        _ => {
            let w = std::env::temp_dir().join(format!("boxsentry-update-{}", release.version));
            let _ = fs::remove_dir_all(&w);
            fs::create_dir_all(&w).map_err(|e| e.to_string())?;
            w
        }
    };
    let file = download(release, asset, &work, &progress)?;

    match kind {
        InstallKind::WindowsPortable => {
            let new_exe = extract_zip_file(&file, "BoxSentry.exe", &work);
            let _ = fs::remove_file(&file);
            swap_exe(&exe, &new_exe?)?;
            Ok(Restart::Launch(exe, vec![]))
        }
        InstallKind::WindowsInstalled => {
            // Si avvia l'installer normale, visibile, come se lo apriste voi dalla cartella
            // Download: nessuna installazione silenziosa in background.
            Ok(Restart::Launch(file, vec![]))
        }
        InstallKind::LinuxPortable => {
            let new_exe = extract_tar_file(&file, "boxsentry", &work);
            let _ = fs::remove_file(&file);
            swap_exe(&exe, &new_exe?)?;
            Ok(Restart::Launch(exe, vec![]))
        }
        InstallKind::AppImage(target) => {
            // Copia accanto al vecchio file e poi rinomina: la sostituzione è istantanea.
            let tmp = target.with_extension("AppImage.new");
            fs::copy(&file, &tmp).map_err(|e| tr!("update.err.write", error = e))?;
            set_executable(&tmp);
            fs::rename(&tmp, target).map_err(|e| tr!("update.err.write", error = e))?;
            Ok(Restart::Launch(target.clone(), vec![]))
        }
        InstallKind::Deb | InstallKind::Rpm => {
            // Serve la password di amministratore: pkexec mostra la finestra di richiesta.
            let f = file.to_string_lossy().to_string();
            let status = if *kind == InstallKind::Deb {
                Command::new("pkexec").args(["apt-get", "install", "-y", &f]).status()
            } else {
                Command::new("pkexec").args(["dnf", "install", "-y", &f]).status()
            };
            match status {
                Ok(s) if s.success() => Ok(Restart::Launch(PathBuf::from("/usr/bin/boxsentry"), vec![])),
                _ => {
                    // In mancanza di pkexec, apriamo il pacchetto con il programma di installazione del sistema.
                    crate::util::open_path(&f);
                    Err(tr!("update.err.package"))
                }
            }
        }
        InstallKind::MacApp(bundle) => {
            let parent = bundle.parent().ok_or("bundle")?;
            let staging = parent.join(".boxsentry-update");
            let _ = fs::remove_dir_all(&staging);
            let ok = Command::new("ditto").arg("-x").arg("-k").arg(&file).arg(&staging).status().is_ok_and(|s| s.success());
            let new_app = staging.join("BoxSentry.app");
            if !ok || !new_app.is_dir() {
                let _ = fs::remove_dir_all(&staging);
                return Err(tr!("update.err.extract"));
            }
            let old = parent.join(".BoxSentry-old.app");
            let _ = fs::remove_dir_all(&old);
            fs::rename(bundle, &old).map_err(|e| tr!("update.err.write", error = e))?;
            if let Err(e) = fs::rename(&new_app, bundle) {
                let _ = fs::rename(&old, bundle);
                return Err(tr!("update.err.write", error = e));
            }
            let _ = fs::remove_dir_all(&old);
            let _ = fs::remove_dir_all(&staging);
            Ok(Restart::OpenMacApp(bundle.clone()))
        }
        InstallKind::Manual | InstallKind::MicrosoftStore => Err(tr!("update.err.manual")),
    }
}

/// Nome della copia vecchia lasciata accanto all'eseguibile durante l'aggiornamento.
fn old_exe_path(exe: &Path) -> PathBuf {
    exe.with_file_name(format!("{}.old", exe.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()))
}

/// Mette la nuova versione al posto di quella in uso con due semplici rinomine nella stessa
/// cartella: niente copie in cartelle temporanee né processi di appoggio.
/// Su Windows un eseguibile in uso non si può sovrascrivere ma si può rinominare.
fn swap_exe(exe: &Path, new_exe: &Path) -> Result<(), String> {
    set_executable(new_exe);
    let old = old_exe_path(exe);
    let _ = fs::remove_file(&old);
    if cfg!(windows) {
        fs::rename(exe, &old).map_err(|e| tr!("update.err.write", error = e))?;
        if let Err(e) = fs::rename(new_exe, exe) {
            let _ = fs::rename(&old, exe); // ripristina la versione precedente
            return Err(tr!("update.err.write", error = e));
        }
    } else {
        // Su Linux la rinomina sostituisce il file anche se è in esecuzione.
        fs::rename(new_exe, exe).map_err(|e| tr!("update.err.write", error = e))?;
    }
    Ok(())
}

/// All'avvio cancella la copia vecchia rimasta dall'ultimo aggiornamento.
pub fn cleanup_old() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = fs::remove_file(old_exe_path(&exe));
    }
}

fn set_executable(_p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(_p, fs::Permissions::from_mode(0o755));
    }
}

/// Estrae dallo zip il file con questo nome (in qualsiasi sottocartella).
fn extract_zip_file(zip_path: &Path, file_name: &str, dir: &Path) -> Result<PathBuf, String> {
    let f = fs::File::open(zip_path).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| e.to_string())?;
        let matches = entry.enclosed_name().is_some_and(|p| p.file_name().is_some_and(|n| n == file_name));
        if matches {
            let out = dir.join(format!("new-{file_name}"));
            let mut o = fs::File::create(&out).map_err(|e| e.to_string())?;
            std::io::copy(&mut entry, &mut o).map_err(|e| e.to_string())?;
            return Ok(out);
        }
    }
    Err(tr!("update.err.extract"))
}

/// Estrae dal .tar.gz il file con questo nome (in qualsiasi sottocartella).
fn extract_tar_file(tgz: &Path, file_name: &str, dir: &Path) -> Result<PathBuf, String> {
    let f = fs::File::open(tgz).map_err(|e| e.to_string())?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(f));
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let is_match = entry.path().ok().is_some_and(|p| p.file_name().is_some_and(|n| n == file_name));
        if is_match {
            let out = dir.join(format!("new-{file_name}"));
            let mut o = fs::File::create(&out).map_err(|e| e.to_string())?;
            std::io::copy(&mut entry, &mut o).map_err(|e| e.to_string())?;
            set_executable(&out);
            return Ok(out);
        }
    }
    Err(tr!("update.err.extract"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_names() {
        assert_eq!(InstallKind::WindowsInstalled.asset_name("1.2.3").unwrap(), "BoxSentry-1.2.3-windows-x64-setup.exe");
        assert_eq!(InstallKind::Deb.asset_name("1.2.3").unwrap(), "boxsentry_1.2.3-1_amd64.deb");
        assert_eq!(InstallKind::Rpm.asset_name("1.2.3").unwrap(), "boxsentry-1.2.3-1.x86_64.rpm");
        assert!(InstallKind::Manual.asset_name("1.2.3").is_none());
    }

    /// Prova reale su GitHub: scarica il file più piccolo dell'ultima Release e ne verifica l'impronta.
    /// Si esegue a mano: `cargo test live_download -- --ignored`
    #[test]
    #[ignore]
    fn live_download_verifies_checksum() {
        let v: Value = http().get(format!("https://api.github.com/repos/{REPO}/releases/latest")).send().unwrap().json().unwrap();
        let release = Release {
            version: v["tag_name"].as_str().unwrap().trim_start_matches('v').to_string(),
            page: String::new(),
            notes: String::new(),
            assets: v["assets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| Asset {
                    name: x["name"].as_str().unwrap().into(),
                    url: x["browser_download_url"].as_str().unwrap().into(),
                    size: x["size"].as_u64().unwrap(),
                    digest: x["digest"].as_str().map(String::from),
                })
                .collect(),
        };
        let asset = release.assets.iter().filter(|a| a.name != "SHA256SUMS.txt").min_by_key(|a| a.size).unwrap().clone();
        let dir = std::env::temp_dir().join("boxsentry-live-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = Progress::default();
        let file = download(&release, &asset, &dir, &p).expect("download verificato");
        assert_eq!(fs::metadata(file).unwrap().len(), asset.size);
        // Un'impronta sbagliata deve essere rifiutata.
        let mut bad = asset.clone();
        bad.digest = Some(format!("sha256:{}", "0".repeat(64)));
        assert!(download(&release, &bad, &dir, &p).is_err());
    }

    #[test]
    fn archives_roundtrip() {
        let dir = std::env::temp_dir().join("boxsentry-test-archives");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // zip
        let zp = dir.join("a.zip");
        {
            let mut w = zip::ZipWriter::new(fs::File::create(&zp).unwrap());
            w.start_file("BoxSentry-9.9.9/BoxSentry.exe", zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(b"exe").unwrap();
            w.finish().unwrap();
        }
        let out = extract_zip_file(&zp, "BoxSentry.exe", &dir).unwrap();
        assert_eq!(fs::read(out).unwrap(), b"exe");
        // tar.gz
        let tp = dir.join("a.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(fs::File::create(&tp).unwrap(), flate2::Compression::fast());
            let mut t = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            h.set_size(3);
            h.set_mode(0o755);
            h.set_cksum();
            t.append_data(&mut h, "BoxSentry-9.9.9/boxsentry", &b"bin"[..]).unwrap();
            t.into_inner().unwrap().finish().unwrap();
        }
        let out = extract_tar_file(&tp, "boxsentry", &dir).unwrap();
        assert_eq!(fs::read(out).unwrap(), b"bin");
    }

    #[test]
    fn sostituzione_eseguibile() {
        let dir = std::env::temp_dir().join("boxsentry-test-swap");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("boxsentry");
        let new = dir.join("new-boxsentry");
        fs::write(&exe, b"old").unwrap();
        fs::write(&new, b"new").unwrap();
        swap_exe(&exe, &new).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        assert!(!new.exists());
        assert_eq!(old_exe_path(&exe), dir.join("boxsentry.old"));
    }
    #[test]
    fn novita_in_testo() {
        let md = "## BoxSentry 0.9.1 — aggiornamenti\r\n\r\n### Novità\r\n- **Firma** verificata con [minisign](https://x.example)\r\n  - sotto `voce`\r\n\r\n\r\n---\r\n| File | Per |\r\n|---|---|";
        let t = plain_notes(md);
        assert_eq!(t, "BOXSENTRY 0.9.1 — AGGIORNAMENTI\n\nNOVITÀ\n• Firma verificata con minisign\n  • sotto voce");
    }

    #[test]
    fn firma_minisign() {
        let sig = r#"untrusted comment: signature from minisign secret key
RUTJHwI6/aqZ7sgjkaBRnA8czDr7KL0Fh+h7IO/80JXzcXuVL6gpIaCVtPXsfbEuGzw4sXmUX8grZgvnKY/YHZ5sh+uI0TPXlwQ=
trusted comment: test
lQfyQ9njJWNbpTnlJ6buOIcCJcJ0CvqwurNnf1vE7YDQZXWD0QXXRjDptWL4B3o5euWMlHI9k7ZYDJ5/CUOBCw=="#;
        assert!(verify_signature(b"BoxSentry", sig).is_ok());
        assert!(verify_signature(b"BoxSentrY", sig).is_err());
        assert!(verify_signature(b"BoxSentry", "non una firma").is_err());
        assert!(!signature_required("0.9.0"));
        assert!(signature_required("0.9.1"));
        assert!(signature_required("1.0.0"));
    }
}
