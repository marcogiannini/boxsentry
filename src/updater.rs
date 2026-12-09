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
    Ok(Some(Release { version, page: v["html_url"].as_str().unwrap_or(RELEASES_URL).to_string(), assets }))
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
}

pub fn install_kind() -> InstallKind {
    if cfg!(debug_assertions) {
        return InstallKind::Manual;
    }
    let exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).unwrap_or_default();
    let portable = crate::config::portable_dir().is_some();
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
            InstallKind::Manual => return None,
        })
    }

    pub fn can_self_update(&self) -> bool {
        *self != InstallKind::Manual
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

/// Stato di avanzamento del download, condiviso con l'interfaccia.
#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
}

impl Progress {
    pub fn fraction(&self) -> f32 {
        let t = self.total.load(Ordering::Relaxed);
        if t == 0 { 0.0 } else { self.done.load(Ordering::Relaxed) as f32 / t as f32 }
    }
}

fn download(release: &Release, asset: &Asset, dir: &Path, progress: &Progress) -> Result<PathBuf, String> {
    let expected = expected_sha256(release, asset).ok_or_else(|| tr!("update.err.nochecksum"))?;
    let mut resp = http_download().get(&asset.url).send().and_then(|r| r.error_for_status()).map_err(|e| e.to_string())?;
    progress.total.store(resp.content_length().unwrap_or(asset.size), Ordering::Relaxed);
    let path = dir.join(&asset.name);
    let mut file = fs::File::create(&path).map_err(|e| e.to_string())?;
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
    let got = hex::encode(hasher.finalize());
    if got != expected {
        let _ = fs::remove_file(&path);
        return Err(tr!("update.err.checksum"));
    }
    Ok(path)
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
    let work = std::env::temp_dir().join(format!("boxsentry-update-{}", release.version));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let file = download(release, asset, &work, &progress)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;

    match kind {
        InstallKind::WindowsPortable => {
            let new_exe = extract_zip_file(&file, "BoxSentry.exe", &work)?;
            self_replace::self_replace(&new_exe).map_err(|e| e.to_string())?;
            Ok(Restart::Launch(exe, vec![]))
        }
        InstallKind::WindowsInstalled => {
            // L'installer chiude BoxSentry, sostituisce i file e lo riavvia.
            Ok(Restart::Launch(
                file,
                ["/SILENT", "/SP-", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS"].iter().map(|s| s.to_string()).collect(),
            ))
        }
        InstallKind::LinuxPortable => {
            let new_exe = extract_tar_file(&file, "boxsentry", &work)?;
            self_replace::self_replace(&new_exe).map_err(|e| e.to_string())?;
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
        InstallKind::Manual => Err(tr!("update.err.manual")),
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
}
