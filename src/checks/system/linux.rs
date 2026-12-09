//! Controlli specifici per Linux.

use std::path::Path;

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::run;

pub fn scan() -> Vec<Finding> {
    [updates(), flatpak_updates(), snap_updates(), reboot_required(), firewall(), encryption(), secure_boot(), ssh()]
        .into_iter()
        .flatten()
        .collect()
}

/// App e runtime Flatpak con un aggiornamento disponibile (utente e sistema).
fn flatpak_updates() -> Option<Finding> {
    if !has("flatpak") {
        return None;
    }
    let s = run("flatpak", &["remote-ls", "--updates", "--columns=application"])?;
    let count = count_flatpak(&s);
    (count > 0).then(|| {
        f(Severity::Warning, tr!("linux.flatpak.title"))
            .detail(tr!("linux.flatpak.detail", count = count))
            .advice(tr!("linux.flatpak.a1"))
    })
}

/// Snap con un aggiornamento disponibile.
fn snap_updates() -> Option<Finding> {
    if !has("snap") {
        return None;
    }
    let s = run("snap", &["refresh", "--list"])?;
    let count = count_snap(&s);
    (count > 0).then(|| {
        f(Severity::Warning, tr!("linux.snap.title"))
            .detail(tr!("linux.snap.detail", count = count))
            .advice(tr!("linux.snap.a1"))
    })
}

/// Righe con un identificativo Flatpak (es. org.mozilla.firefox); ignora avvisi ed errori.
fn count_flatpak(s: &str) -> usize {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains(' ') && l.matches('.').count() >= 2)
        .count()
}

/// Righe della tabella di `snap refresh --list`, senza l'intestazione.
fn count_snap(s: &str) -> usize {
    let mut lines = s.lines().filter(|l| !l.trim().is_empty());
    match lines.next() {
        Some(h) if h.starts_with("Name") => lines.count(),
        _ => 0, // "All snaps up to date." o un errore
    }
}


fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

fn has(cmd: &str) -> bool {
    run("sh", &["-c", &format!("command -v {cmd}")]).is_some_and(|s| !s.trim().is_empty())
}

fn updates() -> Option<Finding> {
    // Numero di aggiornamenti disponibili (senza permessi di amministratore).
    let (count, cmd) = if Path::new("/usr/lib/update-notifier/apt-check").exists() {
        // apt-check scrive "aggiornamenti;aggiornamenti_sicurezza" su stderr.
        let s = run("/usr/lib/update-notifier/apt-check", &[])?;
        let n = s.trim().split(';').next()?.parse::<usize>().ok()?;
        (n, "sudo apt update && sudo apt upgrade")
    } else if has("apt") {
        let s = run("apt", &["list", "--upgradable"])?;
        (s.lines().filter(|l| l.contains("[upgradable")).count(), "sudo apt update && sudo apt upgrade")
    } else if has("dnf") {
        let s = run("dnf", &["-q", "check-update", "--refresh"])?;
        (s.lines().filter(|l| l.split_whitespace().count() == 3).count(), "sudo dnf upgrade --refresh")
    } else if has("checkupdates") {
        let s = run("checkupdates", &[])?;
        (s.lines().filter(|l| l.contains("->")).count(), "sudo pacman -Syu")
    } else {
        return None;
    };
    Some(if count == 0 {
        f(Severity::Ok, tr!("linux.updates.ok"))
    } else {
        f(Severity::Warning, tr!("linux.updates.title"))
            .detail(tr!("linux.updates.detail", count = count))
            .advice(tr!("linux.updates.a1", cmd = cmd))
            .advice(tr!("linux.updates.a2"))
    })
}

fn reboot_required() -> Option<Finding> {
    Path::new("/var/run/reboot-required").exists().then(|| {
        f(Severity::Warning, tr!("linux.reboot.title"))
            .detail(tr!("linux.reboot.detail"))
            .advice(tr!("linux.reboot.a1"))
    })
}

fn firewall() -> Option<Finding> {
    let active = |svc: &str| run("systemctl", &["is-active", svc]).is_some_and(|s| s.trim() == "active");
    let on = active("ufw") || active("firewalld") || active("nftables");
    Some(if on {
        f(Severity::Ok, tr!("linux.firewall.ok"))
    } else {
        f(Severity::Warning, tr!("linux.firewall.title"))
            .detail(tr!("linux.firewall.detail"))
            .advice(tr!("linux.firewall.a1"))
            .advice(tr!("linux.firewall.a2"))
    })
}

fn encryption() -> Option<Finding> {
    let s = run("lsblk", &["-r", "-o", "TYPE,FSTYPE"])?;
    let encrypted = s.lines().any(|l| l.starts_with("crypt") || l.contains("crypto_LUKS"));
    Some(if encrypted {
        f(Severity::Ok, tr!("linux.luks.ok"))
    } else {
        f(Severity::Warning, tr!("sys.disk_unencrypted.title"))
            .detail(tr!("sys.disk_unencrypted.detail"))
            .advice(tr!("linux.luks.a1"))
            .advice(tr!("linux.luks.a2"))
    })
}

fn secure_boot() -> Option<Finding> {
    if !Path::new("/sys/firmware/efi").exists() {
        return Some(f(Severity::Info, tr!("linux.bios.title")).detail(tr!("linux.bios.detail")));
    }
    let dir = std::fs::read_dir("/sys/firmware/efi/efivars").ok()?;
    let path = dir.flatten().map(|e| e.path()).find(|p| {
        p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("SecureBoot-8be4df61"))
    })?;
    let bytes = std::fs::read(path).ok()?;
    Some(if bytes.get(4) == Some(&1) {
        f(Severity::Ok, tr!("sys.secureboot.ok"))
    } else {
        f(Severity::Info, tr!("sys.secureboot.off"))
            .detail(tr!("linux.secureboot.detail"))
            .advice(tr!("linux.secureboot.a1"))
    })
}

fn ssh() -> Option<Finding> {
    let active = ["ssh", "sshd"]
        .iter()
        .any(|s| run("systemctl", &["is-active", s]).is_some_and(|o| o.trim() == "active"));
    if !active {
        return None;
    }
    // Configurazione effettiva: file principale + drop-in.
    let mut conf = std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
    if let Ok(dir) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        for e in dir.flatten() {
            conf.push('\n');
            conf.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
        }
    }
    let value = |key: &str| {
        conf.lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .find(|l| l.to_lowercase().starts_with(&key.to_lowercase()))
            .and_then(|l| l.split_whitespace().nth(1))
            .map(str::to_lowercase)
    };
    let root = value("PermitRootLogin").as_deref() == Some("yes");
    let pwd = value("PasswordAuthentication").as_deref() != Some("no");
    if !root && !pwd {
        return Some(f(Severity::Ok, tr!("linux.ssh.ok")));
    }
    let mut finding = f(Severity::Warning, tr!("linux.ssh.title"));
    if root {
        finding = finding.advice(tr!("linux.ssh.root"));
    }
    if pwd {
        finding = finding.advice(tr!("linux.ssh.password"));
    }
    Some(finding.advice(tr!("linux.ssh.disable")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn conteggi_flatpak_snap() {
        assert_eq!(super::count_flatpak("org.mozilla.firefox\norg.gnome.Platform\n"), 2);
        assert_eq!(super::count_flatpak("error: Unable to load summary from remote flathub: Could not resolve hostname\n"), 0);
        assert_eq!(super::count_snap("All snaps up to date.\n"), 0);
        assert_eq!(super::count_snap("Name     Version  Rev  Size  Publisher  Notes\nfirefox  147.0  7000  300MB  mozilla✓  -\n"), 1);
    }
}
