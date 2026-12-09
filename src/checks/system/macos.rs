//! Controlli specifici per macOS.

use crate::model::{Category, Finding, Severity};
use crate::tr;
use crate::util::run;

pub fn scan() -> Vec<Finding> {
    [updates(), filevault(), firewall(), sip(), gatekeeper()].into_iter().flatten().collect()
}

fn f(sev: Severity, title: String) -> Finding {
    Finding::new(Category::System, sev, title)
}

fn updates() -> Option<Finding> {
    let s = run("softwareupdate", &["-l"])?;
    let pending: Vec<&str> = s.lines().filter_map(|l| l.trim().strip_prefix("* Label:")).map(str::trim).collect();
    Some(if pending.is_empty() {
        f(Severity::Ok, tr!("mac.updates.ok"))
    } else {
        f(Severity::Warning, tr!("mac.updates.title"))
            .detail(pending.join(", "))
            .advice(tr!("mac.updates.a1"))
            .advice(tr!("mac.updates.a2"))
    })
}

fn filevault() -> Option<Finding> {
    let s = run("fdesetup", &["status"])?;
    Some(if s.contains("FileVault is On") {
        f(Severity::Ok, tr!("mac.filevault.ok"))
    } else {
        f(Severity::Critical, tr!("mac.filevault.title"))
            .detail(tr!("sys.disk_unencrypted.detail"))
            .advice(tr!("mac.filevault.a1"))
            .advice(tr!("mac.filevault.a2"))
    })
}

fn firewall() -> Option<Finding> {
    let s = run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"])?;
    Some(if s.contains("enabled") {
        f(Severity::Ok, tr!("mac.firewall.ok"))
    } else {
        f(Severity::Warning, tr!("mac.firewall.title")).advice(tr!("mac.firewall.a1"))
    })
}

fn sip() -> Option<Finding> {
    let s = run("csrutil", &["status"])?;
    Some(if s.contains("enabled") {
        f(Severity::Ok, tr!("mac.sip.ok"))
    } else {
        f(Severity::Critical, tr!("mac.sip.title")).advice(tr!("mac.sip.a1"))
    })
}

fn gatekeeper() -> Option<Finding> {
    let s = run("spctl", &["--status"])?;
    Some(if s.contains("enabled") {
        f(Severity::Ok, tr!("mac.gatekeeper.ok"))
    } else {
        f(Severity::Warning, tr!("mac.gatekeeper.title"))
            .detail(tr!("mac.gatekeeper.detail"))
            .advice(tr!("mac.gatekeeper.a1"))
    })
}
