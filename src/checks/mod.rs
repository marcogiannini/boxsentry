pub mod access;
pub mod browser;
pub mod dnstest;
pub mod domain;
pub mod filecheck;
pub mod headers;
pub mod hijack;
pub mod lan;
pub mod link;
pub mod leaks;
// Non su Windows: vedi access::credential_checks.
#[cfg(not(windows))]
pub mod mozpass;
pub mod netinfo;
pub mod network;
pub mod passgen;
pub mod photos;
pub mod privacy;
pub mod macros;
pub mod processes;
pub mod remote;
pub mod tasks;
pub mod winprotect;
pub mod pwaudit;
pub mod qr;
pub mod sender;
pub mod sensitive;
pub mod software;
pub mod speedtest;
pub mod startup;
pub mod wifi;
pub mod system;
pub mod tools;
pub mod vpntest;

use crate::model::Finding;

/// Scansione completa del computer (sistema, accesso e dati, browser, privacy, rete), con le
/// aree controllate in parallelo. Usata dalla riga di comando e dalla scansione automatica.
pub fn full_scan() -> Vec<Finding> {
    std::thread::scope(|s| {
        let jobs: Vec<std::thread::ScopedJoinHandle<Vec<Finding>>> =
            vec![s.spawn(system::scan), s.spawn(access::scan), s.spawn(browser::scan), s.spawn(privacy::scan), s.spawn(network::scan)];
        jobs.into_iter().flat_map(|j| j.join().unwrap_or_default()).collect()
    })
}
