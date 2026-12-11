//! Misura della velocità della connessione con i server di test di Cloudflare
//! (speed.cloudflare.com, lo stesso servizio usato dalla pagina ufficiale e da molti
//! strumenti open source). Parte solo quando lo chiedi, non durante il controllo completo,
//! e non conta nel punteggio.
//!
//! Endpoint documentati: GET /__down?bytes=N e POST /__up?bytes=N. Per i flussi in
//! parallelo Cloudflare indica gli host t0…t3.speed.cloudflare.com, uno per connessione.

use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;

const BASE: &str = "https://speed.cloudflare.com";
const DOWN_SECS: u64 = 8;
const UP_SECS: u64 = 6;
const STREAMS: usize = 4;

#[derive(Debug, Clone, Default)]
pub struct SpeedResult {
    pub ping_ms: f64,
    pub jitter_ms: f64,
    pub down_mbps: f64,
    pub up_mbps: f64,
    /// Città del server usato, se Cloudflare la comunica.
    pub server: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Phase {
    Ping,
    Download,
    Upload,
}

fn client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("BoxSentry/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("client HTTP")
}

/// Mediana e variazione media tra misure consecutive (jitter), in millisecondi.
pub(crate) fn median_jitter(samples: &[f64]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let median = if s.len() % 2 == 1 { s[s.len() / 2] } else { (s[s.len() / 2 - 1] + s[s.len() / 2]) / 2.0 };
    let jitter = if samples.len() > 1 { samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (samples.len() - 1) as f64 } else { 0.0 };
    (median, jitter)
}

/// Megabit al secondo.
pub(crate) fn mbps(bytes: u64, secs: f64) -> f64 {
    if secs <= 0.0 { 0.0 } else { bytes as f64 * 8.0 / secs / 1_000_000.0 }
}

pub fn run(progress: impl Fn(Phase)) -> Result<SpeedResult, String> {
    let c = client();
    let mut result = SpeedResult::default();

    // Server usato (facoltativo).
    if let Ok(v) = c.get(format!("{BASE}/meta")).send().and_then(|r| r.json::<Value>()) {
        result.server = match (v["city"].as_str(), v["colo"].as_str()) {
            (Some(city), Some(colo)) => Some(format!("{city} ({colo})")),
            (None, Some(colo)) => Some(colo.to_string()),
            (Some(city), None) => Some(city.to_string()),
            _ => None,
        };
    }

    // Latenza: richieste minime ripetute sulla stessa connessione.
    progress(Phase::Ping);
    let mut samples = Vec::new();
    for i in 0..11 {
        let t = Instant::now();
        let ok = c.get(format!("{BASE}/__down?bytes=0")).send().and_then(|r| r.error_for_status()).and_then(|r| r.bytes()).is_ok();
        // La prima richiesta apre la connessione: non conta.
        if ok && i > 0 {
            samples.push(t.elapsed().as_secs_f64() * 1000.0);
        }
    }
    if samples.is_empty() {
        return Err(crate::tr!("speed.err"));
    }
    (result.ping_ms, result.jitter_ms) = median_jitter(&samples);

    // Download: più flussi in parallelo per qualche secondo; il primo secondo serve a
    // "scaldare" la connessione e non viene conteggiato.
    progress(Phase::Download);
    result.down_mbps = measure(DOWN_SECS, |n, stop, counted| {
        let c = client();
        while !stop.load(Ordering::Relaxed) {
            let Ok(mut resp) = c.get(format!("https://t{n}.speed.cloudflare.com/__down?bytes=25000000")).send().and_then(|r| r.error_for_status()) else { break };
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                match resp.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => counted(n as u64),
                }
            }
        }
    });

    progress(Phase::Upload);
    result.up_mbps = measure(UP_SECS, |n, stop, counted| {
        let c = client();
        let body = vec![0u8; 2_000_000];
        while !stop.load(Ordering::Relaxed) {
            let sent = c
                .post(format!("https://t{n}.speed.cloudflare.com/__up?bytes={}", body.len()))
                .header("Content-Type", "application/octet-stream")
                .body(body.clone())
                .send()
                .and_then(|r| r.error_for_status());
            if sent.is_err() {
                break;
            }
            counted(body.len() as u64);
        }
    });

    if result.down_mbps <= 0.0 {
        return Err(crate::tr!("speed.err"));
    }
    Ok(result)
}

/// Avvia `STREAMS` flussi per `secs` secondi e restituisce la velocità media in Mbit/s.
/// Si contano solo i dati passati tra la fine del primo secondo e lo stop.
fn measure(secs: u64, worker: impl Fn(usize, &AtomicBool, &dyn Fn(u64)) + Sync) -> f64 {
    let stop = AtomicBool::new(false);
    let warm = AtomicBool::new(false);
    let bytes = AtomicU64::new(0);
    let window = Duration::from_secs(secs.saturating_sub(1).max(1));
    std::thread::scope(|s| {
        for n in 0..STREAMS {
            let (worker, warm, stop, bytes) = (&worker, &warm, &stop, &bytes);
            s.spawn(move || {
                let count = |n: u64| {
                    if warm.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
                        bytes.fetch_add(n, Ordering::Relaxed);
                    }
                };
                worker(n, stop, &count);
            });
        }
        std::thread::sleep(Duration::from_secs(1));
        warm.store(true, Ordering::Relaxed);
        std::thread::sleep(window);
        stop.store(true, Ordering::Relaxed);
    });
    mbps(bytes.load(Ordering::Relaxed), window.as_secs_f64())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn calcoli() {
        let (m, j) = median_jitter(&[20.0, 22.0, 21.0, 30.0]);
        assert_eq!(m, 21.5);
        assert!((j - (2.0 + 1.0 + 9.0) / 3.0).abs() < 1e-9);
        assert_eq!(mbps(12_500_000, 1.0), 100.0);
        assert_eq!(median_jitter(&[]), (0.0, 0.0));
    }
}
