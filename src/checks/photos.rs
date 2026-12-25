//! Foto con la posizione GPS: le fotocamere e gli smartphone salvano nei dati EXIF le
//! coordinate del punto in cui è stata scattata la foto. Se la foto viene pubblicata o inviata
//! così com'è, chi la riceve può sapere dove abiti o dove ti trovi.
//!
//! BoxSentry cerca le coordinate nelle foto (JPEG, HEIC/HEIF, AVIF, PNG, WebP, TIFF, DNG) e
//! può toglierle: azzera solo i dati di posizione, senza ricomprimere l'immagine né cambiare
//! la dimensione del file. Tutto avviene sul computer, nulla viene inviato.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Foto con le coordinate GPS.
#[derive(Clone, Debug, PartialEq)]
pub struct PhotoGps {
    pub path: PathBuf,
    pub lat: f64,
    pub lon: f64,
}

/// Esito della ricerca.
#[derive(Clone, Debug, Default)]
pub struct ScanResult {
    pub scanned: usize,
    pub found: Vec<PhotoGps>,
    /// Interrotta perché le foto erano troppe.
    pub truncated: bool,
}

const EXTENSIONS: &[&str] = &["jpg", "jpeg", "jfif", "heic", "heif", "avif", "png", "webp", "tif", "tiff", "dng"];
const MAX_FILES: usize = 50_000;

// ---------------------------------------------------------------------------
// Lettura della struttura TIFF (usata dai dati EXIF)
// ---------------------------------------------------------------------------

struct Tiff<'a> {
    b: &'a [u8],
    le: bool,
}

impl Tiff<'_> {
    fn u16(&self, o: usize) -> Option<u16> {
        let s: [u8; 2] = self.b.get(o..o + 2)?.try_into().ok()?;
        Some(if self.le { u16::from_le_bytes(s) } else { u16::from_be_bytes(s) })
    }
    fn u32(&self, o: usize) -> Option<u32> {
        let s: [u8; 4] = self.b.get(o..o + 4)?.try_into().ok()?;
        Some(if self.le { u32::from_le_bytes(s) } else { u32::from_be_bytes(s) })
    }
}

fn tiff_header(b: &[u8]) -> Option<Tiff<'_>> {
    match b.get(..4)? {
        [b'I', b'I', 42, 0] => Some(Tiff { b, le: true }),
        [b'M', b'M', 0, 42] => Some(Tiff { b, le: false }),
        _ => None,
    }
}

fn type_size(t: u16) -> usize {
    match t {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 => 4,
        5 | 10 | 12 => 8,
        _ => 0,
    }
}

/// Posizione della cartella (IFD) GPS dentro il blocco TIFF.
fn gps_ifd(t: &Tiff) -> Option<usize> {
    let ifd0 = t.u32(4)? as usize;
    let n = t.u16(ifd0)? as usize;
    (0..n.min(1000)).find_map(|i| {
        let e = ifd0 + 2 + i * 12;
        (t.u16(e)? == 0x8825).then(|| t.u32(e + 8).map(|v| v as usize)).flatten()
    })
}

/// Coordinate GPS (gradi decimali) contenute in un blocco TIFF/EXIF.
pub(crate) fn gps_coords(tiff: &[u8]) -> Option<(f64, f64)> {
    let t = tiff_header(tiff)?;
    let gps = gps_ifd(&t)?;
    let n = t.u16(gps)? as usize;
    let (mut lat, mut lon, mut lat_ref, mut lon_ref) = (None, None, b'N', b'E');
    for i in 0..n.min(200) {
        let e = gps + 2 + i * 12;
        let (tag, typ, count) = (t.u16(e)?, t.u16(e + 2)?, t.u32(e + 4)?);
        match tag {
            1 | 3 if typ == 2 => {
                let r = *tiff.get(e + 8)?;
                if tag == 1 { lat_ref = r } else { lon_ref = r }
            }
            2 | 4 if typ == 5 && count == 3 => {
                let off = t.u32(e + 8)? as usize;
                let rat = |k: usize| -> Option<f64> {
                    let (num, den) = (t.u32(off + k * 8)?, t.u32(off + k * 8 + 4)?);
                    (den != 0).then_some(num as f64 / den as f64)
                };
                let deg = rat(0)? + rat(1).unwrap_or(0.0) / 60.0 + rat(2).unwrap_or(0.0) / 3600.0;
                if tag == 2 { lat = Some(deg) } else { lon = Some(deg) }
            }
            _ => {}
        }
    }
    let (mut lat, mut lon) = (lat?, lon?);
    if lat == 0.0 && lon == 0.0 {
        return None;
    }
    if lat_ref == b'S' {
        lat = -lat;
    }
    if lon_ref == b'W' {
        lon = -lon;
    }
    Some((lat, lon))
}

/// Azzera tutti i dati GPS del blocco TIFF (i valori e le voci della cartella GPS), lasciando
/// la struttura valida e la lunghezza invariata. Restituisce `true` se c'era qualcosa da togliere.
pub(crate) fn strip_gps(tiff: &mut [u8]) -> bool {
    let Some(t) = tiff_header(tiff) else { return false };
    let Some(gps) = gps_ifd(&t) else { return false };
    let Some(n) = t.u16(gps).map(|n| n as usize) else { return false };
    if n == 0 {
        return false;
    }
    let mut ranges = Vec::new();
    for i in 0..n.min(200) {
        let e = gps + 2 + i * 12;
        let (Some(typ), Some(count), Some(off)) = (t.u16(e + 2), t.u32(e + 4), t.u32(e + 8)) else { break };
        let size = type_size(typ).saturating_mul(count as usize);
        if size > 4 {
            ranges.push((off as usize, size));
        }
    }
    let entries_end = gps + 2 + n * 12;
    if entries_end > tiff.len() {
        return false;
    }
    for (off, size) in ranges {
        if let Some(r) = tiff.get_mut(off..off.saturating_add(size)) {
            r.fill(0);
        }
    }
    // Nessuna voce nella cartella GPS: il numero di voci e le voci diventano zero.
    tiff[gps..entries_end].fill(0);
    true
}

// ---------------------------------------------------------------------------
// Contenitori: dove si trova il blocco EXIF nel file
// ---------------------------------------------------------------------------

/// Dove si trova il blocco TIFF nel file e, per i PNG, il blocco da cui ricalcolare il CRC.
#[derive(Debug, PartialEq)]
pub(crate) struct ExifLoc {
    pub start: usize,
    pub end: usize,
    /// PNG: (inizio del tipo del blocco, posizione del CRC).
    pub png_crc: Option<(usize, usize)>,
}

pub(crate) fn locate_exif(b: &[u8]) -> Option<ExifLoc> {
    // TIFF e DNG: il file stesso è un blocco TIFF.
    if tiff_header(b).is_some() {
        return Some(ExifLoc { start: 0, end: b.len(), png_crc: None });
    }
    // PNG: blocco "eXIf", protetto da un CRC.
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        let mut p = 8;
        while p + 12 <= b.len() {
            let len = u32::from_be_bytes(b[p..p + 4].try_into().ok()?) as usize;
            let kind = &b[p + 4..p + 8];
            let data = p + 8;
            let crc = data.checked_add(len)?;
            if crc + 4 > b.len() {
                return None;
            }
            if kind == b"eXIf" {
                let skip = if b[data..crc].starts_with(b"Exif\0\0") { 6 } else { 0 };
                return Some(ExifLoc { start: data + skip, end: crc, png_crc: Some((p + 4, crc)) });
            }
            if kind == b"IDAT" || kind == b"IEND" {
                return None;
            }
            p = crc + 4;
        }
        return None;
    }
    // JPEG, WebP, HEIC/HEIF, AVIF: il blocco inizia con "Exif\0\0" seguito dall'intestazione TIFF.
    let pos = b.windows(10).position(|w| w.starts_with(b"Exif\0\0") && tiff_header(&w[6..]).is_some())?;
    let start = pos + 6;
    // In un JPEG il blocco finisce con il segmento APP1 (lunghezza nei 2 byte prima di "Exif").
    let end = if b.starts_with(&[0xFF, 0xD8]) && pos >= 2 {
        (pos + u16::from_be_bytes([b[pos - 2], b[pos - 1]]) as usize).saturating_sub(2).min(b.len())
    } else {
        b.len()
    };
    Some(ExifLoc { start, end, png_crc: None })
}

fn read_head(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::fs::File::open(path)?.take(max).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Legge le coordinate di una foto (solo l'inizio del file quando basta).
pub fn photo_coords(path: &Path) -> Option<(f64, f64)> {
    let head = read_head(path, 256 * 1024).ok()?;
    if let Some(loc) = locate_exif(&head) {
        let c = gps_coords(&head[loc.start..loc.end.min(head.len())]);
        if c.is_some() || loc.end <= head.len() {
            return c;
        }
    }
    // HEIC, AVIF e WebP possono avere i dati EXIF più avanti nel file.
    let ext = path.extension()?.to_string_lossy().to_lowercase();
    if !["heic", "heif", "avif", "webp", "tif", "tiff", "dng"].contains(&ext.as_str()) {
        return None;
    }
    let all = read_head(path, 200 * 1024 * 1024).ok()?;
    let loc = locate_exif(&all)?;
    gps_coords(&all[loc.start..loc.end])
}

/// Toglie la posizione da una foto, scrivendo solo i byte cambiati e lasciando invariata la
/// data di modifica del file.
pub fn remove_gps(path: &Path) -> std::io::Result<bool> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > 200 * 1024 * 1024 {
        return Ok(false);
    }
    let mut buf = std::fs::read(path)?;
    let Some(loc) = locate_exif(&buf) else { return Ok(false) };
    if !strip_gps(&mut buf[loc.start..loc.end]) {
        return Ok(false);
    }
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(loc.start as u64))?;
    file.write_all(&buf[loc.start..loc.end])?;
    if let Some((kind, crc_at)) = loc.png_crc {
        let mut crc = flate2::Crc::new();
        crc.update(&buf[kind..crc_at]);
        file.seek(SeekFrom::Start(crc_at as u64))?;
        file.write_all(&crc.sum().to_be_bytes())?;
    }
    file.flush()?;
    if let Ok(m) = meta.modified() {
        let _ = file.set_modified(m);
    }
    Ok(true)
}

/// Cerca le foto con la posizione in una cartella (e nelle sottocartelle, escluse quelle
/// nascoste). `progress` conta le foto analizzate; `cancel` interrompe la ricerca.
pub fn scan(root: &Path, progress: Arc<AtomicUsize>, cancel: Arc<AtomicBool>) -> ScanResult {
    let mut res = ScanResult::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if cancel.load(Ordering::Relaxed) {
                return res;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() && p.extension().is_some_and(|x| EXTENSIONS.contains(&x.to_string_lossy().to_lowercase().as_str())) {
                if res.scanned >= MAX_FILES {
                    res.truncated = true;
                    return res;
                }
                res.scanned += 1;
                progress.store(res.scanned, Ordering::Relaxed);
                if let Some((lat, lon)) = photo_coords(&p) {
                    res.found.push(PhotoGps { path: p, lat, lon });
                }
            }
        }
    }
    res
}

/// Cartella predefinita: Immagini dell'utente.
pub fn default_folder() -> Option<PathBuf> {
    dirs::picture_dir().or_else(dirs::home_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Blocco TIFF little endian con IFD0 → GPS (Foggia: 41°27'N 15°33'E).
    fn tiff_with_gps() -> Vec<u8> {
        let mut t = vec![b'I', b'I', 42, 0, 8, 0, 0, 0];
        // IFD0 a 8: una voce (GPSInfo → 26), poi 0 (nessun'altra IFD).
        t.extend(1u16.to_le_bytes());
        t.extend(0x8825u16.to_le_bytes());
        t.extend(4u16.to_le_bytes());
        t.extend(1u32.to_le_bytes());
        t.extend(26u32.to_le_bytes());
        t.extend(0u32.to_le_bytes());
        assert_eq!(t.len(), 26);
        // IFD GPS a 26: 4 voci, dati da 26 + 2 + 48 + 4 = 80.
        let data = 80u32;
        t.extend(4u16.to_le_bytes());
        let entry = |t: &mut Vec<u8>, tag: u16, typ: u16, count: u32, val: [u8; 4]| {
            t.extend(tag.to_le_bytes());
            t.extend(typ.to_le_bytes());
            t.extend(count.to_le_bytes());
            t.extend(val);
        };
        entry(&mut t, 1, 2, 2, [b'N', 0, 0, 0]);
        entry(&mut t, 2, 5, 3, data.to_le_bytes());
        entry(&mut t, 3, 2, 2, [b'E', 0, 0, 0]);
        entry(&mut t, 4, 5, 3, (data + 24).to_le_bytes());
        t.extend(0u32.to_le_bytes());
        assert_eq!(t.len(), 80);
        for (num, den) in [(41u32, 1u32), (27, 1), (0, 1), (15, 1), (33, 1), (0, 1)] {
            t.extend(num.to_le_bytes());
            t.extend(den.to_le_bytes());
        }
        t
    }

    #[test]
    fn coordinate_e_rimozione() {
        let mut t = tiff_with_gps();
        let (lat, lon) = gps_coords(&t).unwrap();
        assert!((lat - 41.45).abs() < 1e-9 && (lon - 15.55).abs() < 1e-9);
        let len = t.len();
        assert!(strip_gps(&mut t));
        assert_eq!(t.len(), len);
        assert_eq!(gps_coords(&t), None);
        assert!(t[80..].iter().all(|b| *b == 0));
        assert!(!strip_gps(&mut t));
    }

    #[test]
    fn contenitori() {
        let tiff = tiff_with_gps();
        // JPEG: SOI + APP1 "Exif\0\0" + TIFF.
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        jpg.extend(((tiff.len() + 8) as u16).to_be_bytes());
        jpg.extend(b"Exif\0\0");
        jpg.extend(&tiff);
        jpg.extend([0xFF, 0xD9]);
        let loc = locate_exif(&jpg).unwrap();
        assert_eq!((loc.start, loc.end), (12, 12 + tiff.len()));
        assert!(gps_coords(&jpg[loc.start..loc.end]).is_some());

        // PNG con blocco eXIf: dopo la rimozione il CRC deve restare valido.
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend((tiff.len() as u32).to_be_bytes());
        png.extend(b"eXIf");
        png.extend(&tiff);
        let mut crc = flate2::Crc::new();
        crc.update(&png[12..12 + 4 + tiff.len()]);
        png.extend(crc.sum().to_be_bytes());
        let dir = std::env::temp_dir().join("boxsentry-test-photos");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("foto.png");
        std::fs::write(&p, &png).unwrap();
        assert!(photo_coords(&p).is_some());
        assert!(remove_gps(&p).unwrap());
        let out = std::fs::read(&p).unwrap();
        assert_eq!(out.len(), png.len());
        assert_eq!(photo_coords(&p), None);
        let mut crc = flate2::Crc::new();
        crc.update(&out[12..12 + 4 + tiff.len()]);
        assert_eq!(&out[out.len() - 4..], &crc.sum().to_be_bytes());

        let pj = dir.join("foto.jpg");
        std::fs::write(&pj, &jpg).unwrap();
        let res = scan(&dir, Arc::default(), Arc::default());
        assert_eq!(res.found.len(), 1);
        assert_eq!(res.found[0].path, pj);
    }
}
