//! Lettura dei codici QR da un'immagine o da uno screenshot (parcometri, bollette, volantini,
//! email): il contenuto viene solo letto, mai aperto. Se è un link, passa al controllo dei link.

use std::path::Path;

/// Lato massimo dell'immagine analizzata: le foto grandi vengono ridotte (più veloce, e il
/// codice resta leggibile).
const MAX_SIDE: u32 = 1600;

/// Testi contenuti nei codici QR dell'immagine.
pub fn decode_file(path: &Path) -> Result<Vec<String>, String> {
    let img = image::open(path).map_err(|e| e.to_string())?;
    let img = if img.width().max(img.height()) > MAX_SIDE { img.thumbnail(MAX_SIDE, MAX_SIDE) } else { img };
    Ok(decode_luma(&img.to_luma8()))
}

pub(crate) fn decode_luma(img: &image::GrayImage) -> Vec<String> {
    let (w, h) = img.dimensions();
    let mut out: Vec<String> = Vec::new();
    // Si prova anche l'immagine in negativo (codici chiari su sfondo scuro).
    for invert in [false, true] {
        let mut prep = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
            let v = img.get_pixel(x as u32, y as u32)[0];
            if invert { 255 - v } else { v }
        });
        for grid in prep.detect_grids() {
            if let Ok((_, text)) = grid.decode()
                && !out.contains(&text)
            {
                out.push(text);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// Primo link contenuto nei testi letti (anche "URLTO:" e simili).
pub fn first_link(texts: &[String]) -> Option<String> {
    texts.iter().find_map(|t| {
        let t = t.trim();
        let low = t.to_ascii_lowercase();
        let start = low.find("https://").or_else(|| low.find("http://"))?;
        Some(t[start..].split_whitespace().next().unwrap_or("").to_string())
    })
}

pub fn is_image(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_nei_testi() {
        assert_eq!(first_link(&["WIFI:S:casa;T:WPA;P:x;;".into(), "https://example.org/pay?id=1".into()]).as_deref(), Some("https://example.org/pay?id=1"));
        assert_eq!(first_link(&["URLTO:http://x.example/a b".into()]).as_deref(), Some("http://x.example/a"));
        assert!(first_link(&["solo testo".into()]).is_none());
        assert!(is_image(Path::new("foto.JPG")) && !is_image(Path::new("doc.pdf")));
    }

    #[test]
    fn immagine_vuota() {
        let img = image::GrayImage::from_pixel(64, 64, image::Luma([255]));
        assert!(decode_luma(&img).is_empty());
    }
}
