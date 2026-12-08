//! Linux-native Rust replacement for Zalo's `zocr` addon (OCR text extraction from photos/screenshots).
//! Uses system Tesseract OCR with Vietnamese (`vie+eng`) and explicit language-pack diagnostics,
//! structured TSV bounding boxes/confidence, and race-free unique RAII temp files.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static OCR_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempImageGuard(PathBuf);

impl TempImageGuard {
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let ext = detect_image_ext(bytes);
        let seq = OCR_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zalo_ocr_{}_{}.{}",
            std::process::id(),
            seq,
            ext
        ));
        std::fs::write(&path, bytes).context("write temp image for OCR")?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempImageGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn detect_image_ext(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "jpg"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "webp"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "gif"
    } else if bytes.starts_with(b"BM") {
        "bmp"
    } else {
        "png"
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcrLine {
    pub text: String,
    pub confidence: f32,
    /// Bounding box `[left, top, width, height]` in pixels.
    pub bbox: [i32; 4],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcrResult {
    pub full_text: String,
    pub lines: Vec<OcrLine>,
    pub language_used: String,
    pub missing_vietnamese_pack: bool,
}

pub fn is_tesseract_available() -> bool {
    Command::new("tesseract")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn available_ocr_languages() -> Vec<String> {
    let Ok(out) = Command::new("tesseract").arg("--list-langs").output() else {
        return vec![];
    };
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .skip(1)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Explicitly report whether the `vie` (Vietnamese) Tesseract language pack is installed.
pub fn has_vietnamese_pack() -> bool {
    available_ocr_languages().iter().any(|l| l == "vie")
}

fn select_ocr_lang() -> (String, bool) {
    let langs = available_ocr_languages();
    let has_vie = langs.iter().any(|l| l == "vie");
    let has_eng = langs.iter().any(|l| l == "eng");
    let lang_arg = if has_vie && has_eng {
        "vie+eng".to_string()
    } else if has_vie {
        "vie".to_string()
    } else {
        "eng".to_string()
    };
    (lang_arg, !has_vie)
}

/// Parse Tesseract `--psm 3 tsv` output into structured lines, confidence scores, and bounding boxes.
pub fn parse_tesseract_tsv(
    tsv: &str,
    language_used: &str,
    missing_vietnamese_pack: bool,
) -> OcrResult {
    struct LineAcc {
        words: Vec<String>,
        conf_sum: f32,
        conf_count: usize,
        min_x: i32,
        min_y: i32,
        max_x: i32,
        max_y: i32,
    }

    let mut groups: BTreeMap<(i32, i32, i32, i32), LineAcc> = BTreeMap::new();

    for (idx, row) in tsv.lines().enumerate() {
        if idx == 0 && row.starts_with("level\t") {
            continue;
        }
        let cols: Vec<&str> = row.split('\t').collect();
        if cols.len() < 12 {
            continue;
        }
        let level = cols[0].parse::<i32>().unwrap_or(0);
        if level != 5 {
            continue;
        }
        let word = cols[11].trim();
        if word.is_empty() {
            continue;
        }
        let page = cols[1].parse::<i32>().unwrap_or(0);
        let block = cols[2].parse::<i32>().unwrap_or(0);
        let par = cols[3].parse::<i32>().unwrap_or(0);
        let line = cols[4].parse::<i32>().unwrap_or(0);
        let left = cols[6].parse::<i32>().unwrap_or(0);
        let top = cols[7].parse::<i32>().unwrap_or(0);
        let width = cols[8].parse::<i32>().unwrap_or(0).max(0);
        let height = cols[9].parse::<i32>().unwrap_or(0).max(0);
        let conf = cols[10].parse::<f32>().unwrap_or(-1.0);

        let right = left.saturating_add(width);
        let bottom = top.saturating_add(height);

        let entry = groups.entry((page, block, par, line)).or_insert_with(|| LineAcc {
            words: Vec::new(),
            conf_sum: 0.0,
            conf_count: 0,
            min_x: left,
            min_y: top,
            max_x: right,
            max_y: bottom,
        });
        entry.words.push(word.to_string());
        if conf >= 0.0 {
            entry.conf_sum += conf;
            entry.conf_count += 1;
        }
        entry.min_x = entry.min_x.min(left);
        entry.min_y = entry.min_y.min(top);
        entry.max_x = entry.max_x.max(right);
        entry.max_y = entry.max_y.max(bottom);
    }

    let lines: Vec<OcrLine> = groups
        .into_values()
        .map(|acc| {
            let confidence = if acc.conf_count > 0 {
                acc.conf_sum / (acc.conf_count as f32)
            } else {
                0.0
            };
            OcrLine {
                text: acc.words.join(" "),
                confidence,
                bbox: [
                    acc.min_x,
                    acc.min_y,
                    (acc.max_x - acc.min_x).max(0),
                    (acc.max_y - acc.min_y).max(0),
                ],
            }
        })
        .collect();

    let full_text = lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    OcrResult {
        full_text,
        lines,
        language_used: language_used.to_string(),
        missing_vietnamese_pack,
    }
}

/// Run structured OCR on an image file using Tesseract TSV output.
pub fn recognize_image_file_structured(image_path: &Path) -> Result<OcrResult> {
    if !is_tesseract_available() {
        bail!("tesseract is not installed on this Linux system");
    }
    let (lang_arg, missing_vie) = select_ocr_lang();

    let out = Command::new("tesseract")
        .arg(image_path)
        .arg("stdout")
        .args(["-l", &lang_arg, "--psm", "3", "tsv"])
        .output()
        .context("run tesseract OCR (tsv)")?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("tesseract OCR failed: {err}");
    }
    let tsv = String::from_utf8_lossy(&out.stdout);
    Ok(parse_tesseract_tsv(&tsv, &lang_arg, missing_vie))
}

/// Run structured OCR on in-memory image bytes using a race-free RAII temp file.
pub fn recognize_image_bytes_structured(image_bytes: &[u8]) -> Result<OcrResult> {
    let tmp = TempImageGuard::from_bytes(image_bytes)?;
    recognize_image_file_structured(tmp.path())
}

/// Run OCR on an image file and return recognized UTF-8 text.
pub fn recognize_image_file(image_path: &Path) -> Result<String> {
    if !is_tesseract_available() {
        bail!("tesseract is not installed on this Linux system");
    }
    let (lang_arg, _) = select_ocr_lang();

    let out = Command::new("tesseract")
        .arg(image_path)
        .arg("stdout")
        .args(["-l", &lang_arg, "--psm", "3"])
        .output()
        .context("run tesseract OCR")?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("tesseract OCR failed: {err}");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Run OCR on in-memory PNG/JPEG/WebP bytes via a unique race-free temporary file cleaned on drop.
pub fn recognize_image_bytes(image_bytes: &[u8]) -> Result<String> {
    let tmp = TempImageGuard::from_bytes(image_bytes)?;
    recognize_image_file(tmp.path())
}
