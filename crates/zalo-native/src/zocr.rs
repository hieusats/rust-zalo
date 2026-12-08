//! Linux-native Rust replacement for Zalo's `zocr` addon (OCR text extraction from photos/screenshots).
//! Uses system Tesseract OCR with Vietnamese (`vie+eng`) and automatic fallback to `eng`.

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;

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

/// Run OCR on an image file and return recognized UTF-8 text.
pub fn recognize_image_file(image_path: &Path) -> Result<String> {
    if !is_tesseract_available() {
        bail!("tesseract is not installed on this Linux system");
    }
    let langs = available_ocr_languages();
    let lang_arg = if langs.iter().any(|l| l == "vie") && langs.iter().any(|l| l == "eng") {
        "vie+eng"
    } else if langs.iter().any(|l| l == "vie") {
        "vie"
    } else {
        "eng"
    };

    let out = Command::new("tesseract")
        .arg(image_path)
        .arg("stdout")
        .args(["-l", lang_arg, "--psm", "3"])
        .output()
        .context("run tesseract OCR")?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("tesseract OCR failed: {err}");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Run OCR on in-memory PNG/JPEG bytes via a temporary file.
pub fn recognize_image_bytes(image_bytes: &[u8]) -> Result<String> {
    let tmp = std::env::temp_dir().join(format!("zalo_ocr_{}.png", std::process::id()));
    std::fs::write(&tmp, image_bytes)?;
    let res = recognize_image_file(&tmp);
    let _ = std::fs::remove_file(&tmp);
    res
}
