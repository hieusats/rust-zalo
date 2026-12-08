//! Linux-native Rust replacement for Zalo's `zjxl` addon (JPEG XL encode/decode/info/resize).
//! Uses system `djxl` / `cjxl` (libjxl CLI tools) with race-free RAII temp files.

use anyhow::{bail, Context, Result};
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::ImageFormat;
use serde::{Deserialize, Serialize};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::zimage::{self, DecodedRgba};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn new(prefix: &str, ext: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zalo_{prefix}_{}_{}.{}",
            std::process::id(),
            id,
            ext
        ));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JxlInfo {
    pub width: u32,
    pub height: u32,
    pub has_alpha: bool,
    pub is_animated: bool,
    pub bits_per_sample: u8,
    pub size_bytes: usize,
}

/// Check if JPEG XL magic bytes match either the naked codestream (`FF 0A`)
/// or the ISO BMFF container (`00 00 00 0C 4A 58 4C 20 0D 0A 87 0A`).
pub fn is_jxl_bytes(bytes: &[u8]) -> bool {
    const CONTAINER_MAGIC: &[u8; 12] = b"\x00\x00\x00\x0cJXL \x0d\x0a\x87\x0a";
    bytes.starts_with(&[0xFF, 0x0A]) || bytes.starts_with(CONTAINER_MAGIC)
}

/// Returns true when both `djxl` and `cjxl` are installed and runnable on this Linux host.
pub fn is_jxl_available() -> bool {
    let has_djxl = Command::new("djxl")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let has_cjxl = Command::new("cjxl")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    has_djxl && has_cjxl
}

fn decode_jxl_to_dynamic_image(bytes: &[u8]) -> Result<image::DynamicImage> {
    if !is_jxl_bytes(bytes) {
        bail!("input bytes are not a valid JPEG XL codestream or container");
    }
    let in_tmp = TempFileGuard::new("zjxl_in", "jxl");
    let out_tmp = TempFileGuard::new("zjxl_out", "png");
    std::fs::write(in_tmp.path(), bytes).context("write temp JXL file")?;

    let out = Command::new("djxl")
        .arg("--quiet")
        .arg(in_tmp.path())
        .arg(out_tmp.path())
        .output()
        .context("invoke djxl")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("djxl decode failed: {}", stderr.trim());
    }

    let png_bytes = std::fs::read(out_tmp.path()).context("read decoded PNG from djxl")?;
    image::load_from_memory(&png_bytes).context("parse decoded JXL PNG")
}

/// Inspect JPEG XL image dimensions, alpha, animation, and bit depth.
pub fn get_jxl_info(bytes: &[u8]) -> Result<JxlInfo> {
    if !is_jxl_bytes(bytes) {
        bail!("input bytes are not a valid JPEG XL codestream or container");
    }

    let in_tmp = TempFileGuard::new("zjxl_info", "jxl");
    std::fs::write(in_tmp.path(), bytes).context("write temp JXL for info")?;

    let mut is_animated = false;
    let mut bits_per_sample = 8u8;
    let mut parsed_dims: Option<(u32, u32)> = None;
    let mut parsed_alpha: Option<bool> = None;

    if let Ok(out) = Command::new("jxlinfo").arg(in_tmp.path()).output() {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Some((w, h)) = parse_jxlinfo_dimensions(line) {
                    parsed_dims = Some((w, h));
                }
                let lower = line.to_ascii_lowercase();
                if lower.contains("animation") || lower.contains("animated") {
                    is_animated = true;
                }
                if lower.contains("alpha") {
                    parsed_alpha = Some(true);
                }
                if let Some(bps) = parse_jxlinfo_bits(&lower) {
                    bits_per_sample = bps;
                }
            }
        }
    }

    if let Some((width, height)) = parsed_dims {
        let has_alpha = match parsed_alpha {
            Some(a) => a,
            None => decode_jxl_to_dynamic_image(bytes)
                .map(|img| img.color().has_alpha())
                .unwrap_or(false),
        };
        return Ok(JxlInfo {
            width,
            height,
            has_alpha,
            is_animated,
            bits_per_sample,
            size_bytes: bytes.len(),
        });
    }

    let img = decode_jxl_to_dynamic_image(bytes)?;
    Ok(JxlInfo {
        width: img.width(),
        height: img.height(),
        has_alpha: img.color().has_alpha(),
        is_animated,
        bits_per_sample,
        size_bytes: bytes.len(),
    })
}

fn parse_jxlinfo_dimensions(line: &str) -> Option<(u32, u32)> {
    // Example jxlinfo output: "JPEG XL image, 64x48, ..."
    for token in line.split(|c: char| c.is_whitespace() || c == ',') {
        if let Some((lhs, rhs)) = token.split_once('x') {
            if !lhs.is_empty() && !rhs.is_empty() {
                if let (Ok(w), Ok(h)) = (lhs.parse::<u32>(), rhs.parse::<u32>()) {
                    if w > 0 && h > 0 {
                        return Some((w, h));
                    }
                }
            }
        }
    }
    None
}

fn parse_jxlinfo_bits(lower_line: &str) -> Option<u8> {
    // Example: "8-bit", "16-bit"
    for token in lower_line.split(|c: char| c.is_whitespace() || c == ',') {
        if let Some(num) = token.strip_suffix("-bit") {
            if let Ok(b) = num.parse::<u8>() {
                return Some(b);
            }
        }
    }
    None
}

/// Decode JPEG XL bytes into raw 8-bit RGBA pixels.
pub fn decode_jxl_to_rgba(bytes: &[u8]) -> Result<DecodedRgba> {
    let img = decode_jxl_to_dynamic_image(bytes)?;
    let rgba = img.to_rgba8();
    Ok(DecodedRgba {
        width: rgba.width(),
        height: rgba.height(),
        rgba: rgba.into_raw(),
    })
}

/// Decode JPEG XL bytes to JPEG with specified quality (1..=100), flattening alpha onto white.
pub fn decode_jxl_to_jpeg(bytes: &[u8], quality: u8) -> Result<Vec<u8>> {
    let img = decode_jxl_to_dynamic_image(bytes)?;
    let rgb = zimage::flatten_alpha_on_white(&img);
    let mut out = Cursor::new(Vec::new());
    let mut enc = JpegEncoder::new_with_quality(&mut out, quality.clamp(1, 100));
    enc.encode_image(&rgb).context("encode JXL frame to JPEG")?;
    Ok(out.into_inner())
}

/// Encode raw RGBA8 pixels into JPEG XL bytes via `cjxl`.
/// `distance` is in JND units (`0.0` = lossless, `1.0` = visually lossless, `0.0..=25.0`).
pub fn encode_rgba_to_jxl(rgba: &[u8], w: u32, h: u32, distance: f32) -> Result<Vec<u8>> {
    let png_bytes = zimage::encode_rgba_to_png(w, h, rgba)?;
    encode_png_bytes_to_jxl(&png_bytes, distance)
}

fn encode_png_bytes_to_jxl(png_bytes: &[u8], distance: f32) -> Result<Vec<u8>> {
    let in_tmp = TempFileGuard::new("zjxl_enc_in", "png");
    let out_tmp = TempFileGuard::new("zjxl_enc_out", "jxl");
    std::fs::write(in_tmp.path(), png_bytes).context("write temp PNG for cjxl")?;

    let clamped_d = distance.clamp(0.0, 25.0);
    let d_arg = format!("{clamped_d:.2}");
    let out = Command::new("cjxl")
        .arg("--quiet")
        .args(["-d", &d_arg, "-e", "3"])
        .arg(in_tmp.path())
        .arg(out_tmp.path())
        .output()
        .context("invoke cjxl")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("cjxl encode failed: {}", stderr.trim());
    }
    std::fs::read(out_tmp.path()).context("read encoded JXL output")
}

/// Resize a JPEG XL image preserving aspect ratio within `max_w x max_h` and re-encode as JXL.
pub fn resize_jxl(bytes: &[u8], max_w: u32, max_h: u32) -> Result<Vec<u8>> {
    let img = decode_jxl_to_dynamic_image(bytes)?;
    let resized = img.resize(max_w.max(1), max_h.max(1), FilterType::Lanczos3);
    let mut png_buf = Cursor::new(Vec::new());
    resized
        .write_to(&mut png_buf, ImageFormat::Png)
        .context("encode resized JXL intermediate PNG")?;
    encode_png_bytes_to_jxl(&png_buf.into_inner(), 1.0)
}
