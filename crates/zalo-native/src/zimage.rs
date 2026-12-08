//! Linux-native Rust replacement for Zalo's `zimage` & `zjxl` addons.
//! Provides fast multi-format image decode, Lanczos3 thumbnailing, upload compression,
//! QR PNG decoding, and Wayland/X11 screenshot capture.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat};
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ImageMeta {
    pub width: u32,
    pub height: u32,
    pub size_bytes: usize,
    pub format: String,
}

#[derive(Debug, Clone)]
pub struct DecodedRgba {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Decode base64 PNG/JPEG/WebP (e.g., Zalo `base64_qr` or inline image) into RGBA pixels.
pub fn decode_base64_rgba(b64_data: &str) -> Result<DecodedRgba> {
    let stripped = b64_data
        .split_once(',')
        .map(|(_, rhs)| rhs)
        .unwrap_or(b64_data)
        .trim();
    let bytes = B64.decode(stripped).context("base64 decode image")?;
    decode_bytes_rgba(&bytes)
}

pub fn decode_bytes_rgba(bytes: &[u8]) -> Result<DecodedRgba> {
    let img = image::load_from_memory(bytes).context("decode image bytes")?;
    let rgba = img.to_rgba8();
    Ok(DecodedRgba {
        width: rgba.width(),
        height: rgba.height(),
        rgba: rgba.into_raw(),
    })
}

pub fn inspect_image_file(path: &Path) -> Result<ImageMeta> {
    let bytes = std::fs::read(path).context("read image file")?;
    let fmt = image::guess_format(&bytes)
        .map(|f| format!("{f:?}"))
        .unwrap_or_else(|_| "Unknown".into());
    let img = image::load_from_memory(&bytes).context("decode image")?;
    Ok(ImageMeta {
        width: img.width(),
        height: img.height(),
        size_bytes: bytes.len(),
        format: fmt,
    })
}

/// Generate a crisp thumbnail preserving aspect ratio, encoded as JPEG or PNG bytes.
pub fn generate_thumbnail(
    src_bytes: &[u8],
    max_width: u32,
    max_height: u32,
) -> Result<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory(src_bytes).context("load source image")?;
    let thumb = img.resize(max_width, max_height, FilterType::Triangle);
    let w = thumb.width();
    let h = thumb.height();
    let mut out = Cursor::new(Vec::new());
    thumb
        .write_to(&mut out, ImageFormat::Png)
        .context("encode thumbnail png")?;
    Ok((out.into_inner(), w, h))
}

/// Compress image to stay within Zalo's `max_mb` upload limit (default 10MB).
pub fn compress_for_upload(src_bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    if src_bytes.len() <= max_bytes {
        return Ok(src_bytes.to_vec());
    }
    let img = image::load_from_memory(src_bytes).context("decode image for compression")?;
    let resized = if img.width() > 2048 || img.height() > 2048 {
        img.resize(2048, 2048, FilterType::Lanczos3)
    } else {
        img
    };
    let mut out = Cursor::new(Vec::new());
    resized
        .to_rgb8()
        .write_to(&mut out, ImageFormat::Jpeg)
        .context("encode compressed jpeg")?;
    Ok(out.into_inner())
}

/// Encode an RGBA canvas (e.g., from the built-in Doodle painter!) to PNG bytes.
pub fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    let img = image::RgbaImage::from_raw(width, height, rgba.to_vec())
        .ok_or_else(|| anyhow::anyhow!("invalid RGBA dimensions"))?;
    let dyn_img = DynamicImage::ImageRgba8(img);
    let mut buf = Cursor::new(Vec::new());
    dyn_img.write_to(&mut buf, ImageFormat::Png)?;
    Ok(buf.into_inner())
}

/// Capture a Linux desktop screenshot (Wayland `grim` -> X11 `import` -> `gnome-screenshot`).
pub fn capture_screenshot(output_path: &Path) -> Result<()> {
    let is_wayland = std::env::var("WAYLAND_DISPLAY").is_ok();
    if is_wayland {
        if let Ok(st) = Command::new("grim").arg(output_path).status() {
            if st.success() {
                return Ok(());
            }
        }
    }
    if let Ok(st) = Command::new("import")
        .args(["-window", "root"])
        .arg(output_path)
        .status()
    {
        if st.success() {
            return Ok(());
        }
    }
    if let Ok(st) = Command::new("gnome-screenshot")
        .arg("-f")
        .arg(output_path)
        .status()
    {
        if st.success() {
            return Ok(());
        }
    }
    bail!("no Linux screenshot utility succeeded (tried grim, import, gnome-screenshot)")
}
