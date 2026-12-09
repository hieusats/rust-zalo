//! Linux-native Rust replacement for Zalo's `zimage` addon (plus automatic `zjxl` decode fallback).
//! Provides fast multi-format image decode, aspect-preserving thumbnailing with alpha-on-white
//! flattening, guaranteed-budget upload compression, QR PNG decoding, and Wayland/X11 full & region screenshots.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, RgbImage};
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use crate::zjxl;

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

/// Flatten any transparent pixels onto an opaque white `(255, 255, 255)` background
/// so JPEG encoding never produces ugly black halos on alpha PNGs/WebPs.
pub fn flatten_alpha_on_white(img: &DynamicImage) -> RgbImage {
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    let mut rgb = RgbImage::new(w, h);
    for (src, dst) in rgba.pixels().zip(rgb.pixels_mut()) {
        let [r, g, b, a] = src.0;
        if a == 255 {
            dst.0 = [r, g, b];
        } else if a == 0 {
            dst.0 = [255, 255, 255];
        } else {
            let alpha = a as u16;
            let inv = 255u16 - alpha;
            dst.0 = [
                ((r as u16 * alpha + 255 * inv + 127) / 255) as u8,
                ((g as u16 * alpha + 255 * inv + 127) / 255) as u8,
                ((b as u16 * alpha + 255 * inv + 127) / 255) as u8,
            ];
        }
    }
    rgb
}

fn load_any_image(bytes: &[u8]) -> Result<DynamicImage> {
    if zjxl::is_jxl_bytes(bytes) {
        let dec = zjxl::decode_jxl_to_rgba(bytes)?;
        let rgba = image::RgbaImage::from_raw(dec.width, dec.height, dec.rgba)
            .ok_or_else(|| anyhow::anyhow!("invalid decoded JXL RGBA dimensions"))?;
        return Ok(DynamicImage::ImageRgba8(rgba));
    }
    image::load_from_memory(bytes).context("decode image bytes")
}

/// Decode base64 PNG/JPEG/WebP/JXL (e.g., Zalo `base64_qr` or inline image) into RGBA pixels.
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
    decode_bytes_rgba_bounded(bytes, 0)
}

/// Decode image bytes into RGBA pixels, downscaling proportionally so neither edge exceeds
/// `max_edge` when `max_edge > 0`. Images already within `max_edge` are never upscaled.
pub fn decode_bytes_rgba_bounded(bytes: &[u8], max_edge: u32) -> Result<DecodedRgba> {
    let img = load_any_image(bytes)?;
    let img = if max_edge > 0 && img.width().max(img.height()) > max_edge {
        img.resize(max_edge, max_edge, FilterType::Triangle)
    } else {
        img
    };
    let rgba = img.to_rgba8();
    Ok(DecodedRgba {
        width: rgba.width(),
        height: rgba.height(),
        rgba: rgba.into_raw(),
    })
}

pub fn inspect_image_file(path: &Path) -> Result<ImageMeta> {
    let bytes = std::fs::read(path).context("read image file")?;
    if zjxl::is_jxl_bytes(&bytes) {
        let info = zjxl::get_jxl_info(&bytes)?;
        return Ok(ImageMeta {
            width: info.width,
            height: info.height,
            size_bytes: bytes.len(),
            format: "Jxl".into(),
        });
    }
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

/// Generate a crisp PNG thumbnail preserving aspect ratio from in-memory image bytes.
pub fn generate_thumbnail(
    src_bytes: &[u8],
    max_width: u32,
    max_height: u32,
) -> Result<(Vec<u8>, u32, u32)> {
    generate_thumbnail_with_format(src_bytes, max_width, max_height, ImageFormat::Png, 85)
}

/// Generate a thumbnail from an image file path bounded by `max_dim x max_dim`.
pub fn generate_thumbnail_file(path: &Path, max_dim: u32) -> Result<(Vec<u8>, u32, u32)> {
    let bytes = std::fs::read(path).with_context(|| format!("read image {}", path.display()))?;
    generate_thumbnail(&bytes, max_dim, max_dim)
}

/// Generate a thumbnail with explicit output format and JPEG quality (flattening alpha onto white for JPEG).
/// Matches Zalo `zimage.Image.thumbnail(buffer, width, height, format, quality)`.
pub fn generate_thumbnail_with_format(
    bytes: &[u8],
    width: u32,
    height: u32,
    format: ImageFormat,
    quality: u8,
) -> Result<(Vec<u8>, u32, u32)> {
    let img = load_any_image(bytes).context("load source image")?;
    let thumb = img.resize(width.max(1), height.max(1), FilterType::Lanczos3);
    let w = thumb.width();
    let h = thumb.height();
    let mut out = Cursor::new(Vec::new());
    match format {
        ImageFormat::Jpeg => {
            let rgb = flatten_alpha_on_white(&thumb);
            let mut enc = JpegEncoder::new_with_quality(&mut out, quality.clamp(1, 100));
            enc.encode_image(&rgb).context("encode thumbnail jpeg")?;
        }
        other => {
            thumb
                .write_to(&mut out, other)
                .with_context(|| format!("encode thumbnail {other:?}"))?;
        }
    }
    Ok((out.into_inner(), w, h))
}

fn encode_jpeg_white_bg(img: &DynamicImage, quality: u8) -> Result<Vec<u8>> {
    let rgb = flatten_alpha_on_white(img);
    let mut out = Cursor::new(Vec::new());
    let mut enc = JpegEncoder::new_with_quality(&mut out, quality.clamp(1, 100));
    enc.encode_image(&rgb).context("encode compressed jpeg")?;
    Ok(out.into_inner())
}

/// Compress image bytes to guarantee output size `<= max_bytes`, flattening alpha onto white
/// and iteratively reducing JPEG quality (and downscaling if necessary).
pub fn compress_for_upload(src_bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    if max_bytes == 0 {
        bail!("max_bytes must be > 0");
    }
    if src_bytes.len() <= max_bytes {
        return Ok(src_bytes.to_vec());
    }
    let img = load_any_image(src_bytes).context("decode image for compression")?;
    let mut current = if img.width() > 2048 || img.height() > 2048 {
        img.resize(2048, 2048, FilterType::Lanczos3)
    } else {
        img
    };

    const QUALITIES: &[u8] = &[85, 75, 65, 55, 45, 35, 25, 18, 12, 8];
    let mut smallest = Vec::new();

    for _scale_round in 0..8 {
        for &q in QUALITIES {
            let encoded = encode_jpeg_white_bg(&current, q)?;
            if encoded.len() <= max_bytes {
                return Ok(encoded);
            }
            if smallest.is_empty() || encoded.len() < smallest.len() {
                smallest = encoded;
            }
        }
        let next_w = ((current.width() as f32) * 0.72).round() as u32;
        let next_h = ((current.height() as f32) * 0.72).round() as u32;
        if next_w < 16 && next_h < 16 {
            break;
        }
        current = current.resize(next_w.max(16), next_h.max(16), FilterType::Lanczos3);
    }

    if smallest.len() <= max_bytes {
        Ok(smallest)
    } else {
        bail!(
            "cannot compress image below {max_bytes} bytes (smallest achieved: {} bytes)",
            smallest.len()
        )
    }
}

/// File-path wrapper for `compress_for_upload`.
pub fn compress_file_for_upload(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).with_context(|| format!("read image {}", path.display()))?;
    compress_for_upload(&bytes, max_bytes)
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

/// Capture a full-screen Linux desktop screenshot (Wayland `grim` -> X11 `import -window root` -> `gnome-screenshot`).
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

/// Capture an interactive region screenshot on Linux:
/// - Wayland: `slurp` + `grim -g <geom> <out_path>` (falls back to full-screen `grim` if `slurp` unavailable)
/// - X11: interactive `import <out_path>` (falls back to `import -window root`)
pub fn capture_screenshot_region(output_path: &Path) -> Result<()> {
    let is_wayland = std::env::var("WAYLAND_DISPLAY").is_ok();
    if is_wayland {
        match Command::new("slurp").output() {
            Ok(sel) if sel.status.success() => {
                let geom = String::from_utf8_lossy(&sel.stdout).trim().to_string();
                if !geom.is_empty() {
                    let st = Command::new("grim")
                        .args(["-g", &geom])
                        .arg(output_path)
                        .status()
                        .context("invoke grim with slurp geometry")?;
                    if st.success() {
                        return Ok(());
                    }
                }
            }
            Ok(sel) => {
                // Non-zero exit from slurp normally indicates user cancelled selection.
                let err = String::from_utf8_lossy(&sel.stderr);
                if err.to_ascii_lowercase().contains("cancel") {
                    bail!("screenshot region selection cancelled by user");
                }
            }
            Err(_) => {}
        }
        if let Ok(st) = Command::new("grim").arg(output_path).status() {
            if st.success() {
                return Ok(());
            }
        }
    }

    if std::env::var("DISPLAY").is_ok() {
        if let Ok(st) = Command::new("import").arg(output_path).status() {
            if st.success() {
                return Ok(());
            }
        }
    }

    capture_screenshot(output_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_test_jpeg(width: u32, height: u32) -> Vec<u8> {
        let img = RgbImage::from_fn(width, height, |x, y| {
            image::Rgb([(x % 256) as u8, (y % 256) as u8, ((x + y) % 256) as u8])
        });
        let mut out = Cursor::new(Vec::new());
        let mut enc = JpegEncoder::new_with_quality(&mut out, 75);
        enc.encode_image(&img).expect("encode test jpeg");
        out.into_inner()
    }

    #[test]
    fn test_decode_bytes_rgba_bounded_downscales_and_never_upscales() {
        let large_jpeg = encode_test_jpeg(2400, 1800);
        let dec = decode_bytes_rgba_bounded(&large_jpeg, 640)
            .expect("bounded decode of 2400x1800 JPEG must succeed");
        assert_eq!(
            (dec.width, dec.height),
            (640, 480),
            "2400x1800 bounded to 640 must preserve 4:3 aspect ratio at 640x480"
        );
        assert_eq!(
            dec.rgba.len(),
            640 * 480 * 4,
            "RGBA payload must be 1,228,800 bytes instead of full 17,280,000 bytes"
        );

        let small_jpeg = encode_test_jpeg(300, 200);
        let small = decode_bytes_rgba_bounded(&small_jpeg, 640)
            .expect("bounded decode of 300x200 JPEG must succeed");
        assert_eq!(
            (small.width, small.height),
            (300, 200),
            "images smaller than max_edge must never be upscaled"
        );
        assert_eq!(small.rgba.len(), 300 * 200 * 4);
    }
}
