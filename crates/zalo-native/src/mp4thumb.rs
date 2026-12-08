//! Linux-native Rust replacement for Zalo's `mp4thumb` addon.
//! Uses `ffmpeg` / `ffprobe` for duration-clamped, aspect-preserving keyframe thumbnail extraction.

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct VideoMeta {
    pub width: u32,
    pub height: u32,
    pub duration_secs: f64,
    pub codec: String,
}

pub fn has_ffmpeg() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Extract video metadata via `ffprobe` JSON output.
pub fn probe_video(video_path: &Path) -> Result<VideoMeta> {
    let out = Command::new("ffprobe")
        .args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
        ])
        .arg(video_path)
        .output()
        .context("invoke ffprobe")?;
    if !out.status.success() {
        bail!("ffprobe failed for {}", video_path.display());
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let duration_secs = val["format"]["duration"]
        .as_str()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let mut width = 0u32;
    let mut height = 0u32;
    let mut codec = "unknown".to_string();
    if let Some(streams) = val["streams"].as_array() {
        for s in streams {
            if s["codec_type"].as_str() == Some("video") {
                width = s["width"].as_u64().unwrap_or(0) as u32;
                height = s["height"].as_u64().unwrap_or(0) as u32;
                codec = s["codec_name"].as_str().unwrap_or("h264").to_string();
                break;
            }
        }
    }
    Ok(VideoMeta {
        width,
        height,
        duration_secs,
        codec,
    })
}

fn clamp_seek_timestamp(video_path: &Path, requested_secs: f64) -> f64 {
    let req = requested_secs.max(0.0);
    match probe_video(video_path) {
        Ok(meta) if meta.duration_secs > 0.0 => (meta.duration_secs * 0.25).min(req).max(0.0),
        _ => req,
    }
}

fn run_ffmpeg_thumb(
    video_path: &Path,
    out_thumb_path: &Path,
    seek_secs: f64,
    vf_filter: &str,
) -> Result<()> {
    let _ = std::fs::remove_file(out_thumb_path);

    let ts = format!("{seek_secs:.3}");
    let first = Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-ss", &ts, "-i"])
        .arg(video_path)
        .args(["-frames:v", "1", "-vf", vf_filter])
        .arg(out_thumb_path)
        .output()
        .context("invoke ffmpeg for thumbnail")?;

    let first_ok = first.status.success()
        && std::fs::metadata(out_thumb_path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
    if first_ok {
        return Ok(());
    }

    // Fallback to frame 0 when seeking produced no frame (e.g. very short clips or sparse keyframes).
    let _ = std::fs::remove_file(out_thumb_path);
    let fallback = Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-ss", "0", "-i"])
        .arg(video_path)
        .args(["-frames:v", "1", "-vf", vf_filter])
        .arg(out_thumb_path)
        .output()
        .context("invoke ffmpeg fallback frame 0")?;

    let fallback_ok = fallback.status.success()
        && std::fs::metadata(out_thumb_path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
    if !fallback_ok {
        let stderr = String::from_utf8_lossy(&fallback.stderr);
        bail!("ffmpeg thumbnail generation failed: {}", stderr.trim());
    }
    Ok(())
}

/// Extract a JPEG/PNG thumbnail from the video at `timestamp_sec`, safely clamped for `<1s` clips
/// with automatic fallback to frame 0.
pub fn extract_video_thumbnail(
    video_path: &Path,
    out_thumb_path: &Path,
    timestamp_sec: f64,
) -> Result<()> {
    let seek = clamp_seek_timestamp(video_path, timestamp_sec);
    run_ffmpeg_thumb(video_path, out_thumb_path, seek, "scale=480:-2")
}

/// Extract a thumbnail preserving aspect ratio within `max_w x max_h` (`force_original_aspect_ratio=decrease`),
/// safely clamped for short videos with automatic frame-0 fallback.
pub fn extract_video_thumbnail_bounded(
    video_path: &Path,
    out_thumb_path: &Path,
    max_w: u32,
    max_h: u32,
    timestamp_secs: f64,
) -> Result<()> {
    let mw = max_w.max(1);
    let mh = max_h.max(1);
    let seek = clamp_seek_timestamp(video_path, timestamp_secs);
    let vf = format!("scale={mw}:{mh}:force_original_aspect_ratio=decrease");
    run_ffmpeg_thumb(video_path, out_thumb_path, seek, &vf)
}
