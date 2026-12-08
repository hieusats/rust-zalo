//! Linux-native Rust replacement for Zalo's `mp4thumb` addon.
//! Uses `ffmpeg` / `ffprobe` for fast hardware-friendly keyframe thumbnail extraction.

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

/// Extract a JPEG/PNG thumbnail from the video at `timestamp_sec` (default 1.0s).
pub fn extract_video_thumbnail(
    video_path: &Path,
    out_thumb_path: &Path,
    timestamp_sec: f64,
) -> Result<()> {
    let ts = format!("{timestamp_sec:.2}");
    let status = Command::new("ffmpeg")
        .args(["-y", "-ss", &ts, "-i"])
        .arg(video_path)
        .args(["-vframes", "1", "-vf", "scale=480:-1"])
        .arg(out_thumb_path)
        .status()
        .context("invoke ffmpeg for thumbnail")?;
    if !status.success() {
        bail!("ffmpeg thumbnail generation failed");
    }
    Ok(())
}
