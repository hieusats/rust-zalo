//! Real Linux audio recording, audio playback, notification chime synthesis,
//! and audio/video device enumeration (PipeWire / PulseAudio / ALSA / V4L2).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::f32::consts::TAU;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDevice {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub is_monitor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInventory {
    pub microphones: Vec<MediaDevice>,
    pub speakers: Vec<MediaDevice>,
    pub cameras: Vec<MediaDevice>,
    pub backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceRecordingResult {
    pub path: PathBuf,
    pub duration_secs: f64,
    pub size_bytes: u64,
    pub backend: String,
}

fn parse_pactl_short(stdout: &str) -> Vec<MediaDevice> {
    let mut devices = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 2 {
            let id = cols[0].trim().to_string();
            let name = cols[1].trim().to_string();
            let driver = cols.get(2).map(|s| s.trim().to_string()).unwrap_or_default();
            let is_monitor = name.ends_with(".monitor");
            devices.push(MediaDevice {
                id,
                name,
                driver,
                is_monitor,
            });
        }
    }
    devices
}

/// Enumerate real Linux microphones/speakers via `pactl` and V4L2 cameras via `/dev/video*`.
pub fn list_audio_video_devices() -> DeviceInventory {
    let mut microphones = Vec::new();
    let mut speakers = Vec::new();
    let mut backend = "none".to_string();

    if let Ok(out) = Command::new("pactl").args(["list", "short", "sources"]).output() {
        if out.status.success() {
            backend = "PipeWire/PulseAudio".to_string();
            let all_sources = parse_pactl_short(&String::from_utf8_lossy(&out.stdout));
            for d in all_sources {
                if !d.is_monitor {
                    microphones.push(d);
                }
            }
        }
    }

    if let Ok(out) = Command::new("pactl").args(["list", "short", "sinks"]).output() {
        if out.status.success() {
            if backend == "none" {
                backend = "PipeWire/PulseAudio".to_string();
            }
            speakers = parse_pactl_short(&String::from_utf8_lossy(&out.stdout));
        }
    }

    let mut cameras = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/dev") {
        let mut dev_names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| {
                name.starts_with("video")
                    && name[5..].chars().all(|c| c.is_ascii_digit())
                    && name.len() > 5
            })
            .collect();
        dev_names.sort();
        for dev in dev_names {
            let sys_name = std::fs::read_to_string(format!("/sys/class/video4linux/{dev}/name"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("/dev/{dev}"));
            cameras.push(MediaDevice {
                id: format!("/dev/{dev}"),
                name: sys_name,
                driver: "v4l2".to_string(),
                is_monitor: false,
            });
        }
    }

    DeviceInventory {
        microphones,
        speakers,
        cameras,
        backend,
    }
}

/// Real Linux voice recorder spawning `pw-record` -> `arecord` -> `ffmpeg`.
pub struct VoiceRecorder {
    child: Option<Child>,
    output_path: Option<PathBuf>,
    started_at: Option<Instant>,
    backend: String,
}

impl Default for VoiceRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceRecorder {
    pub fn new() -> Self {
        Self {
            child: None,
            output_path: None,
            started_at: None,
            backend: String::new(),
        }
    }

    pub fn is_recording(&self) -> bool {
        self.child.is_some()
    }

    pub fn elapsed_secs(&self) -> f64 {
        self.started_at
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0)
    }

    /// Start recording microphone audio into `output_path` (`.wav`, `.ogg`, or `.opus`).
    pub fn start(&mut self, output_path: &Path, input_device: Option<&str>) -> Result<()> {
        if self.child.is_some() {
            bail!("voice recording is already active");
        }
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let ext = output_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("wav")
            .to_ascii_lowercase();

        let mut pw_cmd = Command::new("pw-record");
        pw_cmd.args(["--rate", "48000", "--channels", "1"]);
        if let Some(dev) = input_device.filter(|d| !d.trim().is_empty()) {
            pw_cmd.args(["--target", dev]);
        }
        pw_cmd
            .arg(output_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        if let Ok(child) = pw_cmd.spawn() {
            self.child = Some(child);
            self.output_path = Some(output_path.to_path_buf());
            self.started_at = Some(Instant::now());
            self.backend = "pw-record".to_string();
            return Ok(());
        }

        if ext == "wav" {
            let mut ar_cmd = Command::new("arecord");
            ar_cmd.args(["-q", "-f", "S16_LE", "-r", "48000", "-c", "1", "-t", "wav"]);
            if let Some(dev) = input_device.filter(|d| !d.trim().is_empty()) {
                ar_cmd.args(["-D", dev]);
            }
            ar_cmd
                .arg(output_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Ok(child) = ar_cmd.spawn() {
                self.child = Some(child);
                self.output_path = Some(output_path.to_path_buf());
                self.started_at = Some(Instant::now());
                self.backend = "arecord".to_string();
                return Ok(());
            }
        }

        let src = input_device
            .filter(|d| !d.trim().is_empty())
            .unwrap_or("default");
        let mut ff_cmd = Command::new("ffmpeg");
        ff_cmd
            .args(["-y", "-loglevel", "error", "-f", "pulse", "-i", src, "-ac", "1", "-ar", "48000"]);
        if ext == "opus" || ext == "ogg" {
            ff_cmd.args(["-c:a", "libopus", "-b:a", "48k"]);
        }
        ff_cmd
            .arg(output_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(child) = ff_cmd.spawn() {
            self.child = Some(child);
            self.output_path = Some(output_path.to_path_buf());
            self.started_at = Some(Instant::now());
            self.backend = "ffmpeg".to_string();
            return Ok(());
        }

        bail!("no Linux audio recorder available (tried pw-record, arecord, ffmpeg)")
    }

    /// Gracefully stop recording (`SIGINT` so audio headers finalize) and return path + duration.
    pub fn stop(&mut self) -> Result<VoiceRecordingResult> {
        let mut child = self
            .child
            .take()
            .ok_or_else(|| anyhow::anyhow!("no active voice recording"))?;
        let path = self
            .output_path
            .take()
            .unwrap_or_else(|| PathBuf::from("voice.wav"));
        let duration_secs = self
            .started_at
            .take()
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0);
        let backend = std::mem::take(&mut self.backend);

        // Send SIGINT so pw-record/arecord/ffmpeg flush container headers cleanly.
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(pid, libc::SIGINT);
            }
        }

        let deadline = Instant::now() + Duration::from_millis(800);
        loop {
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        let size_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok(VoiceRecordingResult {
            path,
            duration_secs,
            size_bytes,
            backend,
        })
    }
}

impl Drop for VoiceRecorder {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.stop();
        }
    }
}

/// Real Linux audio player spawning `pw-play` -> `aplay` -> `ffplay`.
pub struct AudioPlayer {
    child: Option<Child>,
    current_path: Option<PathBuf>,
    started_at: Option<Instant>,
    backend: String,
}

impl Default for AudioPlayer {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioPlayer {
    pub fn new() -> Self {
        Self {
            child: None,
            current_path: None,
            started_at: None,
            backend: String::new(),
        }
    }

    pub fn play(&mut self, audio_path: &Path, output_device: Option<&str>) -> Result<()> {
        self.stop();
        if !audio_path.exists() {
            bail!("audio file does not exist: {}", audio_path.display());
        }

        let ext = audio_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let mut pw_cmd = Command::new("pw-play");
        if let Some(dev) = output_device.filter(|d| !d.trim().is_empty()) {
            pw_cmd.args(["--target", dev]);
        }
        pw_cmd
            .arg(audio_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(child) = pw_cmd.spawn() {
            self.child = Some(child);
            self.current_path = Some(audio_path.to_path_buf());
            self.started_at = Some(Instant::now());
            self.backend = "pw-play".to_string();
            return Ok(());
        }

        if ext == "wav" {
            let mut ap_cmd = Command::new("aplay");
            ap_cmd
                .arg("-q")
                .arg(audio_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Ok(child) = ap_cmd.spawn() {
                self.child = Some(child);
                self.current_path = Some(audio_path.to_path_buf());
                self.started_at = Some(Instant::now());
                self.backend = "aplay".to_string();
                return Ok(());
            }
        }

        if let Ok(child) = Command::new("ffplay")
            .args(["-nodisp", "-autoexit", "-loglevel", "quiet"])
            .arg(audio_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            self.child = Some(child);
            self.current_path = Some(audio_path.to_path_buf());
            self.started_at = Some(Instant::now());
            self.backend = "ffplay".to_string();
            return Ok(());
        }

        bail!("no Linux audio player available (tried pw-play, aplay, ffplay)")
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.current_path = None;
        self.started_at = None;
        self.backend.clear();
    }

    pub fn is_playing(&mut self) -> bool {
        let Some(child) = &mut self.child else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
                self.child = None;
                self.started_at = None;
                false
            }
            Ok(None) => true,
            Err(_) => {
                self.child = None;
                self.started_at = None;
                false
            }
        }
    }

    pub fn elapsed_secs(&mut self) -> f64 {
        if !self.is_playing() {
            return 0.0;
        }
        self.started_at
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0)
    }

    pub fn current_path(&self) -> Option<&Path> {
        self.current_path.as_deref()
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }
}

impl Drop for AudioPlayer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Synthesize a crisp, pleasant two-tone Zalo-style notification chime as a valid
/// 16-bit PCM mono 44.1 kHz WAV file (240 ms, zero external asset dependency).
pub fn synthesize_notification_chime_wav() -> Vec<u8> {
    const SAMPLE_RATE: u32 = 44_100;
    const DURATION_MS: u32 = 240;
    const PCM_CHUNK_SIZE: u32 = 16;
    const PCM_AUDIO_FORMAT: u16 = 1;
    const MONO_CHANNELS: u16 = 1;
    const BYTES_PER_SAMPLE: u16 = 2;
    const BITS_PER_SAMPLE: u16 = 16;
    const NOTE_C6_HZ: f32 = 1046.50;
    const NOTE_E6_HZ: f32 = 1318.51;
    let num_samples = (SAMPLE_RATE * DURATION_MS / 1000) as usize;
    let data_bytes = (num_samples * BYTES_PER_SAMPLE as usize) as u32;
    let riff_size = 36 + data_bytes;

    let mut wav = Vec::with_capacity((44 + data_bytes) as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&PCM_CHUNK_SIZE.to_le_bytes());
    wav.extend_from_slice(&PCM_AUDIO_FORMAT.to_le_bytes());
    wav.extend_from_slice(&MONO_CHANNELS.to_le_bytes());
    wav.extend_from_slice(&SAMPLE_RATE.to_le_bytes());
    wav.extend_from_slice(&(SAMPLE_RATE * BYTES_PER_SAMPLE as u32).to_le_bytes());
    wav.extend_from_slice(&BYTES_PER_SAMPLE.to_le_bytes());
    wav.extend_from_slice(&BITS_PER_SAMPLE.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());

    let split = num_samples / 2;
    for i in 0..num_samples {
        let t = i as f32 / SAMPLE_RATE as f32;
        let (freq, local_i, seg_len) = if i < split {
            (NOTE_C6_HZ, i, split)
        } else {
            (NOTE_E6_HZ, i - split, num_samples - split)
        };
        let progress = local_i as f32 / (seg_len.max(1) as f32);
        let attack = (progress / 0.08).min(1.0);
        let decay = (1.0 - progress).powf(1.5);
        let env = attack * decay;
        let sample = (0.35 * env * (TAU * freq * t).sin())
            + (0.12 * env * (TAU * (freq * 2.0) * t).sin());
        let pcm = (sample.clamp(-1.0, 1.0) * i16::MAX as f32) as i16;
        wav.extend_from_slice(&pcm.to_le_bytes());
    }
    wav
}

/// Write synthesized notification chime WAV to `path`.
pub fn write_notification_chime_wav(path: &Path) -> Result<usize> {
    let wav = synthesize_notification_chime_wav();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, &wav).with_context(|| format!("write chime WAV {}", path.display()))?;
    Ok(wav.len())
}

/// Play the synthesized notification chime asynchronously via `pw-play` -> `aplay` -> `ffplay`.
pub fn play_notification_chime() -> Result<()> {
    let chime_path = std::env::temp_dir().join(format!("zalo_chime_{}.wav", std::process::id()));
    if !chime_path.exists() {
        write_notification_chime_wav(&chime_path)?;
    }

    for (bin, args) in [
        ("pw-play", vec![chime_path.to_string_lossy().to_string()]),
        ("aplay", vec!["-q".into(), chime_path.to_string_lossy().to_string()]),
        (
            "ffplay",
            vec![
                "-nodisp".into(),
                "-autoexit".into(),
                "-loglevel".into(),
                "quiet".into(),
                chime_path.to_string_lossy().to_string(),
            ],
        ),
    ] {
        if Command::new(bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
    }
    bail!("no Linux audio player available to play notification chime")
}
