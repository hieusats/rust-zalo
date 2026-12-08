//! Linux-native Rust replacement for Zalo's `zcall` VoIP/WebRTC engine + honest 16-module native inventory.
//! Manages 1:1 & Group Audio/Video call sessions (outgoing, incoming, remote signaling),
//! PipeWire/PulseAudio/V4L2 device selection, codec/SDP metadata, screen sharing state, and live duration timer.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zalo_protocol::models::{CallKind, CallSession, CallState};

use crate::zaudio::{self, DeviceInventory};
use crate::{mp4thumb, zjxl, zocr};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioBackendInfo {
    pub pipewire_active: bool,
    pub pulseaudio_active: bool,
    pub gstreamer_webrtc_ready: bool,
    pub supported_codecs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeModuleStatus {
    pub zalo_module: &'static str,
    pub rust_replacement: &'static str,
    pub available: bool,
    pub status_detail: String,
}

pub fn probe_linux_audio_video() -> AudioBackendInfo {
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/run/user/1000".into());
    let pipewire_active = Path::new(&format!("{runtime}/pipewire-0")).exists();
    let pulseaudio_active = Path::new(&format!("{runtime}/pulse/native")).exists();
    let gstreamer_webrtc_ready = std::process::Command::new("gst-inspect-1.0")
        .arg("webrtcbin")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    AudioBackendInfo {
        pipewire_active,
        pulseaudio_active,
        gstreamer_webrtc_ready,
        supported_codecs: vec![
            "opus/48000/2".into(),
            "VP8/90000".into(),
            "VP9/90000".into(),
            "H264/90000".into(),
            "AV1/90000".into(),
        ],
    }
}

/// Honest live status inventory of all 16 native modules from Zalo PC 26.11.12
/// (`recovered-src/native/nativelibs/index.js`).
pub fn native_module_inventory() -> Vec<NativeModuleStatus> {
    let jxl_ok = zjxl::is_jxl_available();
    let ffmpeg_ok = mp4thumb::has_ffmpeg();
    let ocr_ok = zocr::is_tesseract_available();
    let ocr_vie = zocr::has_vietnamese_pack();
    let av = probe_linux_audio_video();
    let devices = zaudio::list_audio_video_devices();

    vec![
        NativeModuleStatus {
            zalo_module: "file-utils",
            rust_replacement: "zalo_native::zfile",
            available: true,
            status_detail: "Native Rust hashing, MIME, gzip/zstd, xdg-open".into(),
        },
        NativeModuleStatus {
            zalo_module: "file-utilities",
            rust_replacement: "zalo_native::zfile",
            available: true,
            status_detail: "Native Rust statfs filesystem detect, hardlinks, glob/depth sizes".into(),
        },
        NativeModuleStatus {
            zalo_module: "zfile",
            rust_replacement: "zalo_native::zfile",
            available: true,
            status_detail: "Native Rust stat/statFolder, libc::statvfs disk_info, cancelable copy_folder, access()".into(),
        },
        NativeModuleStatus {
            zalo_module: "zwalker",
            rust_replacement: "zalo_native::zfile::ZWalker",
            available: true,
            status_detail: "Native Rust stateful .zwalker_manifest.json cache GC & empty folder cleanup".into(),
        },
        NativeModuleStatus {
            zalo_module: "zimage",
            rust_replacement: "zalo_native::zimage",
            available: true,
            status_detail: "Native Rust image decode, alpha-on-white JPEG compression, Wayland/X11 screenshots".into(),
        },
        NativeModuleStatus {
            zalo_module: "zjxl",
            rust_replacement: "zalo_native::zjxl",
            available: jxl_ok,
            status_detail: if jxl_ok {
                "Active via host libjxl (cjxl/djxl)".into()
            } else {
                "Install libjxl (cjxl/djxl) for JPEG XL encode/decode".into()
            },
        },
        NativeModuleStatus {
            zalo_module: "mp4thumb",
            rust_replacement: "zalo_native::mp4thumb",
            available: ffmpeg_ok,
            status_detail: if ffmpeg_ok {
                "Active via host ffmpeg/ffprobe with <1s duration clamping".into()
            } else {
                "Install ffmpeg/ffprobe for video thumbnail extraction".into()
            },
        },
        NativeModuleStatus {
            zalo_module: "zocr",
            rust_replacement: "zalo_native::zocr",
            available: ocr_ok,
            status_detail: if ocr_ok && ocr_vie {
                "Active via host Tesseract TSV (vie+eng)".into()
            } else if ocr_ok {
                "Active via host Tesseract TSV (eng only; install tesseract-data-vie for Vietnamese)".into()
            } else {
                "Install tesseract for image OCR".into()
            },
        },
        NativeModuleStatus {
            zalo_module: "zlang",
            rust_replacement: "zalo_native::zlang",
            available: true,
            status_detail: "Native Rust 10-language detector + 12,950 embedded VI/EN Zalo strings".into(),
        },
        NativeModuleStatus {
            zalo_module: "zcall",
            rust_replacement: "zalo_native::zcall + zaudio",
            available: av.pipewire_active || av.pulseaudio_active,
            status_detail: format!(
                "Audio={} ({} mic, {} spk, {} cam), WebRTC={}",
                devices.backend,
                devices.microphones.len(),
                devices.speakers.len(),
                devices.cameras.len(),
                if av.gstreamer_webrtc_ready {
                    "GStreamer webrtcbin"
                } else {
                    "Signaling + local PipeWire audio"
                }
            ),
        },
        NativeModuleStatus {
            zalo_module: "os-sys-info",
            rust_replacement: "zalo_native::os_linux",
            available: true,
            status_detail: "Native Linux /proc per-PID snapshot, real sysconf page size, uname".into(),
        },
        NativeModuleStatus {
            zalo_module: "win-utils",
            rust_replacement: "zalo_native::os_linux",
            available: true,
            status_detail: "Linux XDG .desktop, autostart, D-Bus notifications, Wayland/X11 clipboard, Unix socket lock".into(),
        },
        NativeModuleStatus {
            zalo_module: "logger",
            rust_replacement: "zalo_native::zlogger",
            available: true,
            status_detail: "Native Rust 1 MiB rotating log.log -> old.log across 15 channels".into(),
        },
        NativeModuleStatus {
            zalo_module: "db-cross-v4",
            rust_replacement: "zalo_native::db_cross",
            available: true,
            status_detail: "Native Rust BinNet parser + gzip/zlib/zstd AES-256-CBC backup decryptor".into(),
        },
        NativeModuleStatus {
            zalo_module: "sqlite3",
            rust_replacement: "zalo_storage (rusqlite bundled)",
            available: true,
            status_detail: "Native Rust bundled SQLite 3 WAL + FTS5 (89 Zalo PC tables)".into(),
        },
        NativeModuleStatus {
            zalo_module: "v8-profiles",
            rust_replacement: "zalo_native::os_linux (Zero-V8 Native Telemetry)",
            available: true,
            status_detail: "Not needed in Rust (no V8/Electron runtime); replaced by /proc telemetry".into(),
        },
    ]
}

pub struct CallEngine {
    pub active: Option<CallSession>,
    pub backend: AudioBackendInfo,
    pub devices: DeviceInventory,
    pub selected_mic: Option<String>,
    pub selected_speaker: Option<String>,
    pub selected_camera: Option<String>,
}

impl Default for CallEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CallEngine {
    pub fn new() -> Self {
        let devices = zaudio::list_audio_video_devices();
        let selected_mic = devices.microphones.first().map(|d| d.name.clone());
        let selected_speaker = devices.speakers.first().map(|d| d.name.clone());
        let selected_camera = devices.cameras.first().map(|d| d.id.clone());
        Self {
            active: None,
            backend: probe_linux_audio_video(),
            devices,
            selected_mic,
            selected_speaker,
            selected_camera,
        }
    }

    pub fn refresh_devices(&mut self) {
        self.devices = zaudio::list_audio_video_devices();
        if self.selected_mic.is_none() {
            self.selected_mic = self.devices.microphones.first().map(|d| d.name.clone());
        }
        if self.selected_speaker.is_none() {
            self.selected_speaker = self.devices.speakers.first().map(|d| d.name.clone());
        }
        if self.selected_camera.is_none() {
            self.selected_camera = self.devices.cameras.first().map(|d| d.id.clone());
        }
    }

    pub fn select_audio_devices(&mut self, mic: Option<String>, speaker: Option<String>) {
        if mic.is_some() {
            self.selected_mic = mic;
        }
        if speaker.is_some() {
            self.selected_speaker = speaker;
        }
    }

    pub fn select_camera(&mut self, camera: Option<String>) {
        self.selected_camera = camera;
    }

    pub fn start_outgoing(
        &mut self,
        conv_id: impl Into<String>,
        peer_name: impl Into<String>,
        kind: CallKind,
        participants: Vec<String>,
    ) -> CallSession {
        let now = Utc::now().timestamp_millis();
        let cam_enabled = matches!(kind, CallKind::Video | CallKind::GroupVideo);
        let session = CallSession {
            call_id: format!("call_{now}"),
            conv_id: conv_id.into(),
            peer_name: peer_name.into(),
            kind,
            state: CallState::OutgoingRinging,
            started_ms: now,
            mic_muted: false,
            cam_enabled,
            screen_sharing: false,
            speaker_volume: 0.85,
            participants,
        };
        self.active = Some(session.clone());
        session
    }

    /// Receive an incoming VoIP/Video call and transition into `IncomingRinging`.
    pub fn receive_incoming(
        &mut self,
        call_id: impl Into<String>,
        conv_id: impl Into<String>,
        peer_name: impl Into<String>,
        kind: CallKind,
    ) -> CallSession {
        let now = Utc::now().timestamp_millis();
        let cid = conv_id.into();
        let cam_enabled = matches!(kind, CallKind::Video | CallKind::GroupVideo);
        let session = CallSession {
            call_id: call_id.into(),
            conv_id: cid.clone(),
            peer_name: peer_name.into(),
            kind,
            state: CallState::IncomingRinging,
            started_ms: now,
            mic_muted: false,
            cam_enabled,
            screen_sharing: false,
            speaker_volume: 0.85,
            participants: vec![cid],
        };
        self.active = Some(session.clone());
        session
    }

    /// Handle remote WebSocket call signaling events (`offer`, `ringing`, `accept`, `connecting`,
    /// `hold`, `resume`, `end`/`reject`/`busy`/`cancel`, `mute`/`unmute`).
    pub fn handle_remote_signal(
        &mut self,
        action: &str,
        payload: &serde_json::Value,
    ) -> Option<CallState> {
        let act = action.trim().to_ascii_lowercase();
        match act.as_str() {
            "offer" | "incoming" | "invite" => {
                if self.active.is_none() {
                    let call_id = payload["call_id"]
                        .as_str()
                        .or_else(|| payload["callId"].as_str())
                        .unwrap_or("remote_call");
                    let conv_id = payload["conv_id"]
                        .as_str()
                        .or_else(|| payload["from_uid"].as_str())
                        .or_else(|| payload["fromUid"].as_str())
                        .unwrap_or("unknown");
                    let peer_name = payload["peer_name"]
                        .as_str()
                        .or_else(|| payload["callerName"].as_str())
                        .unwrap_or(conv_id);
                    let is_video = payload["is_video"]
                        .as_bool()
                        .or_else(|| payload["isVideo"].as_bool())
                        .unwrap_or(false);
                    let is_group = payload["is_group"]
                        .as_bool()
                        .or_else(|| payload["isGroup"].as_bool())
                        .unwrap_or(false);
                    let kind = match (is_group, is_video) {
                        (false, false) => CallKind::Audio,
                        (false, true) => CallKind::Video,
                        (true, false) => CallKind::GroupAudio,
                        (true, true) => CallKind::GroupVideo,
                    };
                    self.receive_incoming(call_id, conv_id, peer_name, kind);
                }
                self.active.as_ref().map(|c| c.state)
            }
            "ringing" => {
                if let Some(c) = &mut self.active {
                    if c.state == CallState::Idle {
                        c.state = CallState::OutgoingRinging;
                    }
                    return Some(c.state);
                }
                None
            }
            "connecting" | "ice" | "ice_candidate" => {
                if let Some(c) = &mut self.active {
                    if matches!(
                        c.state,
                        CallState::OutgoingRinging | CallState::IncomingRinging
                    ) {
                        c.state = CallState::Connecting;
                    }
                    return Some(c.state);
                }
                None
            }
            "accept" | "answer" | "connected" => {
                self.accept();
                self.active.as_ref().map(|c| c.state)
            }
            "hold" => {
                if let Some(c) = &mut self.active {
                    c.state = CallState::OnHold;
                    return Some(c.state);
                }
                None
            }
            "resume" | "unhold" => {
                if let Some(c) = &mut self.active {
                    if c.state == CallState::OnHold {
                        c.state = CallState::Active;
                    }
                    return Some(c.state);
                }
                None
            }
            "end" | "hangup" | "reject" | "decline" | "busy" | "cancel" | "timeout" => {
                self.end_call().map(|s| s.state)
            }
            _ => self.active.as_ref().map(|c| c.state),
        }
    }

    pub fn accept(&mut self) {
        if let Some(c) = &mut self.active {
            c.state = CallState::Active;
            c.started_ms = Utc::now().timestamp_millis();
        }
    }

    pub fn decline(&mut self) -> Option<CallSession> {
        self.end_call()
    }

    pub fn toggle_mic(&mut self) {
        if let Some(c) = &mut self.active {
            c.mic_muted = !c.mic_muted;
        }
    }

    pub fn toggle_cam(&mut self) {
        if let Some(c) = &mut self.active {
            c.cam_enabled = !c.cam_enabled;
        }
    }

    pub fn toggle_screenshare(&mut self) {
        if let Some(c) = &mut self.active {
            c.screen_sharing = !c.screen_sharing;
        }
    }

    pub fn toggle_hold(&mut self) {
        if let Some(c) = &mut self.active {
            c.state = if c.state == CallState::OnHold {
                CallState::Active
            } else {
                CallState::OnHold
            };
        }
    }

    pub fn end_call(&mut self) -> Option<CallSession> {
        let mut s = self.active.take()?;
        s.state = CallState::Ended;
        Some(s)
    }

    pub fn elapsed_secs(&self) -> u64 {
        let Some(c) = &self.active else { return 0 };
        let now = Utc::now().timestamp_millis();
        ((now - c.started_ms).max(0) / 1000) as u64
    }
}
