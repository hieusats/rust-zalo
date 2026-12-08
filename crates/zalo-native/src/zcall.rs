//! Linux-native Rust replacement for Zalo's `zcall` VoIP/WebRTC engine.
//! Manages 1:1 & Group Audio/Video call sessions, codec/SDP metadata, audio/PipeWire probe,
//! screen sharing state, and live duration timer.

use chrono::Utc;
use std::path::Path;
use zalo_protocol::models::{CallKind, CallSession, CallState};

#[derive(Debug, Clone)]
pub struct AudioBackendInfo {
    pub pipewire_active: bool,
    pub pulseaudio_active: bool,
    pub gstreamer_webrtc_ready: bool,
    pub supported_codecs: Vec<String>,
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

pub struct CallEngine {
    pub active: Option<CallSession>,
    pub backend: AudioBackendInfo,
}

impl Default for CallEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CallEngine {
    pub fn new() -> Self {
        Self {
            active: None,
            backend: probe_linux_audio_video(),
        }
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

    pub fn accept(&mut self) {
        if let Some(c) = &mut self.active {
            c.state = CallState::Active;
            c.started_ms = Utc::now().timestamp_millis();
        }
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
