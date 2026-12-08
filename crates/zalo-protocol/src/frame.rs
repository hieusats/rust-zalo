//! Zalo WebSocket binary wire frame codec.
//!
//! Wire format (recovered from `sync-v2-sub-worker` `WebsocketManager._send` & `_processEventBlob`):
//! - Byte 0: `version` (u8, usually 1)
//! - Bytes 1..=2: `cmd` (u16 little-endian)
//! - Byte 3: `sub_cmd` (u8, usually 1)
//! - Bytes 4..: UTF-8 JSON envelope (`{error_code, encrypt, key, data, ...}` for inbound, or raw payload JSON for outbound)

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::constants::encrypt_type;
use crate::crypto::{decrypt_socket_payload, encrypt_socket_payload};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFrame {
    pub version: u8,
    pub cmd: u16,
    pub sub_cmd: u8,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundEnvelope {
    #[serde(default)]
    pub error_code: i32,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub encrypt: i32,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub data: Value,
    #[serde(default, rename = "eventId")]
    pub event_id: Option<i64>,
}

impl WireFrame {
    pub fn new(cmd: i32, data: Value) -> Self {
        Self {
            version: 1,
            cmd: cmd as u16,
            sub_cmd: 1,
            data,
        }
    }

    pub fn with_sub_cmd(cmd: i32, sub_cmd: i32, data: Value) -> Self {
        Self {
            version: 1,
            cmd: cmd as u16,
            sub_cmd: sub_cmd as u8,
            data,
        }
    }

    /// Encode to 4-byte LE header + UTF-8 JSON payload.
    pub fn encode(&self) -> Vec<u8> {
        let payload = if self.data.is_null() {
            String::new()
        } else {
            serde_json::to_string(&self.data).unwrap_or_default()
        };
        let mut buf = Vec::with_capacity(4 + payload.len());
        buf.push(self.version);
        buf.extend_from_slice(&self.cmd.to_le_bytes());
        buf.push(self.sub_cmd);
        buf.extend_from_slice(payload.as_bytes());
        buf
    }

    /// Decode binary frame header + raw JSON envelope without decrypting inner `data`.
    pub fn decode_raw(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            bail!("frame too short: {} bytes", bytes.len());
        }
        let version = bytes[0];
        let cmd = u16::from_le_bytes([bytes[1], bytes[2]]);
        let sub_cmd = bytes[3];
        let payload_bytes = &bytes[4..];
        let data = if payload_bytes.is_empty() {
            Value::Null
        } else {
            let text = std::str::from_utf8(payload_bytes).context("frame payload not UTF-8")?;
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
        };
        Ok(Self {
            version,
            cmd,
            sub_cmd,
            data,
        })
    }

    /// Decode an inbound server binary frame, decrypting & decompressing if `encrypt` is 1, 2, or 3.
    pub fn decode_server_frame(bytes: &[u8], cipher_key_b64: Option<&str>) -> Result<(Self, Option<String>)> {
        let raw = Self::decode_raw(bytes)?;
        let env: InboundEnvelope = match serde_json::from_value(raw.data.clone()) {
            Ok(e) => e,
            Err(_) => return Ok((raw, None)),
        };

        let new_cipher_key = env.key.clone();
        let active_key = new_cipher_key.as_deref().or(cipher_key_b64);

        let decoded_data = if env.error_code == 0 {
            if let Some(s) = env.data.as_str() {
                if env.encrypt != encrypt_type::NONE {
                    let pt = decrypt_socket_payload(s, env.encrypt, active_key)?;
                    serde_json::from_str(&pt).unwrap_or(Value::String(pt))
                } else {
                    serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.to_string()))
                }
            } else {
                env.data
            }
        } else {
            serde_json::json!({
                "error_code": env.error_code,
                "error_message": env.error_message,
                "data": env.data,
            })
        };

        Ok((
            Self {
                version: raw.version,
                cmd: raw.cmd,
                sub_cmd: raw.sub_cmd,
                data: decoded_data,
            },
            new_cipher_key,
        ))
    }

    /// Helper to encode a server-style encrypted frame (for loopback testing).
    pub fn encode_server_frame(
        cmd: i32,
        sub_cmd: i32,
        payload: &Value,
        encrypt_mode: i32,
        cipher_key_b64: Option<&str>,
        announce_key: Option<&str>,
    ) -> Result<Vec<u8>> {
        let inner_str = serde_json::to_string(payload)?;
        let enc_data = if encrypt_mode == encrypt_type::NONE {
            payload.clone()
        } else {
            Value::String(encrypt_socket_payload(&inner_str, encrypt_mode, cipher_key_b64)?)
        };
        let mut envelope = serde_json::json!({
            "error_code": 0,
            "encrypt": encrypt_mode,
            "data": enc_data,
        });
        if let Some(k) = announce_key {
            envelope["key"] = Value::String(k.to_string());
        }
        Ok(Self::with_sub_cmd(cmd, sub_cmd, envelope).encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::signal_cmd;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};

    #[test]
    fn test_wire_frame_binary_header() {
        let f = WireFrame::new(signal_cmd::PUSH_MSG_1_1, serde_json::json!({"ok": true}));
        let bytes = f.encode();
        assert_eq!(bytes[0], 1);
        assert_eq!(u16::from_le_bytes([bytes[1], bytes[2]]), 501);
        assert_eq!(bytes[3], 1);
        let decoded = WireFrame::decode_raw(&bytes).unwrap();
        assert_eq!(decoded.cmd, 501);
        assert_eq!(decoded.data["ok"], true);
    }

    #[test]
    fn test_server_frame_encrypted_authen_and_push() {
        let key_b64 = B64.encode([0x77u8; 32]);
        let auth_bytes = WireFrame::encode_server_frame(
            signal_cmd::AUTHEN,
            1,
            &serde_json::json!({"uid": "9001", "status": "ok"}),
            encrypt_type::AES_GCM_ZLIB,
            Some(&key_b64),
            Some(&key_b64),
        )
        .unwrap();
        let (frame, new_key) = WireFrame::decode_server_frame(&auth_bytes, None).unwrap();
        assert_eq!(frame.cmd, signal_cmd::AUTHEN as u16);
        assert_eq!(new_key.as_deref(), Some(key_b64.as_str()));
        assert_eq!(frame.data["uid"], "9001");
    }
}
