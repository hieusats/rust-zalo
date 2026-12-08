//! JSON-lines stdin/stdout CLI bridge for deterministic Node.js <-> Rust protocol interop tests.
//!
//! Invoked by `scripts/verify_protocol_interop.mjs` via:
//!   `cargo run -q -p zalo-protocol --example protocol_interop`

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use zalo_protocol::constants::{cli_msg_type, client_type, msg_type, signal_cmd};
use zalo_protocol::crypto::{
    decrypt_socket_payload, decrypt_zalo_v0, decrypt_zalo_v1, encrypt_socket_payload,
    encrypt_socket_payload_gzip, sign_key, ParamsEncryptor, PasswordCipher, ZaloDbAesV1SyncCompat,
    ZaloDbAesV1WebCrypto, ZaloDbBasicCipher, ZaloSecureLocalStorageCipher, ZpwSekCipher,
};
use zalo_protocol::endpoints::{lookup_endpoint, ServiceDomain, ServiceEndpoints};
use zalo_protocol::frame::WireFrame;

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing string field '{key}'"))
}

fn req_i64(v: &Value, key: &str) -> Result<i64> {
    v.get(key)
        .and_then(|x| x.as_i64())
        .ok_or_else(|| anyhow!("missing integer field '{key}'"))
}

fn handle(req: &Value) -> Result<Value> {
    let op = req_str(req, "op")?;
    match op {
        "params_encryptor" => {
            let api_type = req_i64(req, "api_type")? as i32;
            let imei = req_str(req, "imei")?;
            let first_launch_time_ms = req_i64(req, "first_launch_time_ms")?;
            let zcid_ext = req_str(req, "zcid_ext")?;
            let action = req_str(req, "action")?;
            let payload_json = req_str(req, "payload_json")?;
            let client_version = req_i64(req, "client_version")? as i32;

            let enc = ParamsEncryptor::with_ext(api_type, imei, first_launch_time_ms, zcid_ext)?;
            let encrypted_json = enc.encrypt_json(payload_json)?;
            let signed_params =
                enc.build_signed_params(action, payload_json, api_type, client_version)?;
            let decrypted = match req.get("response_b64").and_then(|v| v.as_str()) {
                Some(ct) => Some(enc.decrypt_response(ct)?),
                None => None,
            };
            Ok(json!({
                "zcid": enc.zcid,
                "zcid_ext": enc.zcid_ext,
                "enc_ver": enc.enc_ver,
                "encrypt_key": enc.encrypt_key,
                "encrypted_json": encrypted_json,
                "signed_params": signed_params,
                "decrypted": decrypted,
            }))
        }
        "password_cipher" => {
            let phone = req_str(req, "phone")?;
            let imei = req_str(req, "imei")?;
            let salt = req_str(req, "salt")?;
            let password = req_str(req, "password")?;
            let pc = PasswordCipher::with_salt(phone, imei, salt)?;
            let encrypted_password = pc.encrypt_password(password)?;
            Ok(json!({
                "salt": pc.salt,
                "enk": pc.enk,
                "encrypted_password": encrypted_password,
            }))
        }
        "zpw_sek" => {
            let key_b64 = req_str(req, "zpw_sek_b64")?;
            let cipher = ZpwSekCipher::from_base64(key_b64)?;
            let encoded = match req.get("plaintext").and_then(|v| v.as_str()) {
                Some(pt) => Some(cipher.encode_aes(pt)?),
                None => None,
            };
            let decoded = match req.get("ciphertext_b64").and_then(|v| v.as_str()) {
                Some(ct) => Some(cipher.decode_aes(ct)?),
                None => None,
            };
            Ok(json!({
                "encoded": encoded,
                "decoded": decoded,
            }))
        }
        "sign_key" => {
            let action = req_str(req, "action")?;
            let mut params = BTreeMap::new();
            if let Some(obj) = req.get("params").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    let s = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    params.insert(k.clone(), s);
                }
            }
            Ok(json!({ "signkey": sign_key(action, &params) }))
        }
        "ws_decrypt" => {
            let encrypted_data = req_str(req, "encrypted_data")?;
            let encrypt_mode = req_i64(req, "encrypt_mode")? as i32;
            let cipher_key_b64 = req.get("cipher_key_b64").and_then(|v| v.as_str());
            let plaintext = decrypt_socket_payload(encrypted_data, encrypt_mode, cipher_key_b64)?;
            Ok(json!({ "plaintext": plaintext }))
        }
        "ws_encrypt" => {
            let plaintext = req_str(req, "plaintext")?;
            let encrypt_mode = req_i64(req, "encrypt_mode")? as i32;
            let cipher_key_b64 = req.get("cipher_key_b64").and_then(|v| v.as_str());
            let use_gzip = req.get("use_gzip").and_then(|v| v.as_bool()).unwrap_or(false);
            let encrypted_data = if use_gzip {
                encrypt_socket_payload_gzip(plaintext, encrypt_mode, cipher_key_b64)?
            } else {
                encrypt_socket_payload(plaintext, encrypt_mode, cipher_key_b64)?
            };
            Ok(json!({ "encrypted_data": encrypted_data }))
        }
        "ws_decode_frame" => {
            let frame_b64 = req_str(req, "frame_b64")?;
            let bytes = B64.decode(frame_b64.trim()).context("decode frame_b64")?;
            let cipher_key_b64 = req.get("cipher_key_b64").and_then(|v| v.as_str());
            let d = WireFrame::decode_server_frame_detailed(&bytes, cipher_key_b64)?;
            Ok(json!({
                "version": d.frame.version,
                "cmd": d.frame.cmd,
                "sub_cmd": d.frame.sub_cmd,
                "data": d.frame.data,
                "new_cipher_key": d.new_cipher_key,
                "error_code": d.error_code,
                "error_message": d.error_message,
                "event_id": d.event_id,
            }))
        }
        "ws_encode_frame" => {
            let cmd = req_i64(req, "cmd")? as i32;
            let sub_cmd = req.get("sub_cmd").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
            let payload = req.get("payload").cloned().unwrap_or(Value::Null);
            let encrypt_mode = req_i64(req, "encrypt_mode")? as i32;
            let cipher_key_b64 = req.get("cipher_key_b64").and_then(|v| v.as_str());
            let announce_key = req.get("announce_key").and_then(|v| v.as_str());
            let bytes = WireFrame::encode_server_frame(
                cmd,
                sub_cmd,
                &payload,
                encrypt_mode,
                cipher_key_b64,
                announce_key,
            )?;
            Ok(json!({ "frame_b64": B64.encode(bytes) }))
        }
        "msg_type_map" => {
            let values = req
                .get("values")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow!("missing values array"))?;
            let mapped: Vec<i32> = values.iter().map(msg_type::from_json_value).collect();
            let cli_mapped: Vec<i32> = mapped.iter().map(|&m| cli_msg_type::from_msg_type(m)).collect();
            Ok(json!({
                "mapped": mapped,
                "cli_mapped": cli_mapped,
            }))
        }
        "endpoints_map" => {
            let base_domain = req.get("base_domain").and_then(|v| v.as_str()).unwrap_or("zalo.me");
            let mut ep = ServiceEndpoints::for_domain(base_domain);
            let ws_urls: Option<Vec<String>> = req.get("ws_urls").and_then(|v| v.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            });
            if let Some(sm) = req.get("service_map") {
                ep.apply_server_map(sm, ws_urls.as_deref());
            }
            let domains = [
                ("auth", ServiceDomain::Auth),
                ("chat", ServiceDomain::Chat),
                ("chat_e2e", ServiceDomain::ChatE2ee),
                ("group", ServiceDomain::Group),
                ("group_e2e", ServiceDomain::GroupE2ee),
                ("group_poll", ServiceDomain::GroupPoll),
                ("friend", ServiceDomain::Friend),
                ("profile", ServiceDomain::Profile),
                ("sticker", ServiceDomain::Sticker),
                ("file", ServiceDomain::File),
                ("up_file", ServiceDomain::UpFile),
                ("zcloud_up_file", ServiceDomain::ZCloudUpFile),
                ("media_store", ServiceDomain::MediaStore),
                ("media_store_send2me", ServiceDomain::SendToMeMediaStore),
                ("voice_call", ServiceDomain::VoiceCall),
                ("conversation", ServiceDomain::Conversation),
                ("group_board", ServiceDomain::GroupBoard),
                ("boards", ServiceDomain::Board),
                ("friend_board", ServiceDomain::FriendBoard),
                ("label", ServiceDomain::Label),
                ("alias", ServiceDomain::Alias),
                ("friendLan", ServiceDomain::LanFriend),
                ("group_cloud_message", ServiceDomain::Cloud),
                ("zcloud", ServiceDomain::ZCloud),
                ("zfamily", ServiceDomain::ZFamily),
                ("reaction", ServiceDomain::Reaction),
                ("ai_features", ServiceDomain::AiFeatures),
                ("quick_message", ServiceDomain::QuickMessage),
                ("auto_reply", ServiceDomain::AutoReply),
                ("recent_search", ServiceDomain::RecentSearch),
                ("catalog", ServiceDomain::Catalog),
                ("sync_action", ServiceDomain::SyncAction),
                ("banner", ServiceDomain::Banner),
                ("aext", ServiceDomain::Aext),
            ];
            let mut bases = serde_json::Map::new();
            for (name, dom) in domains {
                bases.insert(name.to_string(), Value::String(ep.base_for(dom).to_string()));
            }
            let mut endpoints_out = serde_json::Map::new();
            if let Some(paths) = req.get("check_paths").and_then(|v| v.as_array()) {
                for p in paths {
                    if let Some(path) = p.as_str() {
                        if let Some(spec) = lookup_endpoint(path) {
                            endpoints_out.insert(
                                path.to_string(),
                                json!({
                                    "domain": format!("{:?}", spec.domain),
                                    "qos_cmd": spec.qos_cmd,
                                    "url": ep.url_for(spec.domain, spec.path),
                                }),
                            );
                        } else {
                            endpoints_out.insert(path.to_string(), Value::Null);
                        }
                    }
                }
            }
            Ok(json!({
                "bases": Value::Object(bases),
                "ws_urls": ep.ws_urls,
                "endpoints": Value::Object(endpoints_out),
            }))
        }
        "db_basic" => {
            let key = req_str(req, "key")?;
            let cipher = ZaloDbBasicCipher::new(key)?;
            let encrypted = match req.get("plaintext").and_then(|v| v.as_str()) {
                Some(pt) => Some(cipher.encrypt_str(pt)?),
                None => None,
            };
            let decrypted = match req.get("ciphertext").and_then(|v| v.as_str()) {
                Some(ct) => Some(decrypt_zalo_v0(key, ct)?),
                None => None,
            };
            let encrypted_value = match req.get("value") {
                Some(val) if !val.is_null() => Some(cipher.encrypt_value(val)?),
                _ => None,
            };
            let decrypted_value = match req.get("ciphertext_value").and_then(|v| v.as_str()) {
                Some(ct) => Some(cipher.decrypt_value(ct)?),
                None => None,
            };
            Ok(json!({
                "encrypted": encrypted,
                "decrypted": decrypted,
                "encrypted_value": encrypted_value,
                "decrypted_value": decrypted_value,
            }))
        }
        "db_v1_webcrypto" => {
            let key = req_str(req, "key")?;
            let cipher = ZaloDbAesV1WebCrypto::new(key);
            let encrypted = match req.get("plaintext").and_then(|v| v.as_str()) {
                Some(pt) => Some(cipher.encrypt_str(pt)?),
                None => None,
            };
            let decrypted = match req.get("ciphertext").and_then(|v| v.as_str()) {
                Some(ct) => Some(cipher.decrypt_str(ct)?),
                None => None,
            };
            let auto_decrypted = match req.get("ciphertext").and_then(|v| v.as_str()) {
                Some(ct) => Some(decrypt_zalo_v1(key, ct)?),
                None => None,
            };
            Ok(json!({
                "derived_key_hex": hex::encode(cipher.derived_key()),
                "encrypted": encrypted,
                "decrypted": decrypted,
                "auto_decrypted": auto_decrypted,
            }))
        }
        "db_v1_sync_compat" => {
            let key = req_str(req, "key")?;
            let cipher = ZaloDbAesV1SyncCompat::new(key);
            let encrypted = match req.get("plaintext").and_then(|v| v.as_str()) {
                Some(pt) => Some(cipher.encrypt_str(pt)?),
                None => None,
            };
            let decrypted = match req.get("ciphertext").and_then(|v| v.as_str()) {
                Some(ct) => Some(cipher.decrypt_str(ct)?),
                None => None,
            };
            let auto_decrypted = match req.get("ciphertext").and_then(|v| v.as_str()) {
                Some(ct) => Some(decrypt_zalo_v1(key, ct)?),
                None => None,
            };
            Ok(json!({
                "derived_key_hex": hex::encode(cipher.derived_key_bytes()),
                "encrypted": encrypted,
                "decrypted": decrypted,
                "auto_decrypted": auto_decrypted,
            }))
        }
        "secure_ls" => {
            let dkey = req_str(req, "dkey")?;
            let cipher = ZaloSecureLocalStorageCipher::new(dkey)?;
            let encrypted = match req.get("plaintext").and_then(|v| v.as_str()) {
                Some(pt) => Some(cipher.encrypt(pt)?),
                None => None,
            };
            let decrypted = match req.get("stored").and_then(|v| v.as_str()) {
                Some(st) => Some(cipher.decrypt(st)?),
                None => None,
            };
            let is_encrypted = req
                .get("stored")
                .and_then(|v| v.as_str())
                .map(ZaloSecureLocalStorageCipher::is_encrypted);
            Ok(json!({
                "encrypted": encrypted,
                "decrypted": decrypted,
                "is_encrypted": is_encrypted,
            }))
        }
        "constants_check" => Ok(json!({
            "signal_cmd": {
                "PULL_MSG_1_1": signal_cmd::PULL_MSG_1_1,
                "PULL_MSG_GROUP": signal_cmd::PULL_MSG_GROUP,
                "RECEIVE_GROUP_OFFLINE": signal_cmd::RECEIVE_GROUP_OFFLINE,
                "SESSION_OFFLINE": signal_cmd::SESSION_OFFLINE,
                "SESSION_OFFLINE_WEB": signal_cmd::SESSION_OFFLINE_WEB,
                "OFFLINE_ACK_ONE_ONE": signal_cmd::OFFLINE_ACK_ONE_ONE,
                "OFFLINE_ACK_GROUP": signal_cmd::OFFLINE_ACK_GROUP,
                "CLEAR_UNREADS_GROUP": signal_cmd::CLEAR_UNREADS_GROUP,
                "PUSH_MISS_E2EE": signal_cmd::PUSH_MISS_E2EE,
                "E2EE_SUBMIT_BUNDLE": signal_cmd::E2EE_SUBMIT_BUNDLE,
                "E2EE_GET_BUNDLE": signal_cmd::E2EE_GET_BUNDLE,
                "E2EE_SUBMIT_PREKEYS": signal_cmd::E2EE_SUBMIT_PREKEYS,
                "E2EE_INIT_SESSION": signal_cmd::E2EE_INIT_SESSION,
                "E2EE_ACK_INIT_SESSION": signal_cmd::E2EE_ACK_INIT_SESSION,
                "E2EE_DONE_PROCESS_SESSION": signal_cmd::E2EE_DONE_PROCESS_SESSION,
                "E2EE_ACK_GROUP_SESSIONS_STALE": signal_cmd::E2EE_ACK_GROUP_SESSIONS_STALE,
                "E2EE_DELETE_KEY": signal_cmd::E2EE_DELETE_KEY,
                "E2EE_NOTIFY_DELETE_KEY": signal_cmd::E2EE_NOTIFY_DELETE_KEY,
                "E2EE_REQUEST_PREKEYS": signal_cmd::E2EE_REQUEST_PREKEYS,
                "E2EE_SUBDEVICE_UNSUPPORT": signal_cmd::E2EE_SUBDEVICE_UNSUPPORT,
                "E2EE_RECEIVE_ONEONE": signal_cmd::E2EE_RECEIVE_ONEONE,
                "E2EE_RECEIVE_GROUP": signal_cmd::E2EE_RECEIVE_GROUP,
                "E2EE_DELIVER_SEEN_ONEONE": signal_cmd::E2EE_DELIVER_SEEN_ONEONE,
                "E2EE_DELIVER_SEEN_GROUP": signal_cmd::E2EE_DELIVER_SEEN_GROUP,
                "E2EE_DELETE_QUEUE_ACK_ONEONE": signal_cmd::E2EE_DELETE_QUEUE_ACK_ONEONE,
                "E2EE_DELETE_QUEUE_ACK_GROUP": signal_cmd::E2EE_DELETE_QUEUE_ACK_GROUP,
                "E2EE_ACK_PROCESS_INIT_GROUP_FAILED": signal_cmd::E2EE_ACK_PROCESS_INIT_GROUP_FAILED,
                "E2EE_CHECK_COMPATIBLE": signal_cmd::E2EE_CHECK_COMPATIBLE,
                "E2EE_INIT_SESSION_GROUP": signal_cmd::E2EE_INIT_SESSION_GROUP,
                "E2EE_CHECK_COMPATIBLE_GROUP": signal_cmd::E2EE_CHECK_COMPATIBLE_GROUP,
                "E2EE_GET_LIST_USER_E2EE": signal_cmd::E2EE_GET_LIST_USER_E2EE,
                "E2EE_GET_KEY_ID": signal_cmd::E2EE_GET_KEY_ID,
                "E2EE_DISABLE": signal_cmd::E2EE_DISABLE,
                "E2EE_ENABLE": signal_cmd::E2EE_ENABLE,
                "E2EE_DOWNGRADE_GROUP": signal_cmd::E2EE_DOWNGRADE_GROUP,
            },
            "client_type": {
                "OS_CODE_MACOS": client_type::OS_CODE_MACOS,
                "OS_CODE_WINDOWS": client_type::OS_CODE_WINDOWS,
                "OS_CODE_LINUX": client_type::OS_CODE_LINUX,
                "PC_USER_AGENT": client_type::PC_USER_AGENT,
                "ERR_KICKOUT": client_type::ERR_KICKOUT,
            }
        })),
        other => bail!("unknown op: {other}"),
    }
}

fn main() -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => match handle(&req) {
                Ok(data) => json!({ "ok": true, "result": data }),
                Err(e) => json!({ "ok": false, "error": format!("{e:#}") }),
            },
            Err(e) => json!({ "ok": false, "error": format!("invalid json: {e}") }),
        };
        writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
        stdout.flush()?;
    }
    Ok(())
}
