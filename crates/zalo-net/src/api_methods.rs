//! Complete typed Zalo PC 26.11.12 HTTP API surface (P0/P1/P2 + E2EE HTTP transport).
//!
//! Every method routes through the authentic `ServiceDomain` and encrypted `zpw_enk` `params`
//! wire format matching decompiled `sync-v2-sub-worker`.

use anyhow::Result;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

use zalo_protocol::constants::{client_type, limits};
use zalo_protocol::crypto::PasswordCipher;
use zalo_protocol::endpoints::ServiceDomain;
use zalo_protocol::models::Language;

use crate::client::ZaloApiClient;

/// Receipt kind for `send_e2ee_receipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2eeReceiptKind {
    Delivered,
    Seen,
}

impl ZaloApiClient {
    /// `GET /keepalive` (`ServiceDomain::Chat`).
    pub async fn keep_alive(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Chat,
            "/keepalive",
            &json!({ "imei": self.imei() }),
        )
        .await
    }

    /// `GET /api/social/profile/ping` (`ServiceDomain::Profile`).
    pub async fn ping_active(&self, status: i32) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Profile,
            "/api/social/profile/ping",
            &json!({ "status": status, "imei": self.imei() }),
        )
        .await
    }

    /// `POST /api/exta/rnw` (`ServiceDomain::Aext`).
    pub async fn renew_session(&self, token: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Aext,
            "/api/exta/rnw",
            &json!({
                "token": token,
                "imei": self.imei(),
                "computer_name": self.computer_name(),
            }),
        )
        .await
    }

    /// `POST /api/enterprise/login/emailPassword` (and v2 `/api/enterprise/loginEmailPassword`).
    #[allow(clippy::too_many_arguments)]
    pub async fn enterprise_login_email_password(
        &self,
        email: &str,
        password: &str,
        captcha_token: &str,
        captcha_answer: &str,
        language: Language,
        use_v2_path: bool,
    ) -> Result<Value> {
        let imei = self.imei();
        let comp = self.computer_name();
        let pw_cipher = PasswordCipher::new(email, &imei)?;
        let enc_pw = pw_cipher.encrypt_password(password)?;
        let payload = json!({
            "email": email,
            "password": enc_pw,
            "salt": pw_cipher.salt,
            "cptch_token": captcha_token,
            "cptch_answer": captcha_answer,
            "language": language.code(),
            "logged_uids": "",
            "computer_name": comp,
            "imei": imei,
        });
        let (api_name, path) = if use_v2_path {
            ("loginemailpassword", "/api/enterprise/loginEmailPassword")
        } else {
            ("emailpassword", "/api/enterprise/login/emailPassword")
        };
        let parsed = self.auth_signed_post(api_name, path, &payload).await?;
        if parsed["error_code"].as_i64() == Some(0) {
            if let Some(sek) = parsed["data"]["zpw_sek"].as_str() {
                self.set_app_cookie(sek);
            }
        }
        Ok(parsed)
    }

    /// `GET /api/login/getSupportCountry`.
    pub async fn get_support_country(&self, language: Language) -> Result<Value> {
        let imei = self.imei();
        let comp = self.computer_name();
        let lang = match language {
            Language::Vietnamese => "VN",
            Language::English => "EN",
        };
        let type_str = client_type::API_TYPE_DESKTOP.to_string();
        let ver_str = client_type::CLIENT_VERSION.to_string();
        self.call_raw_get(
            ServiceDomain::Auth,
            "/api/login/getSupportCountry",
            &[
                ("language", lang),
                ("computer_name", &comp),
                ("imei", &imei),
                ("type", &type_str),
                ("client_version", &ver_str),
            ],
        )
        .await
    }

    /// `GET /api/login/loginByResetPwd`.
    #[allow(clippy::too_many_arguments)]
    pub async fn reset_password(
        &self,
        phone: &str,
        new_password: &str,
        resetpwd_token: &str,
        iso_code: &str,
        time_zone: &str,
        language: Language,
    ) -> Result<Value> {
        let imei = self.imei();
        let comp = self.computer_name();
        let payload = json!({
            "phone_num": phone,
            "iso_code": iso_code,
            "passwd": new_password,
            "re_passwd": new_password,
            "imei": imei,
            "time_zone": time_zone,
            "language": language.code(),
            "computer_name": comp,
            "resetpwd_token": resetpwd_token,
        });
        self.auth_signed_get("loginbyresetpwd", "/api/login/loginByResetPwd", &payload)
            .await
    }

    /// `POST /api/message/deliveredv2` (1:1) or `/api/group/deliveredv2` (group).
    pub async fn send_delivered_v2(
        &self,
        is_group: bool,
        msg_infos: Value,
    ) -> Result<Value> {
        let mut body = if msg_infos.is_object() {
            msg_infos
        } else {
            json!({ "msgInfos": serde_json::to_string(&msg_infos)? })
        };
        if body.get("imei").is_none() {
            body["imei"] = json!(self.imei());
        }
        if is_group {
            self.call_encrypted_post(ServiceDomain::Group, "/api/group/deliveredv2", &body)
                .await
        } else {
            self.call_encrypted_post(ServiceDomain::Chat, "/api/message/deliveredv2", &body)
                .await
        }
    }

    /// `POST /api/message/seenv2` (1:1) or `/api/group/seenv2` (group).
    pub async fn send_seen_v2(&self, is_group: bool, msg_infos: Value) -> Result<Value> {
        let mut body = if msg_infos.is_object() {
            msg_infos
        } else {
            json!({ "msgInfos": serde_json::to_string(&msg_infos)? })
        };
        if body.get("imei").is_none() {
            body["imei"] = json!(self.imei());
        }
        if is_group {
            self.call_encrypted_post(ServiceDomain::Group, "/api/group/seenv2", &body)
                .await
        } else {
            self.call_encrypted_post(ServiceDomain::Chat, "/api/message/seenv2", &body)
                .await
        }
    }

    /// `GET /api/preloadconvers/get-last-msgs` (`ServiceDomain::Conversation`).
    pub async fn get_last_messages_for_preview(
        &self,
        thread_id_local_msg_id: &HashMap<String, String>,
    ) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Conversation,
            "/api/preloadconvers/get-last-msgs",
            &json!({
                "threadIdLocalMsgId": serde_json::to_string(thread_id_local_msg_id)?,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/preloadconvers/get-last-seen` (`ServiceDomain::Chat`).
    pub async fn get_last_seen(&self, groups: &[String], oneone: &[String]) -> Result<Value> {
        let groups_clean: Vec<&str> = groups
            .iter()
            .map(|g| g.trim_start_matches(limits::GROUPID_PREFIX))
            .collect();
        self.call_encrypted_get(
            ServiceDomain::Chat,
            "/api/preloadconvers/get-last-seen",
            &json!({
                "param": serde_json::to_string(&json!({
                    "group": groups_clean,
                    "oneone": oneone,
                }))?
            }),
        )
        .await
    }

    /// Fetch group message history via active Cloud Message `GET /api/cm/getoldv2` (`ServiceDomain::Cloud`)
    /// instead of retired `/api/group/history` (HTTP 404).
    pub async fn get_group_history(&self, group_id: &str, count: usize) -> Result<Value> {
        self.get_cloud_old(group_id, "9223372036854775808", count)
            .await
    }

    /// `GET /api/cm/getrecentv2` (`ServiceDomain::Cloud`).
    pub async fn get_cloud_recent(
        &self,
        conv_id: &str,
        global_msg_id: &str,
        count: usize,
    ) -> Result<Value> {
        let mut payload = json!({
            "groupId": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
            "globalMsgId": global_msg_id,
            "count": count,
            "src": -1,
            "imei": self.imei(),
            "msgIds": [],
        });
        if !conv_id.starts_with(limits::GROUPID_PREFIX)
            && (self.send2me_id().as_deref() == Some(conv_id)
                || self.uid().as_deref() == Some(conv_id))
        {
            payload["isOA"] = json!(1);
        }
        self.call_encrypted_get_with_extra_query(
            ServiceDomain::Cloud,
            "/api/cm/getrecentv2",
            &payload,
            &[("nretry", "0")],
        )
        .await
    }

    pub async fn get_cloud_old(
        &self,
        conv_id: &str,
        global_msg_id: &str,
        count: usize,
    ) -> Result<Value> {
        let mut payload = json!({
            "groupId": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
            "globalMsgId": global_msg_id,
            "count": count,
            "src": -1,
            "imei": self.imei(),
            "msgIds": [],
        });
        if !conv_id.starts_with(limits::GROUPID_PREFIX)
            && (self.send2me_id().as_deref() == Some(conv_id)
                || self.uid().as_deref() == Some(conv_id))
        {
            payload["isOA"] = json!(1);
        }
        self.call_encrypted_get_with_extra_query(
            ServiceDomain::Cloud,
            "/api/cm/getoldv2",
            &payload,
            &[("nretry", "0")],
        )
        .await
    }

    pub async fn get_cloud_mget(&self, group_ids: &[String]) -> Result<Value> {
        let group_ids_csv = group_ids
            .iter()
            .map(|g| g.trim_start_matches(limits::GROUPID_PREFIX))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        let payload = json!({
            "groupIds": group_ids_csv,
        });
        self.call_encrypted_get_with_extra_query_and_headers(
            ServiceDomain::Cloud,
            "/api/cm/mget",
            &payload,
            &[("nretry", "0")],
            &[("nretry", "0")],
        )
        .await
    }

    pub async fn get_group_members_profiles(&self, mem_ver_list: &[String]) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Profile,
            "/api/social/group/members",
            &json!({
                "friend_pversion_map": mem_ver_list,
            }),
        )
        .await
    }

    pub async fn request_transfer_sync(&self) -> Result<Value> {
        let req_id = chrono::Utc::now().timestamp_millis();
        self.request_transfer_sync_with_data(req_id, "").await
    }

    pub async fn request_transfer_sync_with_data(&self, req_id: i64, data: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::File,
            "/api/transfer-sync-v2/request-sync",
            &json!({
                "reqId": req_id,
                "data": data,
            }),
        )
        .await
    }

    pub async fn confirm_sync_msg(&self, sync_id: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Auth,
            "/api/syncmsg/confirm",
            &json!({
                "syncId": sync_id,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/message/delete` (1:1) or `/api/group/deletemsg` (group).
    pub async fn delete_message(
        &self,
        conv_id: &str,
        is_group: bool,
        cli_msg_id: i64,
        msgs: Value,
        only_me: bool,
    ) -> Result<Value> {
        let only_me_flag = if only_me { 1 } else { 0 };
        if is_group {
            self.call_encrypted_post(
                ServiceDomain::Group,
                "/api/group/deletemsg",
                &json!({
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "cliMsgId": cli_msg_id,
                    "msgs": msgs,
                    "onlyMe": only_me_flag,
                    "imei": self.imei(),
                }),
            )
            .await
        } else {
            self.call_encrypted_post(
                ServiceDomain::Chat,
                "/api/message/delete",
                &json!({
                    "toid": conv_id,
                    "cliMsgId": cli_msg_id,
                    "msgs": msgs,
                    "onlyMe": only_me_flag,
                    "imei": self.imei(),
                }),
            )
            .await
        }
    }

    /// `POST /api/message/deleteconver` (1:1) or `/api/group/deleteconver` (group).
    pub async fn delete_conversation(
        &self,
        conv_id: &str,
        is_group: bool,
        cli_msg_id: i64,
        conver: Value,
    ) -> Result<Value> {
        if is_group {
            self.call_encrypted_post(
                ServiceDomain::Group,
                "/api/group/deleteconver",
                &json!({
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "cliMsgId": cli_msg_id,
                    "conver": conver,
                    "onlyMe": 1,
                    "imei": self.imei(),
                }),
            )
            .await
        } else {
            self.call_encrypted_post(
                ServiceDomain::Chat,
                "/api/message/deleteconver",
                &json!({
                    "toid": conv_id,
                    "cliMsgId": cli_msg_id,
                    "conver": conver,
                    "onlyMe": 1,
                    "imei": self.imei(),
                }),
            )
            .await
        }
    }

    /// `POST /api/message/forward` (1:1) or `/api/group/forward` (group), or multi-target
    /// `/api/message/mforward` / `/api/group/mforward` when `target_ids.len() > 1`.
    pub async fn forward_message(
        &self,
        target_ids: &[String],
        is_group: bool,
        msg_info: Value,
        forward_type: i32,
        client_id: i64,
    ) -> Result<Value> {
        let mut payload = json!({
            "msgInfo": if msg_info.is_string() { msg_info } else { Value::String(serde_json::to_string(&msg_info)?) },
            "msgType": forward_type,
            "clientId": client_id,
            "ttl": 0,
            "imei": self.imei(),
        });

        if target_ids.len() > 1 {
            if is_group {
                let grids: Vec<&str> = target_ids
                    .iter()
                    .map(|g| g.trim_start_matches(limits::GROUPID_PREFIX))
                    .collect();
                payload["grids"] = json!(grids);
                self.call_encrypted_post(ServiceDomain::File, "/api/group/mforward", &payload)
                    .await
            } else {
                payload["toIds"] = json!(target_ids);
                self.call_encrypted_post(ServiceDomain::File, "/api/message/mforward", &payload)
                    .await
            }
        } else {
            let first = target_ids.first().map(|s| s.as_str()).unwrap_or_default();
            if is_group {
                payload["grid"] = json!(first.trim_start_matches(limits::GROUPID_PREFIX));
                payload["visibility"] = json!(0);
                self.call_encrypted_post(ServiceDomain::File, "/api/group/forward", &payload)
                    .await
            } else {
                payload["toId"] = json!(first);
                self.call_encrypted_post(ServiceDomain::File, "/api/message/forward", &payload)
                    .await
            }
        }
    }

    pub async fn send_mention(
        &self,
        group_id: &str,
        message: &str,
        mentions: Value,
        client_id: i64,
    ) -> Result<Value> {
        self.send_mention_with_visibility(group_id, message, mentions, client_id, 0)
            .await
    }

    pub async fn send_mention_with_visibility(
        &self,
        group_id: &str,
        message: &str,
        mentions: Value,
        client_id: i64,
        visibility: i32,
    ) -> Result<Value> {
        let mention_info = if mentions.is_string() {
            mentions
        } else {
            Value::String(serde_json::to_string(&mentions)?)
        };
        self.call_encrypted_post_with_extra_query(
            ServiceDomain::Group,
            "/api/group/mention",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "message": message,
                "mentionInfo": mention_info,
                "clientId": client_id,
                "visibility": visibility,
                "language": "vi",
                "ttl": 0,
                "imei": self.imei(),
            }),
            &[("nretry", "0")],
        )
        .await
    }

    /// `GET /api/message/parselink` (`ServiceDomain::File`).
    pub async fn parse_link(&self, link: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::File,
            "/api/message/parselink",
            &json!({
                "link": link,
                "version": 1,
                "imei": self.imei(),
            }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_link(
        &self,
        conv_id: &str,
        is_group: bool,
        msg: &str,
        href: &str,
        title: &str,
        desc: &str,
        thumb: &str,
        client_id: i64,
    ) -> Result<Value> {
        self.send_link_with_visibility(
            conv_id,
            is_group,
            msg,
            href,
            title,
            desc,
            thumb,
            client_id,
            0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_link_with_visibility(
        &self,
        conv_id: &str,
        is_group: bool,
        msg: &str,
        href: &str,
        title: &str,
        desc: &str,
        thumb: &str,
        client_id: i64,
        visibility: i32,
    ) -> Result<Value> {
        let mut body = json!({
            "msg": msg,
            "href": href,
            "src": href,
            "title": if title.is_empty() { href } else { title },
            "desc": desc,
            "thumb": thumb,
            "type": 0,
            "media": "{}",
            "language": "vi",
            "clientId": client_id,
            "ttl": 0,
            "imei": self.imei(),
        });
        if is_group {
            body["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            body["visibility"] = json!(visibility);
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Group,
                "/api/group/sendlink",
                &body,
                &[("nretry", "0")],
            )
            .await
        } else {
            body["toId"] = json!(conv_id);
            body["mentionInfo"] = json!("");
            self.call_encrypted_post_with_extra_query(
                ServiceDomain::Chat,
                "/api/message/link",
                &body,
                &[("nretry", "0")],
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_gif(
        &self,
        conv_id: &str,
        is_group: bool,
        href: &str,
        thumb: &str,
        width: u32,
        height: u32,
        msg: &str,
        client_id: i64,
    ) -> Result<Value> {
        self.send_gif_with_visibility(
            conv_id,
            is_group,
            href,
            thumb,
            width,
            height,
            msg,
            client_id,
            0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_gif_with_visibility(
        &self,
        conv_id: &str,
        is_group: bool,
        href: &str,
        thumb: &str,
        width: u32,
        height: u32,
        msg: &str,
        client_id: i64,
        visibility: i32,
    ) -> Result<Value> {
        let mut payload = json!({
            "thumb": thumb,
            "width": width,
            "height": height,
            "msg": msg,
            "type": 0,
            "href": href,
            "contentId": 0,
            "src": 0,
            "clientId": client_id.to_string(),
            "ttl": 0,
        });
        if is_group {
            payload["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            payload["visibility"] = json!(visibility);
            self.call_encrypted_post_query(
                ServiceDomain::File,
                "/api/group/gif",
                &payload,
                &[("nretry", "0")],
            )
            .await
        } else {
            payload["toid"] = json!(conv_id);
            self.call_encrypted_post_query(
                ServiceDomain::File,
                "/api/message/gif",
                &payload,
                &[("nretry", "0")],
            )
            .await
        }
    }

    /// `POST /api/message/upload/photo` (1:1) or `/api/group/upload/photo` (group) multipart upload.
    pub async fn upload_photo(
        &self,
        conv_id: &str,
        is_group: bool,
        file_name: &str,
        bytes: Vec<u8>,
        client_id: i64,
    ) -> Result<Value> {
        let (path, ftype, payload) = if is_group {
            (
                "/api/group/upload/photo",
                11,
                json!({
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "totalChunk": 1,
                    "fileName": file_name,
                    "clientId": client_id,
                    "totalSize": bytes.len(),
                    "imei": self.imei(),
                    "chunkId": 1,
                }),
            )
        } else {
            (
                "/api/message/upload/photo",
                2,
                json!({
                    "toid": conv_id,
                    "totalChunk": 1,
                    "fileName": file_name,
                    "clientId": client_id,
                    "totalSize": bytes.len(),
                    "imei": self.imei(),
                    "chunkId": 1,
                }),
            )
        };
        let enc_params = self.encode_sek(&payload)?;
        let base = self.state.read().endpoints.url_for(ServiceDomain::UpFile, path);
        let url = format!(
            "{base}?{}&params={}&type={ftype}",
            self.common_query(),
            urlencoding::encode(&enc_params)
        );
        let part = reqwest::multipart::Part::bytes(bytes).file_name(file_name.to_string());
        let form = reqwest::multipart::Form::new().part("chunkContent", part);
        let resp = self.http.post(&url).multipart(form).send().await?;
        self.parse_json_response(path, resp).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_photo_multipart(
        &self,
        conv_id: &str,
        is_group: bool,
        file_name: &str,
        bytes: Vec<u8>,
        width: u32,
        height: u32,
        desc: &str,
        client_id: i64,
    ) -> Result<Value> {
        self.send_photo_multipart_with_bundle(
            conv_id, is_group, file_name, bytes, width, height, desc, client_id, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_photo_multipart_with_bundle(
        &self,
        conv_id: &str,
        is_group: bool,
        file_name: &str,
        bytes: Vec<u8>,
        width: u32,
        height: u32,
        desc: &str,
        client_id: i64,
        photo_bundle: Option<&zalo_protocol::models::PhotoBundleMeta>,
    ) -> Result<Value> {
        let (path, ftype, mut payload) = if is_group {
            (
                "/api/group/sendpt",
                11,
                json!({
                    "clientId": client_id,
                    "desc": desc,
                    "width": width,
                    "height": height,
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "visibility": 0,
                    "ttl": 0,
                }),
            )
        } else {
            (
                "/api/message/photo",
                2,
                json!({
                    "clientId": client_id,
                    "desc": desc,
                    "width": width,
                    "height": height,
                    "toid": conv_id,
                    "ttl": 0,
                }),
            )
        };
        if let Some(bundle) =
            photo_bundle.filter(|b| b.total_item_in_group > 1 && !b.group_layout_id.is_empty())
        {
            if let Some(map) = payload.as_object_mut() {
                map.insert("isGroupLayout".into(), json!(1));
                map.insert("groupLayoutId".into(), json!(bundle.group_layout_id));
                map.insert("totalItemInGroup".into(), json!(bundle.total_item_in_group));
                map.insert("idInGroup".into(), json!(bundle.id_in_group));
            }
        }
        let enc_params = self.encode_sek(&payload)?;
        let base = self.state.read().endpoints.url_for(ServiceDomain::File, path);
        let url = format!(
            "{base}?{}&params={}&type={ftype}&nretry=0",
            self.common_query(),
            urlencoding::encode(&enc_params)
        );
        let mime = match Path::new(file_name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("png") => "image/png",
            Some("webp") => "image/webp",
            Some("gif") => "image/gif",
            _ => "image/jpeg",
        };
        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(file_name.to_string())
            .mime_str(mime)?;
        let form = reqwest::multipart::Form::new().part("fileContent", part);
        let resp = self.http.post(&url).multipart(form).send().await?;
        self.parse_json_response(path, resp).await
    }

    pub async fn send_photo(
        &self,
        conv_id: &str,
        is_group: bool,
        photo_payload: Value,
        client_id: i64,
    ) -> Result<Value> {
        let mut body = if photo_payload.is_object() {
            photo_payload
        } else {
            json!({})
        };
        body["clientId"] = json!(client_id);
        body["imei"] = json!(self.imei());
        if body.get("ttl").is_none() {
            body["ttl"] = json!(0);
        }
        if is_group {
            body["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            body["visibility"] = json!(0);
            self.call_encrypted_post(ServiceDomain::File, "/api/group/photo_original/send", &body)
                .await
        } else {
            body["toid"] = json!(conv_id);
            self.call_encrypted_post(ServiceDomain::File, "/api/message/photo_original/send", &body)
                .await
        }
    }

    pub async fn send_voice_multipart(
        &self,
        conv_id: &str,
        is_group: bool,
        file_name: &str,
        bytes: Vec<u8>,
        client_id: i64,
    ) -> Result<Value> {
        let (path, ftype, payload) = if is_group {
            (
                "/api/group/sendmp3",
                11,
                json!({
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "clientId": client_id.to_string(),
                }),
            )
        } else {
            (
                "/api/message/voicemp3",
                2,
                json!({
                    "toid": conv_id,
                    "clientId": client_id.to_string(),
                }),
            )
        };
        let enc_params = self.encode_sek(&payload)?;
        let base = self.state.read().endpoints.url_for(ServiceDomain::File, path);
        let url = format!(
            "{base}?{}&params={}&type={ftype}&nretry=0",
            self.common_query(),
            urlencoding::encode(&enc_params)
        );
        let part = reqwest::multipart::Part::bytes(bytes).file_name(file_name.to_string());
        let form = reqwest::multipart::Form::new().part("fileContent", part);
        let resp = self.http.post(&url).multipart(form).send().await?;
        self.parse_json_response(path, resp).await
    }

    /// `POST /api/message/voice/upload` (1:1) or `/api/group/voice/upload` (group).
    pub async fn upload_voice(
        &self,
        conv_id: &str,
        is_group: bool,
        file_name: &str,
        bytes: Vec<u8>,
        client_id: i64,
    ) -> Result<Value> {
        let (path, ftype, payload) = if is_group {
            (
                "/api/group/voice/upload",
                11,
                json!({
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "totalChunk": 1,
                    "fileName": file_name,
                    "clientId": client_id,
                    "totalSize": bytes.len(),
                    "imei": self.imei(),
                    "chunkId": 1,
                }),
            )
        } else {
            (
                "/api/message/voice/upload",
                2,
                json!({
                    "toid": conv_id,
                    "totalChunk": 1,
                    "fileName": file_name,
                    "clientId": client_id,
                    "totalSize": bytes.len(),
                    "imei": self.imei(),
                    "chunkId": 1,
                }),
            )
        };
        let enc_params = self.encode_sek(&payload)?;
        let base = self.state.read().endpoints.url_for(ServiceDomain::File, path);
        let url = format!(
            "{base}?{}&params={}&type={ftype}",
            self.common_query(),
            urlencoding::encode(&enc_params)
        );
        let part = reqwest::multipart::Part::bytes(bytes).file_name(file_name.to_string());
        let form = reqwest::multipart::Form::new().part("chunkContent", part);
        let resp = self.http.post(&url).multipart(form).send().await?;
        self.parse_json_response(path, resp).await
    }

    /// Chunked async file upload (`POST /api/message/asyncfile/upload` or `/api/group/asyncfile/upload`)
    /// followed by final commit (`POST /api/message/asyncfile/msg` or `/api/group/asyncfile/msg`).
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_chunk_async(
        &self,
        conv_id: &str,
        is_group: bool,
        file_name: &str,
        chunk_bytes: Vec<u8>,
        chunk_id: usize,
        total_chunks: usize,
        total_size: usize,
        client_id: i64,
    ) -> Result<Value> {
        let (path, ftype, payload) = if is_group {
            (
                "/api/group/asyncfile/upload",
                11,
                json!({
                    "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
                    "totalChunk": total_chunks,
                    "fileName": file_name,
                    "clientId": client_id,
                    "totalSize": total_size,
                    "imei": self.imei(),
                    "chunkId": chunk_id,
                }),
            )
        } else {
            (
                "/api/message/asyncfile/upload",
                2,
                json!({
                    "toid": conv_id,
                    "totalChunk": total_chunks,
                    "fileName": file_name,
                    "clientId": client_id,
                    "totalSize": total_size,
                    "imei": self.imei(),
                    "chunkId": chunk_id,
                }),
            )
        };
        let enc_params = self.encode_sek(&payload)?;
        let base = self.state.read().endpoints.url_for(ServiceDomain::File, path);
        let url = format!(
            "{base}?{}&params={}&type={ftype}",
            self.common_query(),
            urlencoding::encode(&enc_params)
        );
        let part = reqwest::multipart::Part::bytes(chunk_bytes).file_name(file_name.to_string());
        let form = reqwest::multipart::Form::new().part("chunkContent", part);
        let resp = self.http.post(&url).multipart(form).send().await?;
        self.parse_json_response(path, resp).await
    }

    /// Commit an async uploaded file message (`POST /api/message/asyncfile/msg` or `/api/group/asyncfile/msg`).
    pub async fn send_async_file_msg(
        &self,
        conv_id: &str,
        is_group: bool,
        file_meta: Value,
        client_id: i64,
    ) -> Result<Value> {
        let mut body = if file_meta.is_object() {
            file_meta
        } else {
            json!({})
        };
        body["clientId"] = json!(client_id);
        body["imei"] = json!(self.imei());
        if is_group {
            body["grid"] = json!(conv_id.trim_start_matches(limits::GROUPID_PREFIX));
            body["visibility"] = json!(0);
            self.call_encrypted_post(ServiceDomain::File, "/api/group/asyncfile/msg", &body)
                .await
        } else {
            body["toid"] = json!(conv_id);
            self.call_encrypted_post(ServiceDomain::File, "/api/message/asyncfile/msg", &body)
                .await
        }
    }

    /// Convenience helper to upload a local file in 2MB chunks and commit via `send_async_file_msg`.
    pub async fn upload_file_async_from_path(
        &self,
        conv_id: &str,
        is_group: bool,
        file_path: &Path,
        client_id: i64,
    ) -> Result<Value> {
        const CHUNK_SIZE: usize = 2 * 1024 * 1024;
        let bytes = tokio::fs::read(file_path).await?;
        let fname = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        let total_size = bytes.len();
        let total_chunks = total_size.div_ceil(CHUNK_SIZE).max(1);
        let mut last_resp = Value::Null;
        for (idx, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
            last_resp = self
                .upload_chunk_async(
                    conv_id,
                    is_group,
                    &fname,
                    chunk.to_vec(),
                    idx + 1,
                    total_chunks,
                    total_size,
                    client_id,
                )
                .await?;
        }
        let file_id = last_resp["data"]["fileId"].clone();
        self.send_async_file_msg(
            conv_id,
            is_group,
            json!({
                "fileId": file_id,
                "fileName": fname,
                "totalSize": total_size,
            }),
            client_id,
        )
        .await
    }

    /// `POST /api/social/friend/getprofiles/v2` (`ServiceDomain::Profile`).
    pub async fn get_profiles_v2(
        &self,
        friend_ids: &[String],
        phonebook_version: i64,
        language: Language,
    ) -> Result<Value> {
        let pver_map: Vec<String> = friend_ids.iter().map(|id| format!("{id}_0")).collect();
        self.call_encrypted_post(
            ServiceDomain::Profile,
            "/api/social/friend/getprofiles/v2",
            &json!({
                "phonebook_version": phonebook_version,
                "friend_pversion_map": pver_map,
                "avatar_size": limits::AVATAR_SIZE,
                "language": language.code(),
                "show_online_status": 1,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/social/friend/onlines` (`ServiceDomain::Profile`).
    pub async fn get_online_friends(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Profile,
            "/api/social/friend/onlines",
            &json!({ "imei": self.imei() }),
        )
        .await
    }

    /// `GET /api/social/profile/lastOnline` (`ServiceDomain::Profile`).
    /// Active per-peer online/last-seen query replacing retired `/api/social/friend/onlines`.
    pub async fn get_last_online(&self, uid: &str, conv_type: i32) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Profile,
            "/api/social/profile/lastOnline",
            &json!({
                "uid": uid,
                "conv_type": conv_type,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/friend/profile/get` (`ServiceDomain::Friend`).
    pub async fn find_user_by_phone(&self, phone: &str, language: Language) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Friend,
            "/api/friend/profile/get",
            &json!({
                "phone": phone,
                "avatar_size": 240,
                "language": language.code(),
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/friend/search/by-user-name` (`ServiceDomain::Friend`).
    pub async fn search_user_by_username(&self, username: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Friend,
            "/api/friend/search/by-user-name",
            &json!({
                "user_name": username,
                "avatar_size": 240,
            }),
        )
        .await
    }

    /// `POST /api/friend/sendreq` (`ServiceDomain::Friend`).
    pub async fn send_friend_request(
        &self,
        user_id: &str,
        message: &str,
        language: Language,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Friend,
            "/api/friend/sendreq",
            &json!({
                "toid": user_id,
                "msg": message,
                "reqsrc": 30,
                "imei": self.imei(),
                "language": language.code(),
            }),
        )
        .await
    }

    /// `POST /api/friend/accept` (`ServiceDomain::Friend`).
    pub async fn accept_friend_request(&self, user_id: &str, language: Language) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Friend,
            "/api/friend/accept",
            &json!({
                "fid": user_id,
                "language": language.code(),
            }),
        )
        .await
    }

    /// `POST /api/friend/reject` (`ServiceDomain::Friend`).
    pub async fn reject_friend_request(&self, user_id: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Friend,
            "/api/friend/reject",
            &json!({ "fid": user_id }),
        )
        .await
    }

    /// `POST /api/friend/remove` (`ServiceDomain::Friend`).
    pub async fn remove_friend(&self, user_id: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Friend,
            "/api/friend/remove",
            &json!({ "fid": user_id, "imei": self.imei() }),
        )
        .await
    }

    /// `GET /api/friend/recommendsv2/list` (incoming) or `/api/friend/requested/list` (outgoing).
    pub async fn get_friend_requests(&self, sent_only: bool) -> Result<Value> {
        let path = if sent_only {
            "/api/friend/requested/list"
        } else {
            "/api/friend/recommendsv2/list"
        };
        self.call_encrypted_get(ServiceDomain::Friend, path, &json!({ "imei": self.imei() }))
            .await
    }

    /// `POST /api/friend/block` (`ServiceDomain::Friend`).
    pub async fn block_user(&self, user_id: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Friend,
            "/api/friend/block",
            &json!({
                "fid": user_id.trim_start_matches(limits::GROUPID_PREFIX),
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/friend/unblock` (`ServiceDomain::Friend`).
    pub async fn unblock_user(&self, user_id: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Friend,
            "/api/friend/unblock",
            &json!({
                "fid": user_id.trim_start_matches(limits::GROUPID_PREFIX),
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/friend/blocklistv2` (`ServiceDomain::Friend`).
    pub async fn get_blocked_list(&self, page: u32, count: u32) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Friend,
            "/api/friend/blocklistv2",
            &json!({
                "page": page,
                "count": count,
                "avatar": 75,
            }),
        )
        .await
    }

    /// `GET /api/alias/update` (`ServiceDomain::Alias`).
    pub async fn update_alias(&self, friend_id: &str, alias: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Alias,
            "/api/alias/update",
            &json!({
                "friendId": friend_id,
                "alias": alias,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/alias/remove` (`ServiceDomain::Alias`).
    pub async fn remove_alias(&self, friend_id: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Alias,
            "/api/alias/remove",
            &json!({ "friendId": friend_id }),
        )
        .await
    }

    /// `POST /api/social/profile/update` (`ServiceDomain::Profile`).
    pub async fn update_profile(&self, profile_fields: Value, language: Language) -> Result<Value> {
        let mut body = if profile_fields.is_object() {
            profile_fields
        } else {
            json!({})
        };
        body["language"] = json!(language.code());
        self.call_encrypted_post(ServiceDomain::Profile, "/api/social/profile/update", &body)
            .await
    }

    /// `GET /api/group/create/v2` (`ServiceDomain::Group`).
    pub async fn create_group_v2(
        &self,
        name: &str,
        members: &[String],
        client_id: i64,
        language: Language,
    ) -> Result<Value> {
        let member_types = vec![-1i32; members.len()];
        self.call_encrypted_get(
            ServiceDomain::Group,
            "/api/group/create/v2",
            &json!({
                "clientId": client_id,
                "gname": name,
                "gdesc": Value::Null,
                "members": members,
                "memberTypes": member_types,
                "nameChanged": if name.is_empty() { 0 } else { 1 },
                "createLink": 1,
                "clientLang": language.code(),
                "imei": self.imei(),
                "groupType": 1,
            }),
        )
        .await
    }

    /// `POST /api/group/invite/v2` (`ServiceDomain::Group`).
    pub async fn invite_group_members(
        &self,
        group_id: &str,
        members: &[String],
        language: Language,
    ) -> Result<Value> {
        let member_types = vec![-1i32; members.len()];
        self.call_encrypted_post(
            ServiceDomain::Group,
            "/api/group/invite/v2",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "members": members,
                "memberTypes": member_types,
                "imei": self.imei(),
                "clientLang": language.code(),
            }),
        )
        .await
    }

    /// `POST /api/group/kickout` (`ServiceDomain::Group`).
    pub async fn kick_group_members(&self, group_id: &str, members: &[String]) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Group,
            "/api/group/kickout",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "members": members,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/group/leave` (`ServiceDomain::Group`).
    pub async fn leave_group(
        &self,
        group_id: &str,
        silent: bool,
        language: Language,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Group,
            "/api/group/leave",
            &json!({
                "grids": [group_id.trim_start_matches(limits::GROUPID_PREFIX)],
                "imei": self.imei(),
                "silent": if silent { 1 } else { 0 },
                "language": language.code(),
            }),
        )
        .await
    }

    /// `POST /api/group/disperse` (`ServiceDomain::Group`).
    pub async fn disperse_group(&self, group_id: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Group,
            "/api/group/disperse",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/group/admins/add` (`ServiceDomain::Group`).
    pub async fn add_group_admins(&self, group_id: &str, members: &[String]) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Group,
            "/api/group/admins/add",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "members": members,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/group/admins/remove` (`ServiceDomain::Group`).
    pub async fn remove_group_admins(&self, group_id: &str, members: &[String]) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Group,
            "/api/group/admins/remove",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "members": members,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/group/updateinfo` (`ServiceDomain::Group`).
    pub async fn update_group_info(&self, group_id: &str, group_name: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Group,
            "/api/group/updateinfo",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "gname": group_name,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/group/link/detail` (`ServiceDomain::Group`).
    pub async fn get_group_link_detail(&self, group_id: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Group,
            "/api/group/link/detail",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/group/link/new` (`ServiceDomain::Group`).
    pub async fn new_group_link(&self, group_id: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Group,
            "/api/group/link/new",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/pinconvers/list` (`ServiceDomain::Conversation`).
    pub async fn get_pinned_convs(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Conversation,
            "/api/pinconvers/list",
            &json!({ "imei": self.imei() }),
        )
        .await
    }

    /// `POST /api/pinconvers/updatev2` (`ServiceDomain::Conversation`).
    pub async fn update_pinned_convs(
        &self,
        conversations: &[String],
        action_type: i32,
        tab: i32,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Conversation,
            "/api/pinconvers/updatev2",
            &json!({
                "actionType": action_type,
                "conversations": conversations,
                "tab": tab,
            }),
        )
        .await
    }

    /// `GET /api/social/profile/getmute` (`ServiceDomain::Profile`).
    pub async fn get_muted_convs(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Profile,
            "/api/social/profile/getmute",
            &json!({ "imei": self.imei() }),
        )
        .await
    }

    /// `POST /api/social/profile/setmute` (`ServiceDomain::Profile`).
    pub async fn set_mute_conv(
        &self,
        conv_id: &str,
        duration_secs: i64,
        action: i32,
        mute_type: i32,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Profile,
            "/api/social/profile/setmute",
            &json!({
                "toid": conv_id,
                "duration": duration_secs,
                "action": action,
                "startTime": chrono::Utc::now().timestamp(),
                "muteType": mute_type,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/archivedchat/list` (`ServiceDomain::Label`).
    pub async fn get_archived_convs(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Label,
            "/api/archivedchat/list",
            &json!({ "version": 0, "imei": self.imei() }),
        )
        .await
    }

    /// `POST /api/archivedchat/update` (`ServiceDomain::Label`).
    pub async fn update_archived_convs(
        &self,
        ids: Value,
        version: i64,
        action_type: i32,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Label,
            "/api/archivedchat/update",
            &json!({
                "ids": ids,
                "version": version,
                "actionType": action_type,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/convlabel/get` (`ServiceDomain::Label`).
    pub async fn get_conv_labels(&self) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Label,
            "/api/convlabel/get",
            &json!({ "imei": self.imei() }),
        )
        .await
    }

    /// `POST /api/convlabel/update` (`ServiceDomain::Label`).
    pub async fn update_conv_labels(&self, label_data: Value, version: i64) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Label,
            "/api/convlabel/update",
            &json!({
                "labelData": label_data,
                "version": version,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/conv/addUnreadMark` (`ServiceDomain::Conversation`).
    pub async fn add_unread_mark(
        &self,
        convs_group: &[String],
        convs_user: &[String],
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Conversation,
            "/api/conv/addUnreadMark",
            &json!({
                "convsGroup": convs_group,
                "convsUser": convs_user,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/conv/removeUnreadMark` (`ServiceDomain::Conversation`).
    pub async fn remove_unread_mark(
        &self,
        convs_group: &[String],
        convs_user: &[String],
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Conversation,
            "/api/conv/removeUnreadMark",
            &json!({
                "convsGroup": convs_group,
                "convsUser": convs_user,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/conv/autodelete/updateConvers` (`ServiceDomain::Conversation`).
    pub async fn update_auto_delete(
        &self,
        thread_id: &str,
        is_group: bool,
        ttl_secs: i64,
        language: Language,
    ) -> Result<Value> {
        self.call_encrypted_post_query(
            ServiceDomain::Conversation,
            "/api/conv/autodelete/updateConvers",
            &json!({
                "threadId": thread_id,
                "isGroup": if is_group { 1 } else { 0 },
                "ttl": ttl_secs,
                "clientLang": language.code(),
            }),
            &[],
        )
        .await
    }

    /// `POST /api/hiddenconvers/add-remove` (`ServiceDomain::Conversation`).
    pub async fn update_hidden_convs(
        &self,
        add_threads: &[Value],
        del_threads: &[Value],
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Conversation,
            "/api/hiddenconvers/add-remove",
            &json!({
                "add_threads": serde_json::to_string(add_threads)?,
                "del_threads": serde_json::to_string(del_threads)?,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/poll/vote` (`ServiceDomain::GroupPoll`).
    pub async fn vote_poll(&self, poll_id: i64, option_ids: &[i64]) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::GroupPoll,
            "/api/poll/vote",
            &json!({
                "poll_id": poll_id,
                "option_ids": option_ids,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/poll/end` (`ServiceDomain::GroupPoll`).
    pub async fn end_poll(&self, poll_id: i64) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::GroupPoll,
            "/api/poll/end",
            &json!({
                "poll_id": poll_id,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/poll/option/add` (`ServiceDomain::GroupPoll`).
    pub async fn add_poll_option(
        &self,
        poll_id: i64,
        new_options: &[String],
        voted_option_ids: &[i64],
    ) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::GroupPoll,
            "/api/poll/option/add",
            &json!({
                "poll_id": poll_id,
                "new_options": new_options,
                "voted_option_ids": voted_option_ids,
            }),
        )
        .await
    }

    /// `GET /api/poll/detail` (`ServiceDomain::GroupPoll`).
    pub async fn get_poll_detail(&self, poll_id: i64) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::GroupPoll,
            "/api/poll/detail",
            &json!({
                "poll_id": poll_id,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/board/pinv2` (`ServiceDomain::GroupBoard`).
    pub async fn pin_board_message(
        &self,
        group_id: &str,
        topic_id: &str,
        board_type: i32,
    ) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::GroupBoard,
            "/api/board/pinv2",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "topicId": topic_id,
                "type": board_type,
            }),
        )
        .await
    }

    /// `GET /api/board/unpinv2` (`ServiceDomain::GroupBoard`).
    pub async fn unpin_board_message(
        &self,
        group_id: &str,
        topic: Value,
        board_version: i64,
    ) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::GroupBoard,
            "/api/board/unpinv2",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "topic": topic,
                "boardVersion": board_version,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/board/topic/createv2` (`ServiceDomain::GroupBoard`).
    pub async fn create_board_topic(
        &self,
        group_id: &str,
        board_type: i32,
        params: Value,
        pin_act: i32,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::GroupBoard,
            "/api/board/topic/createv2",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "type": board_type,
                "params": if params.is_string() { params } else { Value::String(serde_json::to_string(&params)?) },
                "pinAct": pin_act,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/board/list` (`ServiceDomain::GroupBoard`).
    pub async fn list_board(
        &self,
        group_id: &str,
        board_type: i32,
        page: u32,
        count: u32,
        last_id: i64,
        last_type: i32,
    ) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::GroupBoard,
            "/api/board/list",
            &json!({
                "group_id": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "board_type": board_type,
                "page": page,
                "count": count,
                "last_id": last_id,
                "last_type": last_type,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/board/personal/list` (`ServiceDomain::Board`).
    pub async fn list_personal_todos(
        &self,
        scroll_id: &str,
        offset: u32,
        limit: u32,
        queries: Value,
    ) -> Result<Value> {
        let q_str = match &queries {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other)?,
        };
        self.call_encrypted_get(
            ServiceDomain::Board,
            "/api/board/personal/list",
            &json!({
                "scrollId": scroll_id,
                "offset": offset,
                "limit": limit,
                "queries": q_str,
                "type": 1,
            }),
        )
        .await
    }

    /// `POST /api/board/personal/todo/update` (`ServiceDomain::Board`).
    pub async fn update_todo(&self, todo_fields: Value) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::Board,
            "/api/board/personal/todo/update",
            &todo_fields,
        )
        .await
    }

    /// `GET /api/board/personal/todo/status` (`ServiceDomain::Board`).
    pub async fn update_todo_status(&self, todo_id: &str, status: i32) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Board,
            "/api/board/personal/todo/status",
            &json!({
                "id": todo_id,
                "status": status,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/board/personal/delete` (`ServiceDomain::Board`).
    pub async fn delete_todo(&self, todo_id: &str) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Board,
            "/api/board/personal/delete",
            &json!({ "id": todo_id }),
        )
        .await
    }

    /// `GET /api/quickmessage/list` (`ServiceDomain::QuickMessage`).
    pub async fn list_quick_messages(&self, version: i64, language: Language) -> Result<Value> {
        let lang = match language {
            Language::Vietnamese => 0,
            Language::English => 1,
        };
        self.call_encrypted_get(
            ServiceDomain::QuickMessage,
            "/api/quickmessage/list",
            &json!({
                "version": version,
                "lang": lang,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/quickmessage/create` (`ServiceDomain::QuickMessage`).
    pub async fn create_quick_message(
        &self,
        keyword: &str,
        message: &str,
        media: Option<Value>,
        msg_type: i32,
    ) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::QuickMessage,
            "/api/quickmessage/create",
            &json!({
                "keyword": keyword,
                "message": message,
                "media": media.unwrap_or(Value::Null),
                "type": msg_type,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/quickmessage/update` (`ServiceDomain::QuickMessage`).
    pub async fn update_quick_message(
        &self,
        item_id: &str,
        keyword: &str,
        message: &str,
        media: Option<Value>,
        msg_type: i32,
    ) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::QuickMessage,
            "/api/quickmessage/update",
            &json!({
                "itemId": item_id,
                "keyword": keyword,
                "message": message,
                "media": media.unwrap_or(Value::Null),
                "type": msg_type,
            }),
        )
        .await
    }

    /// `GET /api/quickmessage/delete` (`ServiceDomain::QuickMessage`).
    pub async fn delete_quick_message(&self, item_ids: &[String]) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::QuickMessage,
            "/api/quickmessage/delete",
            &json!({ "itemIds": item_ids }),
        )
        .await
    }

    /// `GET /api/message/sticker/category/list/v2` (`ServiceDomain::Sticker`).
    pub async fn get_sticker_categories(&self) -> Result<Value> {
        self.call_encrypted_get_empty_params(
            ServiceDomain::Sticker,
            "/api/message/sticker/category/list/v2",
        )
        .await
    }

    /// `GET /api/message/sticker/search` (`ServiceDomain::Sticker`).
    pub async fn search_stickers(&self, keyword: &str, limit: usize) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Sticker,
            "/api/message/sticker/search",
            &json!({
                "keyword": keyword,
                "limit": limit,
                "srcType": 0,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/message/giphy/search` (`ServiceDomain::Sticker`).
    pub async fn search_gifs(&self, keyword: &str, offset: usize, limit: usize) -> Result<Value> {
        self.call_encrypted_get(
            ServiceDomain::Sticker,
            "/api/message/giphy/search",
            &json!({
                "keyword": keyword,
                "offset": offset,
                "limit": limit,
            }),
        )
        .await
    }

    /// `POST /api/aifeatures/translate/v1/manual` (`ServiceDomain::AiFeatures`).
    pub async fn ai_translate_manual(
        &self,
        text: &str,
        target_lang: &str,
        source_lang: Option<&str>,
    ) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::AiFeatures,
            "/api/aifeatures/translate/v1/manual",
            &json!({
                "text": text,
                "targetLang": target_lang,
                "sourceLang": source_lang.unwrap_or("auto"),
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `POST /api/aifeatures/voice2text` (`ServiceDomain::AiFeatures`).
    pub async fn ai_voice2text(&self, voice_url: &str, msg_id: &str) -> Result<Value> {
        self.call_encrypted_post(
            ServiceDomain::AiFeatures,
            "/api/aifeatures/voice2text",
            &json!({
                "url": voice_url,
                "msgId": msg_id,
                "imei": self.imei(),
            }),
        )
        .await
    }

    /// `GET /api/setting/me` (`ServiceDomain::Auth`).
    pub async fn get_settings_me(&self) -> Result<Value> {
        self.call_raw_get(ServiceDomain::Auth, "/api/setting/me", &[])
            .await
    }

    /// `GET /api/setting/update` (`ServiceDomain::Auth`).
    pub async fn update_settings(&self, settings_patch: Value) -> Result<Value> {
        self.call_encrypted_get(ServiceDomain::Auth, "/api/setting/update", &settings_patch)
            .await
    }

    pub async fn send_e2ee_message_1_1(
        &self,
        thread_id: &str,
        per_device_entries: &[Value],
        client_id: i64,
    ) -> Result<Value> {
        let primary = per_device_entries.first();
        let to_id = primary
            .and_then(|e| e.get("toId"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(thread_id);
        let message = primary
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let platform = primary
            .and_then(|e| e.get("platform"))
            .and_then(Value::as_i64)
            .unwrap_or(1) as i32;
        let ttl = primary
            .and_then(|e| e.get("ttl"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let multi_ext = if per_device_entries.len() > 1 {
            Some(json!({ "devices": per_device_entries }))
        } else {
            None
        };
        let e2ee_ext = primary
            .and_then(|e| e.get("e2eeExt"))
            .or(multi_ext.as_ref());
        self.send_e2ee_message_1_1_v2(to_id, message, platform, client_id, ttl, e2ee_ext)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_e2ee_message_1_1_v2(
        &self,
        to_id: &str,
        message: &str,
        platform: i32,
        client_id: i64,
        ttl: i64,
        e2ee_ext: Option<&Value>,
    ) -> Result<Value> {
        let e2ee_ext_val = match e2ee_ext {
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(v) if !v.is_null() => Value::String(serde_json::to_string(v)?),
            _ => Value::String(String::new()),
        };
        self.call_encrypted_post_with_extra_query(
            ServiceDomain::ChatE2ee,
            "/api/e2ee/pc/message/sms",
            &json!({
                "toId": to_id,
                "message": message,
                "platform": platform,
                "clientId": client_id,
                "imei": self.imei(),
                "ttl": ttl,
                "e2eeExt": e2ee_ext_val,
            }),
            &[("nretry", "0")],
        )
        .await
    }

    pub async fn send_e2ee_message_group(
        &self,
        group_id: &str,
        b64_ciphertext: &str,
        client_id: i64,
    ) -> Result<Value> {
        self.send_e2ee_message_group_with_visibility(group_id, b64_ciphertext, client_id, 0)
            .await
    }

    pub async fn send_e2ee_message_group_with_visibility(
        &self,
        group_id: &str,
        b64_ciphertext: &str,
        client_id: i64,
        visibility: i32,
    ) -> Result<Value> {
        self.call_encrypted_post_with_extra_query(
            ServiceDomain::GroupE2ee,
            "/api/e2ee/pc/group/sms",
            &json!({
                "grid": group_id.trim_start_matches(limits::GROUPID_PREFIX),
                "clientId": client_id,
                "message": b64_ciphertext,
                "visibility": visibility,
            }),
            &[("nretry", "0")],
        )
        .await
    }

    /// Send an E2EE delivery or seen receipt across `ChatE2ee` / `GroupE2ee`:
    /// - 1:1 delivered: `/api/e2ee/pc/t/message/delivered`
    /// - 1:1 seen:      `/api/e2ee/pc/t/message/seen`
    /// - group delivered: `/api/e2ee/pc/t/group/delivered`
    /// - group seen:      `/api/e2ee/pc/t/group/seen`
    pub async fn send_e2ee_receipt(
        &self,
        is_group: bool,
        kind: E2eeReceiptKind,
        receipt_payload: Value,
    ) -> Result<Value> {
        let mut body = if receipt_payload.is_object() {
            receipt_payload
        } else {
            json!({ "msgInfos": serde_json::to_string(&receipt_payload)? })
        };
        if body.get("imei").is_none() {
            body["imei"] = json!(self.imei());
        }
        let (domain, path) = match (is_group, kind) {
            (false, E2eeReceiptKind::Delivered) => {
                (ServiceDomain::ChatE2ee, "/api/e2ee/pc/t/message/delivered")
            }
            (false, E2eeReceiptKind::Seen) => {
                (ServiceDomain::ChatE2ee, "/api/e2ee/pc/t/message/seen")
            }
            (true, E2eeReceiptKind::Delivered) => {
                (ServiceDomain::GroupE2ee, "/api/e2ee/pc/t/group/delivered")
            }
            (true, E2eeReceiptKind::Seen) => {
                (ServiceDomain::GroupE2ee, "/api/e2ee/pc/t/group/seen")
            }
        };
        self.call_encrypted_post(domain, path, &body).await
    }
}
