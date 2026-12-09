//! Live session activation, zero-clobbering sync ingestion (friends, groups, `getmg-v2`, cloud),
//! and complete end-to-end `RealtimeEvent` dispatching on `ZaloEngine`.

use anyhow::Result;
use chrono::Utc;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use zalo_native::os_linux;
use zalo_protocol::constants::{limits, msg_type};
use zalo_protocol::models::*;
use zalo_storage::{ConvMsgReceipt, ConversationFlagsUpdate, ZCloudItem};

use crate::engine::ZaloEngine;

fn json_id_str(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_string()
    } else if let Some(n) = v.as_i64() {
        n.to_string()
    } else if let Some(n) = v.as_u64() {
        n.to_string()
    } else {
        String::new()
    }
}

fn json_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().map(|n| n as i64))
        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
}

fn json_bool(v: &Value) -> Option<bool> {
    v.as_bool()
        .or_else(|| v.as_i64().map(|n| n != 0))
        .or_else(|| v.as_str().and_then(|s| match s {
            "1" | "true" | "TRUE" => Some(true),
            "0" | "false" | "FALSE" => Some(false),
            _ => None,
        }))
}

pub(crate) fn first_non_empty_str<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        val.get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

fn unwrap_nested_data(raw: &Value) -> Value {
    let mut current = raw.clone();
    for _ in 0..4 {
        if let Some(s) = current.as_str() {
            if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                current = parsed;
                continue;
            }
            break;
        }
        if let Some(inner) = current.get("data") {
            let looks_like_leaf = current.get("msgs").is_some()
                || current.get("groupMsgs").is_some()
                || current.get("pageMsgs").is_some()
                || current.get("eeMsgs").is_some()
                || current.get("clearUnreads").is_some();
            if !looks_like_leaf && (inner.is_object() || inner.is_string() || inner.is_array()) {
                current = inner.clone();
                continue;
            }
        }
        break;
    }
    current
}

fn normalize_group_id(raw: &str) -> String {
    if raw.is_empty() || raw.starts_with(limits::GROUPID_PREFIX) {
        raw.to_string()
    } else {
        format!("{}{raw}", limits::GROUPID_PREFIX)
    }
}

pub fn is_placeholder_group_name(title: &str) -> bool {
    let trimmed = title.trim();
    trimmed.is_empty()
        || trimmed.starts_with("Nhóm Zalo #")
        || trimmed.starts_with("Group ")
}

fn is_generic_unnamed_group_title(title: &str) -> bool {
    let trimmed = title.trim();
    trimmed == "Nhóm không tên"
        || (trimmed.starts_with("Nhóm (") && trimmed.ends_with(" thành viên)"))
}

fn synthesize_group_name(members: &[GroupMember], my_uid: &str, member_count: usize) -> String {
    let mut names: Vec<&str> = Vec::new();
    for m in members {
        let dn = m.display_name.trim();
        if !dn.is_empty() && dn != m.user_id && m.user_id != my_uid {
            names.push(dn);
        }
    }
    if names.is_empty() {
        for m in members {
            let dn = m.display_name.trim();
            if !dn.is_empty() && dn != m.user_id {
                names.push(dn);
            }
        }
    }
    if !names.is_empty() {
        let joined = names.join(", ");
        if joined.chars().count() <= 50 {
            return joined;
        }
        let prefix: String = joined.chars().take(47).collect();
        let clean = prefix.trim_end_matches(|c: char| c.is_whitespace() || c == ',');
        return format!("{clean}...");
    }
    if member_count > 0 {
        format!("Nhóm ({member_count} thành viên)")
    } else {
        "Nhóm không tên".to_string()
    }
}

fn is_stub_conversation_candidate(c: &Conversation) -> bool {
    c.last_message_preview.is_empty()
        && c.last_message_sender.is_empty()
        && !c.is_cloud
        && c.unread_count == 0
        && !c.pinned
        && c.draft_text.is_empty()
        && c.last_message_time_ms > 0
}

pub fn normalize_pinned_conv_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "m1" {
        return None;
    }
    if trimmed.starts_with(limits::GROUPID_PREFIX) {
        Some(trimmed.to_string())
    } else if let Some(rest) = trimmed.strip_prefix('u') {
        if rest.is_empty() {
            None
        } else if rest.chars().all(|c| c.is_ascii_digit()) {
            Some(rest.to_string())
        } else {
            Some(trimmed.to_string())
        }
    } else {
        Some(trimmed.to_string())
    }
}

pub fn parse_archived_conv_ids(raw: &Value) -> Vec<String> {
    fn push_unique(out: &mut Vec<String>, id: String) {
        if !id.is_empty() && !out.contains(&id) {
            out.push(id);
        }
    }

    let data = raw.get("data").unwrap_or(raw);
    let mut out = Vec::new();
    if let Some(items) = data.get("items").and_then(|v| v.as_array()) {
        for item in items {
            if item.is_object() {
                let raw_id = json_id_str(&item["id"]);
                if raw_id.is_empty() {
                    continue;
                }
                let item_type = json_i64(&item["type"]).unwrap_or(0);
                if item_type == 1 {
                    push_unique(&mut out, normalize_group_id(&raw_id));
                } else {
                    push_unique(&mut out, raw_id);
                }
            } else {
                let raw_id = json_id_str(item);
                if let Some(norm) = normalize_pinned_conv_id(&raw_id) {
                    push_unique(&mut out, norm);
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(convs) = data.get("conversations").and_then(|v| v.as_array()) {
            for item in convs {
                let raw_id = json_id_str(item);
                if let Some(norm) = normalize_pinned_conv_id(&raw_id) {
                    push_unique(&mut out, norm);
                }
            }
        }
    }
    out
}

pub(crate) fn merge_reconciled_attachment(
    prev: Option<&Attachment>,
    incoming: &mut Option<Attachment>,
) {
    match (prev, incoming.as_mut()) {
        (Some(p), Some(inc)) => {
            if inc.local_path.is_none() {
                inc.local_path = p.local_path.clone();
            }
            if inc.width.is_none() {
                inc.width = p.width;
            }
            if inc.height.is_none() {
                inc.height = p.height;
            }
            if inc.duration_secs.is_none() {
                inc.duration_secs = p.duration_secs;
            }
            if inc.ocr_text.is_none() {
                inc.ocr_text = p.ocr_text.clone();
            }
            if inc.url.is_none() {
                inc.url = p.url.clone();
            }
            if inc.thumb_url.is_none() {
                inc.thumb_url = p.thumb_url.clone();
            }
            if inc.size_bytes == 0 {
                inc.size_bytes = p.size_bytes;
            }
            if inc.transfer_progress.is_none() {
                inc.transfer_progress = p.transfer_progress;
            }
            if inc.group_layout_id.is_none() {
                inc.group_layout_id = p.group_layout_id.clone();
            }
            if inc.id_in_group.is_none() {
                inc.id_in_group = p.id_in_group;
            }
            if inc.total_item_in_group.is_none() {
                inc.total_item_in_group = p.total_item_in_group;
            }
        }
        (Some(p), None) => {
            *incoming = Some(p.clone());
        }
        (None, _) => {}
    }
}

impl ZaloEngine {
    /// Activate an authenticated live Zalo session:
    /// - Rekeys SQLite field cipher using `session.dkey` if present
    /// - Installs API credentials & cookies
    /// - Persists `LoginSession` and `send2me_id`
    /// - Restores or initializes persistent Signal E2EE identity & keys
    /// - Ensures Cloud of Me conversation exists
    /// - Hydrates all state from SQLite
    pub fn activate_live_session(
        &mut self,
        session: LoginSession,
        send2me_id: Option<String>,
    ) -> Result<()> {
        if let Some(ref dkey) = session.dkey {
            if !dkey.trim().is_empty() {
                self.storage.rekey_cipher(dkey);
            }
        }

        if !session.is_demo {
            let _ = self.api.set_session_credentials(
                session.uid.clone(),
                session.zpw_sek.clone(),
                session.zpw_enk.clone(),
                Some(session.endpoints.clone()),
                Some(session.cookies.clone()),
            );
        }

        let resolved_s2m = send2me_id
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.api.send2me_id())
            .or_else(|| {
                self.storage
                    .get_meta("session_send2me_id")
                    .ok()
                    .flatten()
                    .filter(|s| !s.trim().is_empty())
            });
        self.session_meta.send2me_id = resolved_s2m.clone();
        self.api.set_send2me_id(resolved_s2m.clone());
        if let Some(ref s2m) = resolved_s2m {
            let _ = self.storage.set_meta("session_send2me_id", s2m);
        }

        self.storage.save_session(&session)?;
        self.restore_or_init_e2ee_identity(&session.uid)?;
        self.auth_expired = false;
        self.e2ee_bundle_submitted = false;
        self.session = Some(session);

        self.ensure_cloud_conversation()?;
        self.hydrate_from_storage()?;
        self.register_current_account();
        Ok(())
    }

    /// Return the active Cloud of Me conversation ID (`send2me_id` in live mode if available,
    /// existing `is_cloud` conversation ID, or `"cloud_of_me"`).
    pub fn cloud_conversation_id(&self) -> String {
        if let Some(c) = self.conversations.iter().find(|c| c.is_cloud) {
            return c.id.clone();
        }
        if let Some(ref s2m) = self.session_meta.send2me_id {
            if !s2m.trim().is_empty() {
                return s2m.clone();
            }
        }
        "cloud_of_me".to_string()
    }

    pub fn ensure_cloud_conversation(&mut self) -> Result<String> {
        let live_s2m = if self.is_demo_mode() {
            None
        } else {
            self.session_meta
                .send2me_id
                .clone()
                .filter(|s| !s.trim().is_empty() && s != "cloud_of_me")
                .or_else(|| {
                    let s = self
                        .api
                        .send2me_id()
                        .filter(|s| !s.trim().is_empty() && s != "cloud_of_me");
                    if let Some(ref v) = s {
                        self.session_meta.send2me_id = Some(v.clone());
                    }
                    s
                })
        };

        let existing_db = self.storage.list_conversations().unwrap_or_default();
        if let Some(ref real_id) = live_s2m {
            let stale_cloud = self
                .conversations
                .iter()
                .find(|c| c.is_cloud && c.id == "cloud_of_me")
                .cloned()
                .or_else(|| {
                    existing_db
                        .iter()
                        .find(|c| c.is_cloud && c.id == "cloud_of_me")
                        .cloned()
                });
            if let Some(stale) = stale_cloud {
                let mut migrated_msgs: Vec<Message> = Vec::new();
                let mut seen_ids: HashSet<String> = HashSet::new();
                let mut cursor_ts: Option<i64> = None;
                let mut cursor_id: Option<String> = None;
                loop {
                    let (page, _) = self.storage.get_messages_before(
                        "cloud_of_me",
                        cursor_ts,
                        cursor_id.as_deref(),
                        500,
                    )?;
                    if page.is_empty() {
                        break;
                    }
                    cursor_ts = page.first().map(|m| m.timestamp_ms);
                    cursor_id = page.first().map(|m| m.msg_id.clone());
                    let page_len = page.len();
                    for mut m in page {
                        if seen_ids.insert(m.msg_id.clone()) {
                            m.conv_id = real_id.clone();
                            migrated_msgs.push(m);
                        }
                    }
                    if page_len < 500 {
                        break;
                    }
                }
                if let Some(ram_msgs) = self.messages_by_conv.remove("cloud_of_me") {
                    for mut m in ram_msgs {
                        if seen_ids.insert(m.msg_id.clone()) {
                            m.conv_id = real_id.clone();
                            migrated_msgs.push(m);
                        }
                    }
                }
                migrated_msgs.sort_by_key(|m| m.timestamp_ms);

                let old_meta = self
                    .conv_meta
                    .remove("cloud_of_me")
                    .or_else(|| self.storage.get_conversation_meta("cloud_of_me").ok());
                let existing_real = self
                    .conversations
                    .iter()
                    .find(|c| c.id == *real_id)
                    .cloned()
                    .or_else(|| existing_db.iter().find(|c| c.id == *real_id).cloned());
                let target_conv = if let Some(mut cur) = existing_real {
                    cur.is_cloud = true;
                    if stale.last_message_time_ms > cur.last_message_time_ms {
                        cur.last_message_preview = stale.last_message_preview;
                        cur.last_message_sender = stale.last_message_sender;
                        cur.last_message_time_ms = stale.last_message_time_ms;
                    }
                    cur
                } else {
                    let mut moved = stale;
                    moved.id = real_id.clone();
                    moved.is_cloud = true;
                    moved
                };

                self.storage.delete_conversation("cloud_of_me")?;
                self.storage.upsert_conversation(&target_conv)?;
                if let Some(meta) = old_meta {
                    if !self.conv_meta.contains_key(real_id) {
                        let _ = self.storage.save_conversation_meta(real_id, &meta);
                        self.conv_meta.insert(real_id.clone(), meta);
                    }
                }
                if !migrated_msgs.is_empty() {
                    self.storage.upsert_messages_batch(&migrated_msgs)?;
                }

                self.conversations
                    .retain(|c| c.id != "cloud_of_me" && c.id != *real_id);
                self.conversations.push(target_conv);
                self.sort_conversations();

                if !migrated_msgs.is_empty() {
                    let entry = self.messages_by_conv.entry(real_id.clone()).or_default();
                    for m in migrated_msgs {
                        if let Some(slot) = entry.iter_mut().find(|e| e.msg_id == m.msg_id) {
                            *slot = m;
                        } else {
                            entry.push(m);
                        }
                    }
                    entry.sort_by_key(|m| m.timestamp_ms);
                }
                if self.active_conv_id.as_deref() == Some("cloud_of_me") {
                    self.active_conv_id = Some(real_id.clone());
                }
                return Ok(real_id.clone());
            }
        }

        if let Some(existing) = self.conversations.iter().find(|c| c.is_cloud) {
            return Ok(existing.id.clone());
        }

        let target_id = live_s2m.unwrap_or_else(|| "cloud_of_me".to_string());

        if let Some(mut found) = existing_db
            .into_iter()
            .find(|c| c.is_cloud || c.id == target_id)
        {
            if !found.is_cloud {
                found.is_cloud = true;
                self.storage.upsert_conversation(&found)?;
            }
            if !self.conversations.iter().any(|c| c.id == found.id) {
                self.conversations.push(found.clone());
                self.sort_conversations();
            }
            return Ok(found.id);
        }

        let cloud_conv = Conversation {
            id: target_id.clone(),
            title: "Cloud của tôi".into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: true,
            is_online: true,
            pinned: true,
            muted: false,
            archived: false,
            e2ee_enabled: false,
            unread_count: 0,
            label_id: None,
            last_message_preview: "Lưu trữ tin nhắn, tệp và ghi chú cá nhân".into(),
            last_message_sender: "Bạn".into(),
            last_message_time_ms: 0,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        };
        self.storage.upsert_conversation(&cloud_conv)?;
        self.conversations.push(cloud_conv);
        self.sort_conversations();
        Ok(target_id)
    }

    pub(crate) fn self_heal_stub_conversation_timestamps(&mut self) {
        for c in &mut self.conversations {
            let is_empty_cloud_default = c.is_cloud
                && c.last_message_preview == "Lưu trữ tin nhắn, tệp và ghi chú cá nhân"
                && c.last_message_time_ms > 0;
            if (is_stub_conversation_candidate(c) || is_empty_cloud_default)
                && self
                    .storage
                    .get_messages(&c.id, 1, None)
                    .is_ok_and(|(msgs, _)| msgs.is_empty())
            {
                c.last_message_time_ms = 0;
                let _ = self.storage.upsert_conversation(c);
            }
        }
    }

    pub fn compute_stale_group_ver_batches(
        &self,
        server_grid_ver_map: &HashMap<String, i64>,
        batch_size: usize,
    ) -> Vec<HashMap<String, i64>> {
        let local_by_id: HashMap<&str, &Group> = self
            .groups
            .iter()
            .map(|g| (g.group_id.as_str(), g))
            .collect();
        let mut stale_ids: Vec<String> = server_grid_ver_map
            .iter()
            .filter_map(|(raw_gid, &server_ver)| {
                let full_id = normalize_group_id(raw_gid);
                let is_stale = match local_by_id.get(full_id.as_str()) {
                    None => true,
                    Some(local_g) => {
                        is_placeholder_group_name(&local_g.name) || local_g.version != server_ver
                    }
                };
                if is_stale {
                    Some(raw_gid.clone())
                } else {
                    None
                }
            })
            .collect();
        stale_ids.sort();
        let cap = batch_size.clamp(1, 100);
        stale_ids
            .chunks(cap)
            .map(|chunk| chunk.iter().map(|gid| (gid.clone(), 0i64)).collect())
            .collect()
    }

    pub fn ingest_group_members_profiles(&mut self, group_id: &str, raw: &Value) -> Result<usize> {
        let full_id = normalize_group_id(group_id);
        let parsed_data: Value;
        let raw_data = raw.get("data").unwrap_or(raw);
        let data = if let Some(s) = raw_data.as_str() {
            parsed_data = serde_json::from_str::<Value>(s).unwrap_or(Value::Null);
            &parsed_data
        } else {
            raw_data
        };
        let Some(profiles_val) = data.get("profiles").or_else(|| raw.get("profiles")) else {
            return Ok(0);
        };

        let mut profile_entries: Vec<(String, String, String)> = Vec::new();
        let extract_profile = |key_hint: Option<&str>, item: &Value| -> Option<(String, String, String)> {
            let uid = [
                json_id_str(&item["id"]),
                json_id_str(&item["uid"]),
                json_id_str(&item["userId"]),
                key_hint.unwrap_or_default().to_string(),
            ]
            .into_iter()
            .find(|s| !s.is_empty())?;
            let name = first_non_empty_str(item, &["dName", "displayName", "zaloName"])
                .unwrap_or_default()
                .to_string();
            let avatar = first_non_empty_str(item, &["avatar", "avt"])
                .unwrap_or_default()
                .to_string();
            Some((uid, name, avatar))
        };

        if let Some(obj) = profiles_val.as_object() {
            for (k, v) in obj {
                if v.is_object() {
                    if let Some(entry) = extract_profile(Some(k.as_str()), v) {
                        profile_entries.push(entry);
                    }
                }
            }
        } else if let Some(arr) = profiles_val.as_array() {
            for v in arr {
                if v.is_object() {
                    if let Some(entry) = extract_profile(None, v) {
                        profile_entries.push(entry);
                    }
                }
            }
        }

        if profile_entries.is_empty() {
            return Ok(0);
        }

        let mut group = match self
            .groups
            .iter()
            .find(|g| g.group_id == full_id)
            .cloned()
            .or_else(|| {
                self.storage
                    .list_groups()
                    .ok()
                    .and_then(|gs| gs.into_iter().find(|g| g.group_id == full_id))
            }) {
            Some(g) => g,
            None => return Ok(0),
        };

        let mut updated = 0usize;
        for (uid, name, avatar) in profile_entries {
            if let Some(mem) = group.members.iter_mut().find(|m| m.user_id == uid) {
                let mut changed = false;
                if !name.is_empty() && mem.display_name != name {
                    mem.display_name = name;
                    changed = true;
                }
                if !avatar.is_empty() && mem.avatar_url != avatar {
                    mem.avatar_url = avatar;
                    changed = true;
                }
                if changed {
                    updated += 1;
                }
            } else {
                group.members.push(GroupMember {
                    is_creator: uid == group.creator_id,
                    is_admin: uid == group.creator_id,
                    is_online: self
                        .friends
                        .iter()
                        .find(|f| f.user_id == uid)
                        .is_some_and(|f| f.is_online),
                    display_name: if name.is_empty() { uid.clone() } else { name },
                    avatar_url: avatar,
                    user_id: uid,
                });
                updated += 1;
            }
        }
        if group.members.len() > group.member_count {
            group.member_count = group.members.len();
        }
        if updated > 0 {
            if is_placeholder_group_name(&group.name)
                || is_generic_unnamed_group_title(&group.name)
            {
                let my_uid = self.current_uid();
                let synth = synthesize_group_name(&group.members, &my_uid, group.member_count);
                if synth != group.name && !is_generic_unnamed_group_title(&synth) {
                    group.name = synth.clone();
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == full_id) {
                        c.title = synth;
                        let _ = self.storage.upsert_conversation(c);
                    }
                }
            }
            self.storage.upsert_group(&group)?;
            if let Some(slot) = self.groups.iter_mut().find(|g| g.group_id == full_id) {
                *slot = group;
            } else {
                self.groups.push(group);
            }
            self.sort_contacts_and_groups();
            self.sort_conversations();
        }
        Ok(updated)
    }

    pub fn ingest_blocked_list(&mut self, raw: &Value) -> Result<usize> {
        let data = raw.get("data").unwrap_or(raw);
        let items = data
            .get("users")
            .or_else(|| data.get("blockedList"))
            .or_else(|| data.get("list"))
            .or_else(|| data.get("items"))
            .and_then(|v| v.as_array())
            .or_else(|| data.as_array());
        let Some(arr) = items else {
            return Ok(0);
        };

        let mut count = 0usize;
        for item in arr {
            let uid = if item.is_object() {
                [
                    json_id_str(&item["userId"]),
                    json_id_str(&item["uid"]),
                    json_id_str(&item["id"]),
                ]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default()
            } else {
                json_id_str(item)
            };
            if uid.is_empty() {
                continue;
            }

            if item.is_object() {
                let name = first_non_empty_str(item, &["displayName", "zaloName", "dName"])
                    .map(str::to_string);
                let avatar = first_non_empty_str(item, &["avatar", "avt"]).map(str::to_string);
                if let Some(mut existing) = self.storage.get_friend(&uid)? {
                    existing.is_blocked = true;
                    if existing.display_name.is_empty() {
                        if let Some(n) = name {
                            existing.display_name = n;
                        }
                    }
                    if existing.avatar_url.is_empty() {
                        if let Some(a) = avatar {
                            existing.avatar_url = a;
                        }
                    }
                    self.storage.upsert_friend(&existing)?;
                } else if name.is_some() || avatar.is_some() {
                    let f = Friend {
                        user_id: uid.clone(),
                        display_name: name.unwrap_or_else(|| uid.clone()),
                        alias: None,
                        phone: String::new(),
                        avatar_url: avatar.unwrap_or_default(),
                        status_text: String::new(),
                        is_online: false,
                        last_online_ms: 0,
                        is_close_friend: false,
                        is_blocked: true,
                    };
                    self.storage.upsert_friend(&f)?;
                } else {
                    self.storage.set_friend_blocked(&uid, true)?;
                }
            } else {
                self.storage.set_friend_blocked(&uid, true)?;
            }
            count += 1;
        }

        if count > 0 {
            self.friends = self.storage.list_friends()?;
            self.blocked_friends = self.storage.list_blocked_friends()?;
            self.sort_contacts_and_groups();
        }
        Ok(count)
    }

    pub fn ingest_live_sync_data(
        &mut self,
        friends_json: Option<&Value>,
        groups_json: Option<&Value>,
    ) -> Result<(usize, usize)> {
        let now = Utc::now().timestamp_millis();
        let mut f_count = 0usize;
        let mut g_count = 0usize;

        let mut existing_convs: HashMap<String, Conversation> = self
            .storage
            .list_conversations()
            .unwrap_or_default()
            .into_iter()
            .map(|c| (c.id.clone(), c))
            .collect();
        let existing_friends: HashMap<String, Friend> = self
            .storage
            .list_friends()
            .unwrap_or_default()
            .into_iter()
            .map(|f| (f.user_id.clone(), f))
            .collect();
        let existing_groups: HashMap<String, Group> = self
            .storage
            .list_groups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| (g.group_id.clone(), g))
            .collect();

        let my_uid_opt = self
            .session
            .as_ref()
            .map(|s| s.uid.clone())
            .filter(|u| !u.is_empty());
        let send2me_opt = self
            .session_meta
            .send2me_id
            .clone()
            .filter(|s| !s.trim().is_empty());

        if let Some(arr) = friends_json
            .and_then(|v| v.get("data"))
            .and_then(|d| d.as_array())
        {
            for item in arr {
                let uid = [json_id_str(&item["userId"]), json_id_str(&item["uid"])]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                if uid.is_empty() {
                    continue;
                }
                let is_self = my_uid_opt.as_deref() == Some(uid.as_str())
                    || send2me_opt.as_deref() == Some(uid.as_str());
                if is_self
                    || json_bool(&item["isFr"]) == Some(false)
                    || json_bool(&item["isValid"]) == Some(false)
                {
                    let _ = self.storage.delete_friend(&uid);
                    self.friend_meta.remove(&uid);
                    if let Some(conv) = existing_convs.get(&uid) {
                        let prunable_stub = !conv.is_cloud
                            && !conv.pinned
                            && conv.last_message_preview.is_empty()
                            && self
                                .storage
                                .get_messages(&uid, 1, None)
                                .is_ok_and(|(msgs, _)| msgs.is_empty());
                        if prunable_stub {
                            let _ = self.storage.delete_conversation(&uid);
                            existing_convs.remove(&uid);
                        }
                    }
                    continue;
                }
                let prev_f = existing_friends.get(&uid);
                let name = first_non_empty_str(item, &["displayName", "zaloName"])
                    .map(str::to_string)
                    .or_else(|| prev_f.map(|p| p.display_name.clone()))
                    .unwrap_or_else(|| "Zalo Friend".into());
                let avatar_url = first_non_empty_str(item, &["avatar", "avt"])
                    .map(str::to_string)
                    .or_else(|| prev_f.map(|p| p.avatar_url.clone()))
                    .unwrap_or_default();
                let phone = first_non_empty_str(item, &["phoneNumber"])
                    .map(str::to_string)
                    .or_else(|| prev_f.map(|p| p.phone.clone()))
                    .unwrap_or_default();
                let is_online = json_bool(&item["isOnline"])
                    .unwrap_or_else(|| prev_f.map(|p| p.is_online).unwrap_or(false));
                let last_online_ms = json_i64(&item["lastActionTime"])
                    .or_else(|| prev_f.map(|p| p.last_online_ms))
                    .unwrap_or(now);
                let is_oa = !uid.starts_with(limits::GROUPID_PREFIX)
                    && (json_i64(&item["type"]).unwrap_or(0) >= 1
                        || item.get("oaInfo").is_some_and(|v| v.is_object())
                        || json_bool(&item["isOA"]) == Some(true));
                let is_blocked = json_bool(&item["isBlocked"])
                    .unwrap_or_else(|| prev_f.map(|p| p.is_blocked).unwrap_or(false));

                let f = Friend {
                    user_id: uid.clone(),
                    display_name: name,
                    alias: prev_f.and_then(|p| p.alias.clone()),
                    phone,
                    avatar_url: avatar_url.clone(),
                    status_text: item["status"]
                        .as_str()
                        .map(|s| s.to_string())
                        .or_else(|| prev_f.map(|p| p.status_text.clone()))
                        .unwrap_or_default(),
                    is_online,
                    last_online_ms,
                    is_close_friend: prev_f.map(|p| p.is_close_friend).unwrap_or(false),
                    is_blocked,
                };
                self.storage.upsert_friend(&f)?;
                let _ = self.set_friend_is_oa(&uid, is_oa);

                let merged_conv = if let Some(mut existing) = existing_convs.remove(&uid) {
                    existing.title = f.effective_name().to_string();
                    if !f.avatar_url.is_empty() {
                        existing.avatar_url = f.avatar_url.clone();
                    }
                    existing.is_online = f.is_online;
                    if is_stub_conversation_candidate(&existing)
                        && self
                            .storage
                            .get_messages(&existing.id, 1, None)
                            .is_ok_and(|(msgs, _)| msgs.is_empty())
                    {
                        existing.last_message_time_ms = 0;
                    }
                    existing
                } else {
                    Conversation {
                        id: uid.clone(),
                        title: f.effective_name().to_string(),
                        avatar_url: f.avatar_url.clone(),
                        is_group: false,
                        is_cloud: false,
                        is_online: f.is_online,
                        pinned: false,
                        muted: false,
                        archived: false,
                        e2ee_enabled: self.settings.e2ee_default_new_chats,
                        unread_count: 0,
                        label_id: None,
                        last_message_preview: String::new(),
                        last_message_sender: String::new(),
                        last_message_time_ms: 0,
                        pinned_msg_id: None,
                        typing_users: vec![],
                        draft_text: String::new(),
                        auto_delete_ttl_secs: 0,
                    }
                };
                self.storage.upsert_conversation(&merged_conv)?;
                existing_convs.insert(uid, merged_conv);
                f_count += 1;
            }

            for self_id in my_uid_opt.iter().chain(send2me_opt.iter()) {
                if existing_friends.contains_key(self_id) {
                    let _ = self.storage.delete_friend(self_id);
                    self.friend_meta.remove(self_id);
                    if let Some(conv) = existing_convs.get(self_id) {
                        let prunable_stub = !conv.is_cloud
                            && !conv.pinned
                            && conv.last_message_preview.is_empty()
                            && self
                                .storage
                                .get_messages(self_id, 1, None)
                                .is_ok_and(|(msgs, _)| msgs.is_empty());
                        if prunable_stub {
                            let _ = self.storage.delete_conversation(self_id);
                            existing_convs.remove(self_id);
                        }
                    }
                }
            }
        }

        if let Some(map) = groups_json
            .and_then(|v| v.get("data"))
            .and_then(|d| d.get("gridVerMap"))
            .and_then(|m| m.as_object())
        {
            if !map.is_empty() {
                let server_group_ids: HashSet<String> =
                    map.keys().map(|gid| normalize_group_id(gid)).collect();
                for local_gid in existing_groups.keys() {
                    if !server_group_ids.contains(local_gid) {
                        let _ = self.storage.delete_group(local_gid);
                        if existing_convs.contains_key(local_gid)
                            && self
                                .storage
                                .get_messages(local_gid, 1, None)
                                .is_ok_and(|(msgs, _)| msgs.is_empty())
                        {
                            let _ = self.storage.delete_conversation(local_gid);
                            existing_convs.remove(local_gid);
                        }
                    }
                }
                let stale_group_convs: Vec<String> = existing_convs
                    .values()
                    .filter(|c| c.is_group && !server_group_ids.contains(&c.id))
                    .map(|c| c.id.clone())
                    .collect();
                for stale_cid in stale_group_convs {
                    if self
                        .storage
                        .get_messages(&stale_cid, 1, None)
                        .is_ok_and(|(msgs, _)| msgs.is_empty())
                    {
                        let _ = self.storage.delete_conversation(&stale_cid);
                        existing_convs.remove(&stale_cid);
                    }
                }
            }

            for (gid, _ver) in map {
                let full_id = normalize_group_id(gid);
                let g = if let Some(mut existing_g) = existing_groups.get(&full_id).cloned() {
                    if is_placeholder_group_name(&existing_g.name) {
                        existing_g.version = 0;
                    }
                    existing_g
                } else {
                    Group {
                        group_id: full_id.clone(),
                        name: format!("Nhóm Zalo #{gid}"),
                        avatar_url: String::new(),
                        description: String::new(),
                        creator_id: String::new(),
                        member_count: 0,
                        members: vec![],
                        invite_link: None,
                        is_e2ee: false,
                        version: 0,
                        visibility: 0,
                    }
                };
                self.storage.upsert_group(&g)?;

                let merged_conv = if let Some(mut existing) = existing_convs.remove(&full_id) {
                    if is_placeholder_group_name(&existing.title) && !is_placeholder_group_name(&g.name) {
                        existing.title = g.name.clone();
                    }
                    if existing.avatar_url.is_empty() && !g.avatar_url.is_empty() {
                        existing.avatar_url = g.avatar_url.clone();
                    }
                    existing.is_group = true;
                    if is_stub_conversation_candidate(&existing)
                        && self
                            .storage
                            .get_messages(&existing.id, 1, None)
                            .is_ok_and(|(msgs, _)| msgs.is_empty())
                    {
                        existing.last_message_time_ms = 0;
                    }
                    existing
                } else {
                    Conversation {
                        id: full_id.clone(),
                        title: g.name.clone(),
                        avatar_url: g.avatar_url.clone(),
                        is_group: true,
                        is_cloud: false,
                        is_online: true,
                        pinned: false,
                        muted: false,
                        archived: false,
                        e2ee_enabled: g.is_e2ee || self.settings.e2ee_default_new_chats,
                        unread_count: 0,
                        label_id: None,
                        last_message_preview: String::new(),
                        last_message_sender: String::new(),
                        last_message_time_ms: 0,
                        pinned_msg_id: None,
                        typing_users: vec![],
                        draft_text: String::new(),
                        auto_delete_ttl_secs: 0,
                    }
                };
                self.storage.upsert_conversation(&merged_conv)?;
                existing_convs.insert(full_id, merged_conv);
                g_count += 1;
            }
        }

        if self.session.is_some() {
            let _ = self.ensure_cloud_conversation();
        }
        self.hydrate_from_storage()?;
        Ok((f_count, g_count))
    }

    pub fn ingest_group_details(&mut self, raw: &Value) -> Result<usize> {
        let data = raw.get("data").unwrap_or(raw);
        let map_opt = data
            .get("gridInfoMap")
            .or_else(|| raw.get("gridInfoMap"))
            .and_then(|m| m.as_object());
        let removed_opt = data
            .get("removedsGroup")
            .or_else(|| raw.get("removedsGroup"))
            .and_then(|v| v.as_array());
        if map_opt.is_none() && removed_opt.is_none() {
            return Ok(0);
        }

        let mut existing_convs: HashMap<String, Conversation> = self
            .storage
            .list_conversations()
            .unwrap_or_default()
            .into_iter()
            .map(|c| (c.id.clone(), c))
            .collect();
        let existing_groups: HashMap<String, Group> = self
            .storage
            .list_groups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| (g.group_id.clone(), g))
            .collect();
        let friends_by_id: HashMap<String, Friend> = self
            .friends
            .iter()
            .map(|f| (f.user_id.clone(), f.clone()))
            .collect();
        let my_uid = self.current_uid();

        let mut updated = 0usize;
        let mut removed_any = false;

        if let Some(removed_arr) = removed_opt {
            for item in removed_arr {
                let raw_gid = json_id_str(item);
                if raw_gid.is_empty() {
                    continue;
                }
                let full_id = normalize_group_id(&raw_gid);
                let _ = self.storage.delete_group(&full_id);
                if raw_gid != full_id {
                    let _ = self.storage.delete_group(&raw_gid);
                }
                if self
                    .storage
                    .get_messages(&full_id, 1, None)
                    .is_ok_and(|(msgs, _)| msgs.is_empty())
                {
                    let _ = self.storage.delete_conversation(&full_id);
                    existing_convs.remove(&full_id);
                    self.conv_meta.remove(&full_id);
                    self.messages_by_conv.remove(&full_id);
                    if self.active_conv_id.as_deref() == Some(full_id.as_str()) {
                        self.active_conv_id = None;
                    }
                }
                removed_any = true;
            }
        }

        for (raw_gid, info) in map_opt.into_iter().flatten() {
            if !info.is_object() {
                continue;
            }
            let full_id = normalize_group_id(raw_gid);
            let prev_g = existing_groups.get(&full_id);

            let avatar_url = first_non_empty_str(info, &["fullAvt", "avt", "avatar"])
                .map(str::to_string)
                .or_else(|| prev_g.map(|g| g.avatar_url.clone()))
                .unwrap_or_default();
            let description = first_non_empty_str(info, &["desc", "gdesc"])
                .map(str::to_string)
                .or_else(|| prev_g.map(|g| g.description.clone()))
                .unwrap_or_default();
            let creator_id = {
                let c = json_id_str(&info["creatorId"]);
                if !c.is_empty() {
                    c
                } else {
                    prev_g.map(|g| g.creator_id.clone()).unwrap_or_default()
                }
            };

            let mut admin_ids: HashSet<String> = HashSet::new();
            if let Some(arr) = info.get("adminIds").and_then(|v| v.as_array()) {
                for a in arr {
                    let s = json_id_str(a);
                    if !s.is_empty() {
                        admin_ids.insert(s);
                    }
                }
            }
            if !creator_id.is_empty() {
                admin_ids.insert(creator_id.clone());
            }

            let mut members: Vec<GroupMember> = Vec::new();
            let mut seen_mems: HashSet<String> = HashSet::new();

            if let Some(arr) = info.get("currentMems").and_then(|v| v.as_array()) {
                for m in arr {
                    let uid = [
                        json_id_str(&m["id"]),
                        json_id_str(&m["uid"]),
                        json_id_str(&m["userId"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    if uid.is_empty() || !seen_mems.insert(uid.clone()) {
                        continue;
                    }
                    let friend = friends_by_id.get(&uid);
                    let dname = first_non_empty_str(m, &["dName", "displayName", "zaloName"])
                        .map(str::to_string)
                        .or_else(|| friend.map(|f| f.effective_name().to_string()))
                        .unwrap_or_else(|| uid.clone());
                    let ava = first_non_empty_str(m, &["avatar", "avt"])
                        .map(str::to_string)
                        .or_else(|| friend.map(|f| f.avatar_url.clone()))
                        .unwrap_or_default();
                    members.push(GroupMember {
                        is_creator: uid == creator_id,
                        is_admin: uid == creator_id || admin_ids.contains(&uid),
                        is_online: friend.map(|f| f.is_online).unwrap_or(false),
                        user_id: uid,
                        display_name: dname,
                        avatar_url: ava,
                    });
                }
            }

            let extra_id_sources = [
                info.get("memVerList").and_then(|v| v.as_array()),
                info.get("memberIds").and_then(|v| v.as_array()),
            ];
            for source in extra_id_sources.into_iter().flatten() {
                for entry in source {
                    let raw_entry = json_id_str(entry);
                    let uid = match raw_entry.rsplit_once('_') {
                        Some((prefix, ver))
                            if !prefix.is_empty() && ver.chars().all(|c| c.is_ascii_digit()) =>
                        {
                            prefix.to_string()
                        }
                        _ => raw_entry,
                    };
                    if uid.is_empty() || !seen_mems.insert(uid.clone()) {
                        continue;
                    }
                    let friend = friends_by_id.get(&uid);
                    let dname = friend
                        .map(|f| f.effective_name().to_string())
                        .unwrap_or_else(|| {
                            if Some(uid.as_str()) == self.session.as_ref().map(|s| s.uid.as_str()) {
                                self.session
                                    .as_ref()
                                    .map(|s| s.profile.display_name.clone())
                                    .unwrap_or_else(|| uid.clone())
                            } else {
                                uid.clone()
                            }
                        });
                    members.push(GroupMember {
                        is_creator: uid == creator_id,
                        is_admin: uid == creator_id || admin_ids.contains(&uid),
                        is_online: friend.map(|f| f.is_online).unwrap_or(false),
                        user_id: uid,
                        display_name: dname,
                        avatar_url: friend.map(|f| f.avatar_url.clone()).unwrap_or_default(),
                    });
                }
            }

            if members.is_empty() {
                if let Some(pg) = prev_g {
                    members = pg.members.clone();
                }
            }

            let member_count = json_i64(&info["totalMember"])
                .or_else(|| json_i64(&info["memberCount"]))
                .map(|n| n.max(0) as usize)
                .filter(|&n| n > 0)
                .unwrap_or_else(|| members.len());

            let name = first_non_empty_str(info, &["name", "gname"])
                .map(str::to_string)
                .or_else(|| {
                    prev_g
                        .map(|g| g.name.as_str())
                        .filter(|n| {
                            !is_placeholder_group_name(n) && !is_generic_unnamed_group_title(n)
                        })
                        .map(str::to_string)
                })
                .unwrap_or_else(|| synthesize_group_name(&members, &my_uid, member_count));

            let invite_link = first_non_empty_str(info, &["link", "inviteLink"])
                .map(str::to_string)
                .or_else(|| prev_g.and_then(|g| g.invite_link.clone()));

            let is_e2ee = json_bool(&info["e2ee"])
                .or_else(|| json_bool(&info["isE2ee"]))
                .or_else(|| info.get("setting").and_then(|s| json_bool(&s["e2ee"])))
                .unwrap_or_else(|| prev_g.map(|g| g.is_e2ee).unwrap_or(false));

            let version = json_i64(&info["version"])
                .unwrap_or_else(|| prev_g.map(|g| g.version).unwrap_or(0));

            let visibility = json_i64(&info["visibility"])
                .map(|v| v as i32)
                .unwrap_or_else(|| prev_g.map(|g| g.visibility).unwrap_or(0));

            let g = Group {
                group_id: full_id.clone(),
                name: name.clone(),
                avatar_url: avatar_url.clone(),
                description,
                creator_id,
                member_count,
                members,
                invite_link,
                is_e2ee,
                version,
                visibility,
            };
            self.storage.upsert_group(&g)?;

            let merged_conv = if let Some(mut existing) = existing_convs.remove(&full_id) {
                existing.title = g.name.clone();
                if !g.avatar_url.is_empty() {
                    existing.avatar_url = g.avatar_url.clone();
                }
                existing.is_group = true;
                if g.is_e2ee {
                    existing.e2ee_enabled = true;
                }
                existing
            } else {
                Conversation {
                    id: full_id.clone(),
                    title: g.name.clone(),
                    avatar_url: g.avatar_url.clone(),
                    is_group: true,
                    is_cloud: false,
                    is_online: true,
                    pinned: false,
                    muted: false,
                    archived: false,
                    e2ee_enabled: g.is_e2ee || self.settings.e2ee_default_new_chats,
                    unread_count: 0,
                    label_id: None,
                    last_message_preview: String::new(),
                    last_message_sender: String::new(),
                    last_message_time_ms: 0,
                    pinned_msg_id: None,
                    typing_users: vec![],
                    draft_text: String::new(),
                    auto_delete_ttl_secs: 0,
                }
            };
            self.storage.upsert_conversation(&merged_conv)?;
            existing_convs.insert(full_id, merged_conv);
            updated += 1;
        }

        if updated > 0 || removed_any {
            self.groups = self.storage.list_groups()?;
            self.conversations = self.storage.list_conversations()?;
            self.self_heal_stub_conversation_timestamps();
            self.sort_conversations();
            self.sort_contacts_and_groups();
            self.refresh_perf_metrics();
        }
        Ok(updated)
    }

    fn ensure_conversation_for_sync(
        &mut self,
        conv_id: &str,
        is_group: bool,
        fallback_title: &str,
    ) -> Result<()> {
        if self.conversations.iter().any(|c| c.id == conv_id) {
            return Ok(());
        }
        let is_cloud = conv_id == self.cloud_conversation_id();
        let (title, avatar_url, is_online, e2ee_enabled) = if is_cloud {
            ("Cloud của tôi".to_string(), String::new(), true, false)
        } else if is_group {
            if let Some(g) = self.groups.iter().find(|g| g.group_id == conv_id) {
                (
                    g.name.clone(),
                    g.avatar_url.clone(),
                    true,
                    g.is_e2ee || self.settings.e2ee_default_new_chats,
                )
            } else {
                let t = if fallback_title.trim().is_empty() {
                    format!("Nhóm Zalo #{}", conv_id.trim_start_matches(limits::GROUPID_PREFIX))
                } else {
                    fallback_title.to_string()
                };
                (t, String::new(), true, self.settings.e2ee_default_new_chats)
            }
        } else if let Some(f) = self.friends.iter().find(|f| f.user_id == conv_id) {
            (
                f.effective_name().to_string(),
                f.avatar_url.clone(),
                f.is_online,
                self.settings.e2ee_default_new_chats,
            )
        } else {
            let t = if fallback_title.trim().is_empty() {
                conv_id.to_string()
            } else {
                fallback_title.to_string()
            };
            (t, String::new(), false, self.settings.e2ee_default_new_chats)
        };

        let conv = Conversation {
            id: conv_id.to_string(),
            title,
            avatar_url,
            is_group,
            is_cloud,
            is_online,
            pinned: is_cloud,
            muted: false,
            archived: false,
            e2ee_enabled,
            unread_count: 0,
            label_id: None,
            last_message_preview: String::new(),
            last_message_sender: String::new(),
            last_message_time_ms: 0,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        };
        self.storage.upsert_conversation(&conv)?;
        self.conversations.push(conv);
        Ok(())
    }

    pub fn ingest_preload_last_msgs(&mut self, raw: &Value) -> Result<usize> {
        let data = unwrap_nested_data(raw);
        if !data.is_object() {
            return Ok(0);
        }

        let my_uid = self.current_uid();
        let send2me_id = self.session_meta.send2me_id.clone();
        let mut count = 0usize;

        let mut ingest_list = |this: &mut Self, items: &[Value], force_group: Option<bool>, is_e2ee: bool| -> Result<()> {
            for item in items {
                let msg_id = [
                    json_id_str(&item["msgId"]),
                    json_id_str(&item["globalMsgId"]),
                    json_id_str(&item["id"]),
                ]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default();
                if msg_id.is_empty() {
                    continue;
                }

                let is_group = force_group.unwrap_or_else(|| {
                    json_bool(&item["isGroup"]).unwrap_or(false)
                        || !json_id_str(&item["grid"]).is_empty()
                        || !json_id_str(&item["groupId"]).is_empty()
                });
                let raw_from = [json_id_str(&item["uidFrom"]), json_id_str(&item["fromUid"])]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                let raw_to = [
                    json_id_str(&item["idTo"]),
                    json_id_str(&item["grid"]),
                    json_id_str(&item["groupId"]),
                    json_id_str(&item["toUid"]),
                ]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default();

                let from_is_self = raw_from == "0" || raw_from == my_uid;
                let from_uid = if raw_from.is_empty() || raw_from == "0" {
                    my_uid.clone()
                } else {
                    raw_from
                };

                let (conv_id, is_outgoing) = if is_group {
                    let target = if raw_to.is_empty() { &from_uid } else { &raw_to };
                    (normalize_group_id(target), from_is_self)
                } else {
                    let to_is_self = raw_to.is_empty()
                        || raw_to == "0"
                        || raw_to == my_uid
                        || send2me_id.as_deref() == Some(raw_to.as_str());
                    if from_is_self && to_is_self {
                        (this.ensure_cloud_conversation()?, true)
                    } else if from_is_self {
                        (raw_to, true)
                    } else {
                        (from_uid.clone(), false)
                    }
                };
                if conv_id.is_empty() {
                    continue;
                }

                let sender_name = if is_outgoing {
                    "Bạn".to_string()
                } else {
                    first_non_empty_str(item, &["dName", "senderName", "oaName"])
                        .map(str::to_string)
                        .unwrap_or_else(|| this.display_name_for_uid(&from_uid))
                };
                let ts = json_i64(&item["ts"])
                    .or_else(|| json_i64(&item["sendDttm"]))
                    .or_else(|| json_i64(&item["actionTime"]))
                    .unwrap_or(0);
                let mtype = item
                    .get("msgType")
                    .map(msg_type::from_json_value)
                    .unwrap_or(msg_type::TEXT);
                let raw_content = item
                    .get("content")
                    .or_else(|| item.get("message"))
                    .or_else(|| item.get("title"));
                let (content, attachment, poll, sticker_id) =
                    zalo_net::socket::parse_structured_content(
                        mtype,
                        raw_content,
                        &conv_id,
                        &msg_id,
                        &from_uid,
                        &sender_name,
                        ts,
                    );
                let quote = zalo_net::socket::parse_quote(item);
                let mentions = zalo_net::socket::parse_mentions(item);
                let cli_msg_id = {
                    let c = json_id_str(&item["cliMsgId"]);
                    if !c.is_empty() { c } else { msg_id.clone() }
                };
                let e2ee_status = json_i64(&item["e2eeStatus"])
                    .map(|n| n as i32)
                    .unwrap_or(if is_e2ee { msg_type::E2EE } else { 0 });

                let msg = Message {
                    msg_id: msg_id.clone(),
                    cli_msg_id,
                    conv_id: conv_id.clone(),
                    from_uid,
                    sender_name: sender_name.clone(),
                    msg_type: mtype,
                    content,
                    timestamp_ms: ts,
                    status: msg_type::STATUS_DELIVERED,
                    is_outgoing,
                    is_recalled: mtype == msg_type::UNDO,
                    is_starred: false,
                    is_pinned: false,
                    e2ee_status,
                    quote,
                    mentions,
                    reactions: vec![],
                    attachment,
                    poll,
                    sticker_id,
                    ttl_secs: json_i64(&item["ttl"]).unwrap_or(0),
                };

                this.ensure_conversation_for_sync(&conv_id, is_group, &sender_name)?;
                this.storage.upsert_message(&msg)?;

                let preview = Self::message_preview_text(&msg);
                let list = this.messages_by_conv.entry(conv_id.clone()).or_default();
                if let Some(slot) = list.iter_mut().find(|m| m.msg_id == msg.msg_id) {
                    *slot = msg;
                } else {
                    list.push(msg);
                    list.sort_by_key(|m| m.timestamp_ms);
                }

                if let Some(c) = this.conversations.iter_mut().find(|c| c.id == conv_id) {
                    let should_update = (ts > 0 && ts >= c.last_message_time_ms)
                        || (c.last_message_preview.is_empty() && !preview.is_empty());
                    if should_update {
                        c.last_message_preview = preview;
                        c.last_message_sender = sender_name;
                        if ts > 0 {
                            c.last_message_time_ms = ts;
                        }
                        if is_e2ee {
                            c.e2ee_enabled = true;
                        }
                        this.storage.upsert_conversation(c)?;
                    }
                }
                count += 1;
            }
            Ok(())
        };

        if let Some(arr) = data.get("msgs").and_then(|v| v.as_array()) {
            ingest_list(self, arr, Some(false), false)?;
        }
        if let Some(arr) = data.get("groupMsgs").and_then(|v| v.as_array()) {
            ingest_list(self, arr, Some(true), false)?;
        }
        if let Some(arr) = data.get("pageMsgs").and_then(|v| v.as_array()) {
            ingest_list(self, arr, Some(false), false)?;
        }
        if let Some(arr) = data.get("eeMsgs").and_then(|v| v.as_array()) {
            ingest_list(self, arr, None, true)?;
        }

        if let Some(clear_arr) = data.get("clearUnreads").and_then(|v| v.as_array()) {
            for item in clear_arr {
                let raw_id = [
                    json_id_str(&item["idTo"]),
                    json_id_str(&item["groupId"]),
                    json_id_str(&item["grid"]),
                    json_id_str(&item["threadId"]),
                    json_id_str(&item["uid"]),
                    json_id_str(&item["id"]),
                ]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let is_group = json_bool(&item["isGroup"]).unwrap_or(false)
                    || !json_id_str(&item["groupId"]).is_empty()
                    || !json_id_str(&item["grid"]).is_empty()
                    || raw_id.starts_with(limits::GROUPID_PREFIX);
                let conv_id = if is_group {
                    normalize_group_id(&raw_id)
                } else {
                    raw_id
                };
                let ts = json_i64(&item["ts"])
                    .or_else(|| json_i64(&item["lastActionTime"]))
                    .unwrap_or(0);
                let has_ram_msgs = self
                    .messages_by_conv
                    .get(&conv_id)
                    .is_some_and(|v| !v.is_empty());
                let has_db_msgs = !has_ram_msgs
                    && self
                        .storage
                        .get_messages(&conv_id, 1, None)
                        .is_ok_and(|(m, _)| !m.is_empty());
                if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
                    let has_real_content =
                        !c.last_message_preview.is_empty() || has_ram_msgs || has_db_msgs;
                    if has_real_content && ts > 0 && ts > c.last_message_time_ms {
                        c.last_message_time_ms = ts;
                        self.storage.upsert_conversation(c)?;
                    }
                }
            }
        }

        self.sort_conversations();
        self.sort_contacts_and_groups();
        self.refresh_perf_metrics();
        Ok(count)
    }

    pub fn ingest_group_cloud_messages(&mut self, conv_id: &str, raw: &Value) -> Result<usize> {
        let parsed_data: Value;
        let raw_data = raw.get("data").unwrap_or(raw);
        let data = if let Some(s) = raw_data.as_str() {
            parsed_data = serde_json::from_str::<Value>(s).unwrap_or(Value::Null);
            &parsed_data
        } else {
            raw_data
        };

        let cloud_id = self.cloud_conversation_id();
        let is_explicit_cloud = !conv_id.is_empty()
            && (conv_id == cloud_id
                || self
                    .conversations
                    .iter()
                    .any(|c| c.id == conv_id && c.is_cloud));
        let explicit_target = if conv_id.is_empty() {
            None
        } else if is_explicit_cloud {
            Some(conv_id.to_string())
        } else {
            Some(normalize_group_id(conv_id))
        };

        let mut grouped_items: Vec<(String, Vec<&Value>)> = Vec::new();
        if let Some(gm_obj) = data.get("groupMsgs").and_then(|v| v.as_object()) {
            for (k, v) in gm_obj {
                let target = if let Some(ref exp) = explicit_target {
                    exp.clone()
                } else {
                    normalize_group_id(k)
                };
                if let Some(arr) = v.as_array() {
                    if !arr.is_empty() {
                        grouped_items.push((target, arr.iter().collect()));
                    }
                } else if let Some(arr) = v
                    .get("groupMsgs")
                    .or_else(|| v.get("msgs"))
                    .or_else(|| v.get("items"))
                    .and_then(|x| x.as_array())
                {
                    if !arr.is_empty() {
                        grouped_items.push((target, arr.iter().collect()));
                    }
                }
            }
        } else if let Some(arr) = data
            .get("groupMsgs")
            .or_else(|| data.get("msgs"))
            .or_else(|| data.get("cloudMsgs"))
            .or_else(|| data.get("items"))
            .and_then(|v| v.as_array())
        {
            if let Some(ref target) = explicit_target {
                grouped_items.push((target.clone(), arr.iter().collect()));
            } else {
                let mut by_conv: HashMap<String, Vec<&Value>> = HashMap::new();
                for item in arr {
                    let raw_gid = [
                        json_id_str(&item["groupId"]),
                        json_id_str(&item["grid"]),
                        json_id_str(&item["idTo"]),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    let cid = if raw_gid.is_empty() {
                        self.ensure_cloud_conversation()?
                    } else {
                        normalize_group_id(&raw_gid)
                    };
                    by_conv.entry(cid).or_default().push(item);
                }
                grouped_items.extend(by_conv);
            }
        } else if let Some(arr) = data.as_array() {
            let target = match explicit_target {
                Some(t) => t,
                None => self.ensure_cloud_conversation()?,
            };
            grouped_items.push((target, arr.iter().collect()));
        } else if data.is_object()
            && (data.get("msgId").is_some()
                || data.get("globalMsgId").is_some()
                || data.get("content").is_some()
                || data.get("message").is_some())
        {
            let target = match explicit_target {
                Some(t) => t,
                None => self.ensure_cloud_conversation()?,
            };
            grouped_items.push((target, vec![data]));
        } else if let Some(obj) = data.as_object() {
            fn extract_entry_items(v: &Value) -> Vec<&Value> {
                if let Some(arr) = v.as_array() {
                    arr.iter().collect()
                } else if let Some(arr) = v
                    .get("groupMsgs")
                    .or_else(|| v.get("msgs"))
                    .or_else(|| v.get("items"))
                    .and_then(|x| x.as_array())
                {
                    arr.iter().collect()
                } else {
                    Vec::new()
                }
            }
            if let Some(ref target) = explicit_target {
                let raw_key = target.trim_start_matches(limits::GROUPID_PREFIX);
                if let Some(v) = obj.get(raw_key).or_else(|| obj.get(target.as_str())) {
                    let list = extract_entry_items(v);
                    if !list.is_empty() {
                        grouped_items.push((target.clone(), list));
                    }
                }
            } else {
                for (k, v) in obj {
                    let list = extract_entry_items(v);
                    if !list.is_empty() {
                        grouped_items.push((normalize_group_id(k), list));
                    }
                }
            }
        }

        if grouped_items.is_empty() {
            return Ok(0);
        }

        let my_uid = self.current_uid();
        let cloud_id = self.cloud_conversation_id();
        let mut total_count = 0usize;
        let mut any_conv_updated = false;

        for (target_id, items) in grouped_items {
            let is_cloud = target_id == cloud_id
                || self
                    .conversations
                    .iter()
                    .find(|c| c.id == target_id)
                    .is_some_and(|c| c.is_cloud);
            let target_id = if is_cloud {
                target_id
            } else {
                normalize_group_id(&target_id)
            };
            let is_group = !is_cloud;
            self.ensure_conversation_for_sync(&target_id, is_group, "")?;

            let mut latest_ts = self
                .conversations
                .iter()
                .find(|c| c.id == target_id)
                .map(|c| {
                    let is_default_cloud_placeholder = c.is_cloud
                        && c.last_message_preview == "Lưu trữ tin nhắn, tệp và ghi chú cá nhân";
                    if c.last_message_preview.is_empty() || is_default_cloud_placeholder {
                        0
                    } else {
                        c.last_message_time_ms
                    }
                })
                .unwrap_or(0);
            let mut latest_preview: Option<String> = None;
            let mut latest_sender: Option<String> = None;

            for item in items {
                let msg_id = [
                    json_id_str(&item["msgId"]),
                    json_id_str(&item["globalMsgId"]),
                    json_id_str(&item["id"]),
                ]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_else(|| format!("cloud_{}_{}", Utc::now().timestamp_millis(), total_count));
                let cli_msg_id = {
                    let c = json_id_str(&item["cliMsgId"]);
                    if !c.is_empty() {
                        c
                    } else {
                        format!("cli_{msg_id}")
                    }
                };
                let ts = json_i64(&item["ts"])
                    .or_else(|| json_i64(&item["sendDttm"]))
                    .or_else(|| json_i64(&item["createdMs"]))
                    .unwrap_or_else(|| Utc::now().timestamp_millis());
                let raw_from = [json_id_str(&item["uidFrom"]), json_id_str(&item["fromUid"])]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                let (from_uid, is_outgoing) = if is_cloud {
                    let uid = if raw_from.is_empty() || raw_from == "0" {
                        my_uid.clone()
                    } else {
                        raw_from
                    };
                    (uid, true)
                } else {
                    let from_is_self = raw_from == "0" || raw_from == my_uid;
                    let uid = if raw_from.is_empty() || raw_from == "0" {
                        my_uid.clone()
                    } else {
                        raw_from
                    };
                    (uid, from_is_self)
                };
                let sender_name = if is_outgoing {
                    "Bạn".to_string()
                } else {
                    first_non_empty_str(item, &["dName", "senderName"])
                        .map(str::to_string)
                        .unwrap_or_else(|| self.display_name_for_uid(&from_uid))
                };

                let mtype = item
                    .get("msgType")
                    .map(msg_type::from_json_value)
                    .unwrap_or(msg_type::TEXT);
                let raw_content = item
                    .get("content")
                    .or_else(|| item.get("message"))
                    .or_else(|| item.get("title"));
                let (mut content, mut attachment, poll, sticker_id) =
                    zalo_net::socket::parse_structured_content(
                        mtype,
                        raw_content,
                        &target_id,
                        &msg_id,
                        &from_uid,
                        &sender_name,
                        ts,
                    );
                if content.is_empty() {
                    if let Some(t) = item["title"].as_str().filter(|s| !s.is_empty()) {
                        content = t.to_string();
                    }
                }

                let top_url = first_non_empty_str(item, &["href", "url"]).map(str::to_string);
                let top_thumb = first_non_empty_str(item, &["thumb"]).map(str::to_string);
                let top_mime = first_non_empty_str(item, &["mimeType"]).map(str::to_string);
                let top_size = json_i64(&item["size"]).unwrap_or(0).max(0) as u64;

                if let Some(ref mut att) = attachment {
                    if att.url.is_none() {
                        att.url = top_url;
                    }
                    if att.thumb_url.is_none() {
                        att.thumb_url = top_thumb;
                    }
                    if att.size_bytes == 0 && top_size > 0 {
                        att.size_bytes = top_size;
                    }
                    if let Some(mime) = top_mime {
                        att.mime_type = mime;
                    }
                    if att.transfer_progress.is_none() {
                        att.transfer_progress = Some(1.0);
                    }
                } else if let Some(url) = top_url {
                    attachment = Some(Attachment {
                        id: format!("zcloud_{msg_id}"),
                        name: if content.is_empty() {
                            url.clone()
                        } else {
                            content.clone()
                        },
                        mime_type: top_mime
                            .unwrap_or_else(|| "application/octet-stream".to_string()),
                        size_bytes: top_size,
                        url: Some(url),
                        thumb_url: top_thumb,
                        local_path: None,
                        width: None,
                        height: None,
                        duration_secs: None,
                        ocr_text: None,
                        transfer_progress: Some(1.0),
                        group_layout_id: None,
                        id_in_group: None,
                        total_item_in_group: None,
                    });
                }

                if content.is_empty()
                    && attachment.is_none()
                    && poll.is_none()
                    && sticker_id.is_none()
                {
                    continue;
                }

                let quote = zalo_net::socket::parse_quote(item);
                let mentions = zalo_net::socket::parse_mentions(item);

                let msg = Message {
                    msg_id: msg_id.clone(),
                    cli_msg_id,
                    conv_id: target_id.clone(),
                    from_uid,
                    sender_name: sender_name.clone(),
                    msg_type: mtype,
                    content: content.clone(),
                    timestamp_ms: ts,
                    status: msg_type::STATUS_SEEN,
                    is_outgoing,
                    is_recalled: false,
                    is_starred: false,
                    is_pinned: false,
                    e2ee_status: 0,
                    quote,
                    mentions,
                    reactions: vec![],
                    attachment: attachment.clone(),
                    poll,
                    sticker_id,
                    ttl_secs: 0,
                };

                self.storage.upsert_message(&msg)?;
                if is_cloud {
                    if let Some(ref att) = attachment {
                        let _ = self.storage.upsert_zcloud_item(&ZCloudItem {
                            id: msg_id.clone(),
                            title: att.name.clone(),
                            item_type: att.mime_type.clone(),
                            local_path: att.local_path.clone(),
                            url: att.url.clone(),
                            size_bytes: att.size_bytes,
                            status: 1,
                            created_ms: ts,
                        });
                    }
                }

                let preview = Self::message_preview_text(&msg);
                let list = self.messages_by_conv.entry(target_id.clone()).or_default();
                if let Some(existing) = list.iter_mut().find(|m| m.msg_id == msg.msg_id) {
                    *existing = msg;
                } else {
                    list.push(msg);
                    list.sort_by_key(|m| m.timestamp_ms);
                }

                if ts >= latest_ts {
                    latest_ts = ts;
                    latest_preview = Some(if !preview.is_empty() {
                        preview
                    } else if is_cloud {
                        "[Tệp Cloud]".into()
                    } else {
                        "[Tin nhắn]".into()
                    });
                    latest_sender = Some(sender_name);
                }
                total_count += 1;
            }

            if let Some(preview) = latest_preview {
                if let Some(c) = self.conversations.iter_mut().find(|c| c.id == target_id) {
                    c.last_message_preview = preview;
                    c.last_message_sender = latest_sender.unwrap_or_else(|| "Bạn".into());
                    c.last_message_time_ms = latest_ts;
                    let _ = self.storage.upsert_conversation(c);
                }
                any_conv_updated = true;
            }
        }

        if any_conv_updated {
            self.sort_conversations();
        }
        self.refresh_perf_metrics();
        Ok(total_count)
    }

    pub fn ingest_cloud_messages(&mut self, raw: &Value) -> Result<usize> {
        let cloud_id = self.ensure_cloud_conversation()?;
        self.ingest_group_cloud_messages(&cloud_id, raw)
    }

    /// Poll non-blocking realtime events from WebSocket into engine state & SQLite,
    /// and prune any expired typing indicators.
    pub fn poll_realtime_events(&mut self) -> usize {
        let mut events = Vec::new();
        if let Some(rx) = &mut self.ws_rx {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }
        let processed = events.len();
        for ev in events {
            self.handle_realtime_event(ev);
        }
        self.prune_expired_typing();
        processed
    }

    /// Process a single `RealtimeEvent` end-to-end into RAM & SQLite.
    pub fn handle_realtime_event(&mut self, ev: RealtimeEvent) {
        match ev {
            RealtimeEvent::Connected { endpoint } => {
                self.perf.ws_connected = true;
                self.status_banner = Some(self.bi_status(
                    &format!("WebSocket kết nối: {endpoint}"),
                    &format!("WebSocket connected: {endpoint}"),
                ));
            }
            RealtimeEvent::Authenticated { uid, .. } => {
                self.perf.ws_connected = true;
                self.auth_expired = false;
                self.status_banner = None;
                if !uid.is_empty() {
                    if let Some(sess) = &mut self.session {
                        if sess.uid.is_empty() {
                            sess.uid = uid.clone();
                            sess.profile.uid = uid;
                            let _ = self.storage.save_session(sess);
                        }
                    }
                }
                if !self.is_demo_mode()
                    && !self.e2ee_bundle_submitted
                    && self.submit_local_e2ee_bundle()
                {
                    self.e2ee_bundle_submitted = true;
                }
            }
            RealtimeEvent::AuthenticatedQueues { .. } => {
                self.perf.ws_connected = true;
            }
            RealtimeEvent::Pong { rtt_ms } => {
                self.perf.ws_rtt_ms = rtt_ms;
            }
            RealtimeEvent::Disconnected { reason } => {
                self.perf.ws_connected = false;
                self.status_banner = Some(self.bi_status(
                    &format!("Mất kết nối realtime ({reason}) — đang thử lại..."),
                    &format!("Realtime connection lost ({reason}) — reconnecting..."),
                ));
            }
            RealtimeEvent::AuthExpired => {
                if let Some(h) = self.socket_handle.take() {
                    h.shutdown();
                }
                self.ws_rx = None;
                self.perf.ws_connected = false;
                self.auth_expired = true;
                self.status_banner = Some(self.bi_status(
                    "Phiên đăng nhập đã hết hạn hoặc bị đăng xuất từ thiết bị khác. Vui lòng đăng nhập lại.",
                    "Session expired or signed out from another device. Please sign in again.",
                ));
            }
            RealtimeEvent::IncomingMessage(msg) => {
                let _ = self.ingest_incoming_message(msg);
            }
            RealtimeEvent::MessageStatusUpdate {
                conv_id,
                msg_id,
                status,
            } => {
                let _ = self.storage.update_message_status(&msg_id, status);
                if status >= msg_type::STATUS_DELIVERED && !conv_id.is_empty() {
                    let receipt = ConvMsgReceipt {
                        conv_id: conv_id.clone(),
                        last_delivered_id: Some(msg_id.clone()),
                        last_seen_id: if status >= msg_type::STATUS_SEEN {
                            Some(msg_id.clone())
                        } else {
                            None
                        },
                        data: None,
                    };
                    let _ = self.storage.save_msg_receipt(&receipt);
                }
                if let Some(list) = self.messages_by_conv.get_mut(&conv_id) {
                    if let Some(m) = list
                        .iter_mut()
                        .find(|m| m.msg_id == msg_id || m.cli_msg_id == msg_id)
                    {
                        m.status = status;
                    }
                }
            }
            RealtimeEvent::MessageRecalled { conv_id, msg_id } => {
                let _ = self.storage.mark_message_recalled(&msg_id);
                if let Some(list) = self.messages_by_conv.get_mut(&conv_id) {
                    if let Some(m) = list
                        .iter_mut()
                        .find(|m| m.msg_id == msg_id || m.cli_msg_id == msg_id)
                    {
                        m.is_recalled = true;
                    }
                }
                self.refresh_conversation_preview_after_change(&conv_id, Some(&msg_id), true);
            }
            RealtimeEvent::ReactionUpdate { conv_id, reaction } => {
                let _ = self.storage.upsert_reaction(&reaction);
                if let Some(list) = self.messages_by_conv.get_mut(&conv_id) {
                    if let Some(m) = list.iter_mut().find(|m| m.msg_id == reaction.msg_id) {
                        if let Some(existing) = m
                            .reactions
                            .iter_mut()
                            .find(|r| r.user_id == reaction.user_id && r.icon == reaction.icon)
                        {
                            existing.count = reaction.count.max(1);
                        } else {
                            m.reactions.push(reaction);
                        }
                    }
                }
            }
            RealtimeEvent::ReactionRemoved {
                conv_id,
                msg_id,
                user_id,
                icon,
            } => {
                if !icon.is_empty() {
                    let _ = self.storage.remove_reaction(&msg_id, &user_id, &icon);
                } else if let Ok(Some(mut db_msg)) = self.storage.get_message_by_id(&msg_id) {
                    db_msg.reactions.retain(|r| r.user_id != user_id);
                    let _ = self.storage.upsert_message(&db_msg);
                }
                if let Some(list) = self.messages_by_conv.get_mut(&conv_id) {
                    if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                        if icon.is_empty() {
                            m.reactions.retain(|r| r.user_id != user_id);
                        } else {
                            m.reactions
                                .retain(|r| !(r.user_id == user_id && r.icon == icon));
                        }
                    }
                }
            }
            RealtimeEvent::TypingIndicator {
                conv_id,
                user_id,
                is_typing,
            } => {
                let key = (conv_id.clone(), user_id.clone());
                if is_typing {
                    let expiry = Instant::now() + Duration::from_secs(limits::TYPING_TTL_SECS);
                    self.typing_expiries.insert(key, expiry);
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
                        if !c.typing_users.contains(&user_id) {
                            c.typing_users.push(user_id);
                        }
                    }
                } else {
                    self.typing_expiries.remove(&key);
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
                        c.typing_users.retain(|u| u != &user_id);
                    }
                }
            }
            RealtimeEvent::FriendPresence {
                user_id,
                is_online,
                last_seen_ms,
            } => {
                let _ = self
                    .storage
                    .set_friend_online(&user_id, is_online, last_seen_ms);
                if let Some(f) = self.friends.iter_mut().find(|f| f.user_id == user_id) {
                    f.is_online = is_online;
                    if last_seen_ms > 0 {
                        f.last_online_ms = last_seen_ms;
                    }
                }
                if let Some(c) = self
                    .conversations
                    .iter_mut()
                    .find(|c| c.id == user_id && !c.is_group && !c.is_cloud)
                {
                    c.is_online = is_online;
                }
            }
            RealtimeEvent::CallSignal {
                call_id,
                from_uid,
                action,
                payload,
            } => {
                let act_lower = action.trim().to_ascii_lowercase();
                let peer_name = first_non_empty_str(&payload, &["peer_name", "callerName"])
                    .map(str::to_string)
                    .unwrap_or_else(|| self.display_name_for_uid(&from_uid));

                if matches!(act_lower.as_str(), "offer" | "incoming" | "invite" | "ring")
                    && self.call_engine.active.is_none()
                {
                    let is_video = json_bool(&payload["is_video"])
                        .or_else(|| json_bool(&payload["isVideo"]))
                        .unwrap_or(false);
                    let is_group = json_bool(&payload["is_group"])
                        .or_else(|| json_bool(&payload["isGroup"]))
                        .unwrap_or(false);
                    let kind = match (is_group, is_video) {
                        (false, false) => CallKind::Audio,
                        (false, true) => CallKind::Video,
                        (true, false) => CallKind::GroupAudio,
                        (true, true) => CallKind::GroupVideo,
                    };
                    let effective_call_id = if call_id.is_empty() {
                        format!("call_{}", Utc::now().timestamp_millis())
                    } else {
                        call_id
                    };
                    self.call_engine
                        .receive_incoming(effective_call_id, from_uid, &peer_name, kind);
                    self.status_banner = Some(self.bi_status(
                        &format!("Cuộc gọi đến từ {peer_name}"),
                        &format!("Incoming call from {peer_name}"),
                    ));
                } else {
                    let state = self.call_engine.handle_remote_signal(&action, &payload);
                    match state {
                        Some(CallState::IncomingRinging) => {
                            self.status_banner = Some(self.bi_status(
                                &format!("Cuộc gọi đến từ {peer_name}"),
                                &format!("Incoming call from {peer_name}"),
                            ));
                        }
                        Some(CallState::Active) => {
                            self.status_banner = Some(self.bi_status(
                                &format!("Đang gọi với {peer_name}"),
                                &format!("In call with {peer_name}"),
                            ));
                        }
                        Some(CallState::Ended) => {
                            self.status_banner = Some(self.bi_status(
                                "Cuộc gọi đã kết thúc",
                                "Call ended",
                            ));
                        }
                        _ => {}
                    }
                }
            }
            RealtimeEvent::ControlEvent {
                act_type,
                act,
                data,
                ..
            } => {
                self.handle_control_event(&act_type, &act, &data);
            }
            RealtimeEvent::E2eeFrame { cmd, sub_cmd, data } => {
                self.handle_e2ee_frame(cmd, sub_cmd, &data);
            }
            RealtimeEvent::CloudPush { data } => {
                let _ = self.ingest_cloud_messages(&data);
            }
            RealtimeEvent::ClearUnreads { conv_id, is_group } => {
                let norm_id = if is_group {
                    normalize_group_id(&conv_id)
                } else {
                    conv_id
                };
                if let Some(c) = self.conversations.iter_mut().find(|c| c.id == norm_id) {
                    c.unread_count = 0;
                    let _ = self.storage.upsert_conversation(c);
                }
                let meta = self.conv_meta.entry(norm_id.clone()).or_default();
                if meta.unread_marked {
                    meta.unread_marked = false;
                    let _ = self.storage.save_conversation_meta(&norm_id, meta);
                }
            }
            RealtimeEvent::HasMessages { .. } | RealtimeEvent::RawFrame { .. } => {}
        }
    }

    /// Expire any typing indicators older than `TYPING_TTL_SECS` (8 seconds).
    pub fn prune_expired_typing(&mut self) -> usize {
        self.prune_expired_typing_at(Instant::now())
    }

    /// Deterministic testable helper for pruning typing indicators at a given `Instant`.
    pub fn prune_expired_typing_at(&mut self, now: Instant) -> usize {
        let expired: Vec<(String, String)> = self
            .typing_expiries
            .iter()
            .filter_map(|(k, &exp)| if exp <= now { Some(k.clone()) } else { None })
            .collect();
        for (conv_id, user_id) in &expired {
            self.typing_expiries
                .remove(&(conv_id.clone(), user_id.clone()));
            if let Some(c) = self.conversations.iter_mut().find(|c| c.id == *conv_id) {
                c.typing_users.retain(|u| u != user_id);
            }
        }
        expired.len()
    }

    pub fn ingest_incoming_message(&mut self, mut msg: Message) -> Result<()> {
        let conv_id = msg.conv_id.clone();
        let valid_cli = !msg.cli_msg_id.is_empty() && msg.cli_msg_id != "0";

        let matched_by_cli = if valid_cli {
            self.messages_by_conv
                .get(&conv_id)
                .and_then(|list| list.iter().find(|m| m.cli_msg_id == msg.cli_msg_id).cloned())
                .or_else(|| {
                    self.storage
                        .get_message_by_cli_msg_id(&msg.cli_msg_id)
                        .ok()
                        .flatten()
                        .filter(|m| m.conv_id == conv_id)
                })
        } else {
            None
        };
        let matched_by_id = self
            .messages_by_conv
            .get(&conv_id)
            .and_then(|list| list.iter().find(|m| m.msg_id == msg.msg_id).cloned())
            .or_else(|| self.storage.get_message_by_id(&msg.msg_id).ok().flatten());

        let prev = matched_by_cli.or(matched_by_id);
        let already_known = prev.is_some();
        let mut old_id: Option<String> = None;

        if let Some(prev_msg) = prev {
            merge_reconciled_attachment(prev_msg.attachment.as_ref(), &mut msg.attachment);
            msg.is_starred |= prev_msg.is_starred;
            msg.is_pinned |= prev_msg.is_pinned;
            if msg.reactions.is_empty() && !prev_msg.reactions.is_empty() {
                msg.reactions = prev_msg.reactions;
            }
            for r in &mut msg.reactions {
                r.msg_id = msg.msg_id.clone();
            }
            if prev_msg.msg_id != msg.msg_id {
                self.storage.delete_message(&prev_msg.msg_id)?;
                if let Some(meta) = self.conv_meta.get_mut(&conv_id) {
                    let mut changed = false;
                    for pid in &mut meta.pinned_msg_ids {
                        if *pid == prev_msg.msg_id {
                            *pid = msg.msg_id.clone();
                            changed = true;
                        }
                    }
                    if changed {
                        let _ = self.storage.save_conversation_meta(&conv_id, meta);
                    }
                }
                if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
                    if c.pinned_msg_id.as_deref() == Some(prev_msg.msg_id.as_str()) {
                        c.pinned_msg_id = Some(msg.msg_id.clone());
                    }
                }
                old_id = Some(prev_msg.msg_id);
            }
        }

        self.storage.upsert_message(&msg)?;
        let is_active = self.active_conv_id.as_deref() == Some(conv_id.as_str());

        self.typing_expiries
            .remove(&(conv_id.clone(), msg.from_uid.clone()));

        let is_muted;
        if let Some(conv) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            is_muted = conv.muted;
            conv.typing_users.retain(|u| u != &msg.from_uid);
            if msg.timestamp_ms >= conv.last_message_time_ms {
                conv.last_message_preview = Self::message_preview_text(&msg);
                conv.last_message_sender = if msg.is_outgoing {
                    "Bạn".into()
                } else {
                    msg.sender_name.clone()
                };
                conv.last_message_time_ms = msg.timestamp_ms;
            }
            if !is_active && !msg.is_outgoing && !already_known {
                conv.unread_count += 1;
            }
            let _ = self.storage.upsert_conversation(conv);
        } else {
            is_muted = false;
            let is_group = conv_id.starts_with(limits::GROUPID_PREFIX);
            let new_conv = Conversation {
                id: conv_id.clone(),
                title: msg.sender_name.clone(),
                avatar_url: String::new(),
                is_group,
                is_cloud: false,
                is_online: true,
                pinned: false,
                muted: false,
                archived: false,
                e2ee_enabled: msg.e2ee_status == msg_type::E2EE
                    || self.settings.e2ee_default_new_chats,
                unread_count: if is_active || msg.is_outgoing || already_known {
                    0
                } else {
                    1
                },
                label_id: None,
                last_message_preview: Self::message_preview_text(&msg),
                last_message_sender: if msg.is_outgoing {
                    "Bạn".into()
                } else {
                    msg.sender_name.clone()
                },
                last_message_time_ms: msg.timestamp_ms,
                pinned_msg_id: None,
                typing_users: vec![],
                draft_text: String::new(),
                auto_delete_ttl_secs: 0,
            };
            let _ = self.storage.upsert_conversation(&new_conv);
            self.conversations.push(new_conv);
        }

        if self.settings.notifications_enabled
            && !msg.is_outgoing
            && !is_active
            && !is_muted
            && !already_known
        {
            let body = if self.settings.notification_preview {
                msg.content.as_str()
            } else {
                "Bạn có tin nhắn mới"
            };
            self.last_notification = Some((msg.sender_name.clone(), body.to_string()));
            self.notification_count += 1;
            if !self.suppress_os_side_effects {
                os_linux::send_desktop_notification(&msg.sender_name, body);
            }
            if self.settings.notification_sound {
                self.chime_count += 1;
                if !self.suppress_os_side_effects {
                    let _ = zalo_native::zaudio::play_notification_chime();
                }
            }
        }

        let list = self.messages_by_conv.entry(conv_id).or_default();
        if let Some(first_pos) = list.iter().position(|m| {
            m.msg_id == msg.msg_id
                || old_id.as_deref() == Some(m.msg_id.as_str())
                || (valid_cli && m.cli_msg_id == msg.cli_msg_id)
        }) {
            let keep_id = msg.msg_id.clone();
            let keep_cli = msg.cli_msg_id.clone();
            list[first_pos] = msg;
            let mut idx = 0usize;
            list.retain(|m| {
                let keep = idx == first_pos
                    || (m.msg_id != keep_id
                        && old_id.as_deref() != Some(m.msg_id.as_str())
                        && !(valid_cli && m.cli_msg_id == keep_cli));
                idx += 1;
                keep
            });
        } else {
            list.push(msg);
            list.sort_by_key(|m| m.timestamp_ms);
        }
        self.sort_conversations();
        self.refresh_perf_metrics();
        Ok(())
    }

    fn handle_control_event(&mut self, act_type: &str, act: &str, data: &Value) {
        let act_type_l = act_type.trim().to_ascii_lowercase();
        let act_l = act.trim().to_ascii_lowercase();

        match act_type_l.as_str() {
            "group" => self.handle_group_control(&act_l, data),
            "fr" | "friend" => self.handle_friend_control(&act_l, data),
            "mute" | "mute_convers" => {
                let cid = self.extract_control_conv_id(data);
                if !cid.is_empty() {
                    let muted = json_bool(&data["muted"])
                        .or_else(|| json_bool(&data["isMuted"]))
                        .unwrap_or_else(|| act_l != "unmute" && act_l != "off");
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == cid) {
                        c.muted = muted;
                        let _ = self.storage.set_conversation_flags(
                            &cid,
                            &ConversationFlagsUpdate {
                                muted: Some(muted),
                                ..Default::default()
                            },
                        );
                    }
                }
            }
            "pinned_convers" | "pin_convers" => {
                let mut target_ids: Vec<String> = Vec::new();
                if let Some(arr) = data
                    .get("conversations")
                    .or_else(|| data.get("pins"))
                    .and_then(|v| v.as_array())
                {
                    for item in arr {
                        let id = json_id_str(item);
                        if let Some(norm) = normalize_pinned_conv_id(&id) {
                            target_ids.push(norm);
                        }
                    }
                }
                if target_ids.is_empty() {
                    let single = self.extract_control_conv_id(data);
                    if !single.is_empty() {
                        target_ids.push(single);
                    }
                }
                let is_pin = act_l != "unpin" && act_l != "remove";
                for cid in target_ids {
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == cid) {
                        c.pinned = is_pin;
                        let _ = self.storage.set_conversation_flags(
                            &cid,
                            &ConversationFlagsUpdate {
                                pinned: Some(is_pin),
                                ..Default::default()
                            },
                        );
                    }
                }
                self.sort_conversations();
            }
            "label_convers" | "label" => {
                let cid = self.extract_control_conv_id(data);
                if !cid.is_empty() {
                    if let Some(lbl_id) = json_i64(&data["labelId"])
                        .or_else(|| json_i64(&data["label"]))
                        .map(|n| n as i32)
                    {
                        if act_l == "remove" || act_l == "unset" {
                            let meta = self.conv_meta.entry(cid.clone()).or_default();
                            meta.label_ids.retain(|&id| id != lbl_id);
                            let primary = meta.label_ids.first().copied();
                            let _ = self.storage.save_conversation_meta(&cid, meta);
                            self.set_conv_label(&cid, primary);
                        } else {
                            let meta = self.conv_meta.entry(cid.clone()).or_default();
                            if !meta.label_ids.contains(&lbl_id) {
                                meta.label_ids.push(lbl_id);
                            }
                            let _ = self.storage.save_conversation_meta(&cid, meta);
                            self.set_conv_label(&cid, Some(lbl_id));
                        }
                    }
                }
            }
            "archived_chat" | "archive" => {
                let cid = self.extract_control_conv_id(data);
                if !cid.is_empty() {
                    let archived = json_bool(&data["archived"])
                        .unwrap_or_else(|| act_l != "unarchive" && act_l != "remove");
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == cid) {
                        c.archived = archived;
                        let _ = self.storage.set_conversation_flags(
                            &cid,
                            &ConversationFlagsUpdate {
                                archived: Some(archived),
                                ..Default::default()
                            },
                        );
                    }
                }
            }
            "poll" => {
                if let Ok(poll) = serde_json::from_value::<Poll>(data.clone()) {
                    let _ = self.storage.upsert_poll(&poll);
                    if let Some(list) = self.messages_by_conv.get_mut(&poll.conv_id) {
                        if let Some(m) = list
                            .iter_mut()
                            .find(|m| m.poll.as_ref().is_some_and(|p| p.id == poll.id))
                        {
                            m.poll = Some(poll);
                            let _ = self.storage.upsert_message(m);
                        }
                    }
                } else if act_l == "close" || act_l == "lock" {
                    let cid = self.extract_control_conv_id(data);
                    let pid = json_id_str(&data["pollId"]);
                    if !cid.is_empty() && !pid.is_empty() {
                        if let Some(list) = self.messages_by_conv.get_mut(&cid) {
                            if let Some(m) = list
                                .iter_mut()
                                .find(|m| m.poll.as_ref().is_some_and(|p| p.id == pid))
                            {
                                if let Some(ref mut p) = m.poll {
                                    p.closed = true;
                                    let _ = self.storage.upsert_poll(p);
                                }
                                let _ = self.storage.upsert_message(m);
                            }
                        }
                    }
                }
            }
            "personal_board" | "board" | "topic" | "reminder" => {
                if act_l == "delete" || act_l == "remove" {
                    let tid = [json_id_str(&data["id"]), json_id_str(&data["topicId"])]
                        .into_iter()
                        .find(|s| !s.is_empty())
                        .unwrap_or_default();
                    if !tid.is_empty() {
                        let _ = self.delete_board_topic(&tid);
                    }
                } else {
                    let cid = self.extract_control_conv_id(data);
                    let title = first_non_empty_str(data, &["title", "content"]).unwrap_or_default();
                    let body = first_non_empty_str(data, &["body", "description"]).unwrap_or_default();
                    if !cid.is_empty() && !title.is_empty() {
                        let is_rem = act_type_l == "reminder"
                            || json_bool(&data["isReminder"]).unwrap_or(false);
                        let rem_ms = json_i64(&data["reminderMs"])
                            .or_else(|| json_i64(&data["remindAt"]));
                        let tid = [json_id_str(&data["id"]), json_id_str(&data["topicId"])]
                            .into_iter()
                            .find(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("board_{}", Utc::now().timestamp_millis()));
                        let topic = BoardTopic {
                            id: tid,
                            conv_id: cid,
                            title: title.to_string(),
                            body: body.to_string(),
                            author_name: data["authorName"]
                                .as_str()
                                .unwrap_or("Thành viên")
                                .to_string(),
                            is_reminder: is_rem,
                            reminder_ms: rem_ms,
                            created_ms: json_i64(&data["createdMs"])
                                .unwrap_or_else(|| Utc::now().timestamp_millis()),
                        };
                        let _ = self.storage.upsert_board_topic(&topic);
                        self.board_topics.retain(|t| t.id != topic.id);
                        self.board_topics.insert(0, topic);
                    }
                }
            }
            "mark_unread" => {
                let cid = self.extract_control_conv_id(data);
                if !cid.is_empty() {
                    let mark = json_bool(&data["unread"])
                        .unwrap_or_else(|| act_l != "read" && act_l != "clear");
                    let meta = self.conv_meta.entry(cid.clone()).or_default();
                    meta.unread_marked = mark;
                    let _ = self.storage.save_conversation_meta(&cid, meta);
                    if let Some(c) = self.conversations.iter_mut().find(|c| c.id == cid) {
                        if mark && c.unread_count == 0 {
                            c.unread_count = 1;
                        } else if !mark {
                            c.unread_count = 0;
                        }
                        let _ = self.storage.upsert_conversation(c);
                    }
                }
            }
            "hidden_convers" | "hide_convers" => {
                let cid = self.extract_control_conv_id(data);
                if !cid.is_empty() {
                    let hidden = json_bool(&data["hidden"])
                        .unwrap_or_else(|| act_l != "unhide" && act_l != "show");
                    let meta = self.conv_meta.entry(cid.clone()).or_default();
                    meta.hidden = hidden;
                    let _ = self.storage.save_conversation_meta(&cid, meta);
                }
            }
            "transfer_sync2" | "transfer_msg" => self.handle_transfer_sync_control(&act_l, data),
            _ => {}
        }
    }

    fn handle_transfer_sync_control(&mut self, act: &str, data: &Value) {
        let banner = match act {
            "transfer_status" => match json_i64(&data["status"]) {
                Some(1) => self.bi_status(
                    "Điện thoại đang đồng bộ tin nhắn...",
                    "Phone is actively syncing messages...",
                ),
                Some(2) => self.bi_status(
                    "Điện thoại đang tạm dừng đồng bộ tin nhắn",
                    "Phone message sync is idle",
                ),
                Some(3) => self.bi_status(
                    "Vui lòng xác nhận đồng bộ tin nhắn trên điện thoại",
                    "Please confirm message sync on your phone",
                ),
                Some(4 | 5) => self.bi_status(
                    "Điện thoại đã xác nhận đồng bộ tin nhắn...",
                    "Phone confirmed message sync...",
                ),
                Some(6) => self.bi_status(
                    "Đồng bộ tin nhắn đã bị từ chối trên điện thoại",
                    "Message sync was rejected on your phone",
                ),
                Some(7) => self.bi_status(
                    "Đồng bộ tin nhắn đã bị hủy trên điện thoại",
                    "Message sync was cancelled on your phone",
                ),
                Some(8) => self.bi_status(
                    "Điện thoại đang bận, chưa thể đồng bộ tin nhắn",
                    "Phone is busy and cannot sync messages right now",
                ),
                Some(9) => self.bi_status(
                    "Điện thoại không đủ bộ nhớ để đồng bộ tin nhắn",
                    "Phone has low storage to sync messages",
                ),
                Some(10) => self.bi_status(
                    "Thiết bị di động đã đăng xuất khỏi phiên đồng bộ",
                    "Mobile device signed out of sync session",
                ),
                _ => self.bi_status(
                    "Đang cập nhật trạng thái đồng bộ từ điện thoại...",
                    "Updating message sync status from phone...",
                ),
            },
            "upload_batch" => {
                let err = json_i64(&data["err"])
                    .or_else(|| json_i64(&data["errorCode"]))
                    .or_else(|| json_i64(&data["error_code"]))
                    .unwrap_or(0);
                let idx = json_i64(&data["idx"]);
                let is_last = json_bool(&data["isLast"]).unwrap_or(false);
                if err != 0 {
                    self.bi_status(
                        &format!("Lỗi nhận lô đồng bộ từ điện thoại (mã {err})"),
                        &format!("Phone sync batch failed (code {err})"),
                    )
                } else if is_last {
                    self.bi_status(
                        "Đã nhận hoàn tất dữ liệu đồng bộ từ điện thoại",
                        "Finished receiving sync batches from phone",
                    )
                } else if let Some(n) = idx {
                    self.bi_status(
                        &format!("Đang nhận lô đồng bộ #{n} từ điện thoại..."),
                        &format!("Receiving sync batch #{n} from phone..."),
                    )
                } else {
                    self.bi_status(
                        "Đang nhận dữ liệu đồng bộ từ điện thoại...",
                        "Receiving sync data from phone...",
                    )
                }
            }
            "transfer_error" => {
                let code = json_i64(&data["error_code"])
                    .or_else(|| json_i64(&data["errorCode"]))
                    .or_else(|| json_i64(&data["err"]))
                    .unwrap_or(0);
                if code != 0 {
                    self.bi_status(
                        &format!("Lỗi đồng bộ tin nhắn từ điện thoại (mã {code})"),
                        &format!("Phone message sync error (code {code})"),
                    )
                } else {
                    match json_i64(&data["status"]) {
                        Some(1) => self.bi_status(
                            "Điện thoại đang đồng bộ tin nhắn...",
                            "Phone is actively syncing messages...",
                        ),
                        Some(2) => self.bi_status(
                            "Điện thoại đang tạm dừng đồng bộ tin nhắn",
                            "Phone message sync is idle",
                        ),
                        _ => self.bi_status(
                            "Lỗi đồng bộ tin nhắn từ điện thoại",
                            "Phone message sync error",
                        ),
                    }
                }
            }
            "transfer_after_login" => self.bi_status(
                "Điện thoại sẵn sàng đồng bộ tin nhắn sau khi đăng nhập",
                "Phone is ready to sync messages after login",
            ),
            "syncmsg_info" => self.bi_status(
                "Đã nhận thông tin sao lưu đồng bộ từ điện thoại",
                "Received sync backup info from phone",
            ),
            _ => return,
        };
        self.status_banner = Some(banner);
    }

    fn handle_group_control(&mut self, act: &str, data: &Value) {
        let raw_gid = [json_id_str(&data["groupId"]), json_id_str(&data["grid"])]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        if raw_gid.is_empty() {
            return;
        }
        let gid = normalize_group_id(&raw_gid);
        match act {
            "rename" | "update_info" | "updateinfo" => {
                if let Some(new_name) = first_non_empty_str(data, &["groupName", "name", "gname"]) {
                    let _ = self.rename_group(&gid, new_name);
                }
            }
            "add_member" | "join" | "invite" => {
                if let Some(arr) = data
                    .get("members")
                    .or_else(|| data.get("updateMembers"))
                    .and_then(|v| v.as_array())
                {
                    for m in arr {
                        let uid = if m.is_object() {
                            [json_id_str(&m["id"]), json_id_str(&m["uid"])]
                                .into_iter()
                                .find(|s| !s.is_empty())
                                .unwrap_or_default()
                        } else {
                            json_id_str(m)
                        };
                        if !uid.is_empty() {
                            let _ = self.add_group_member(&gid, &uid);
                        }
                    }
                }
            }
            "remove_member" | "kick" | "leave" => {
                let my_uid = self.current_uid();
                if let Some(arr) = data
                    .get("members")
                    .or_else(|| data.get("updateMembers"))
                    .and_then(|v| v.as_array())
                {
                    for m in arr {
                        let uid = if m.is_object() {
                            json_id_str(&m["id"])
                        } else {
                            json_id_str(m)
                        };
                        if uid == my_uid {
                            let _ = self.leave_group(&gid);
                            return;
                        } else if !uid.is_empty() {
                            let _ = self.remove_group_member(&gid, &uid);
                        }
                    }
                }
            }
            "disband" | "disperse" => {
                let _ = self.leave_group(&gid);
            }
            _ => {}
        }
    }

    fn handle_friend_control(&mut self, act: &str, data: &Value) {
        let uid = [
            json_id_str(&data["userId"]),
            json_id_str(&data["fromUid"]),
            json_id_str(&data["uid"]),
            json_id_str(&data["fid"]),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
        if uid.is_empty() {
            return;
        }
        match act {
            "req" | "request" | "send_req" => {
                let name = first_non_empty_str(data, &["displayName", "dName"]).unwrap_or(&uid);
                let msg = first_non_empty_str(data, &["message", "msg"])
                    .unwrap_or("Xin chào, kết bạn với mình nhé!");
                let _ = self.add_friend_local_or_request(&uid, name, "", msg, true);
            }
            "accept" => {
                let _ = self.accept_friend_request(&uid);
            }
            "reject" | "cancel" => {
                let _ = self.reject_friend_request(&uid);
            }
            "remove" | "unfriend" => {
                let _ = self.remove_friend(&uid);
            }
            "block" => {
                let _ = self.storage.set_friend_blocked(&uid, true);
                if let Some(f) = self.friends.iter_mut().find(|f| f.user_id == uid) {
                    f.is_blocked = true;
                }
                self.blocked_friends = self.storage.list_blocked_friends().unwrap_or_default();
            }
            "unblock" => {
                let _ = self.storage.set_friend_blocked(&uid, false);
                if let Some(f) = self.friends.iter_mut().find(|f| f.user_id == uid) {
                    f.is_blocked = false;
                }
                self.blocked_friends = self.storage.list_blocked_friends().unwrap_or_default();
            }
            _ => {}
        }
    }

    fn extract_control_conv_id(&self, data: &Value) -> String {
        let gid = [json_id_str(&data["groupId"]), json_id_str(&data["grid"])]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        if !gid.is_empty() {
            return normalize_group_id(&gid);
        }
        [
            json_id_str(&data["convId"]),
            json_id_str(&data["threadId"]),
            json_id_str(&data["toid"]),
            json_id_str(&data["userId"]),
            json_id_str(&data["uid"]),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default()
    }
}
