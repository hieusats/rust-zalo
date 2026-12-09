//! Full Zalo PC 26.11.12 feature surface on `ZaloEngine`:
//! messaging operations, reactions, pagination, TTL purge, voice/contact/location,
//! conversation management, labels CRUD, polls, board topics/reminders, quick messages,
//! contacts/friend requests/OA/blocked users, group management, To-Do, ranked global search,
//! multi-account switching, settings side-effects, and clean logout.

use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use zalo_e2ee::E2eeEngine;
use zalo_native::os_linux;
use zalo_native::zfile::{self, ZWalker};
use zalo_net::ZaloApiClient;
use zalo_protocol::constants::{limits, msg_type};
use zalo_protocol::crypto::sha256_hex;
use zalo_protocol::models::*;
use zalo_storage::{score_contact_match, ConversationFlagsUpdate, SearchFilter, ZaloStorage};

use crate::emoji::{all_picker_emojis_with_recents, default_sticker_categories, EmojiCategory};
use crate::engine::ZaloEngine;

pub const RECALLED_PREVIEW_TEXT: &str = "[Tin nhắn đã được thu hồi]";

/// Account entry persisted in the multi-account registry (`accounts_registry.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProfile {
    pub uid: String,
    pub display_name: String,
    pub avatar_url: String,
    pub domain: String,
    pub is_demo: bool,
    pub data_dir: PathBuf,
}

/// Extract the first `http://` or `https://` URL present in `text`.
pub fn extract_first_url(text: &str) -> Option<String> {
    for raw_tok in text.split_whitespace() {
        let trimmed = raw_tok
            .trim_start_matches(|c| matches!(c, '(' | '[' | '{' | '<' | '"' | '\''))
            .trim_end_matches(|c| {
                matches!(
                    c,
                    '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '>' | '"' | '\''
                )
            });
        if (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
            && trimmed.len() > 10
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Aggregate multi-user reactions on a message into `(icon, total_count, reacted_by_me)`.
pub fn aggregate_reactions_for_user(msg: &Message, my_uid: &str) -> Vec<(String, u32, bool)> {
    let mut order: Vec<String> = Vec::new();
    let mut totals: HashMap<String, (u32, bool)> = HashMap::new();
    for r in &msg.reactions {
        if r.icon.is_empty() {
            continue;
        }
        let entry = totals.entry(r.icon.clone()).or_insert_with(|| {
            order.push(r.icon.clone());
            (0, false)
        });
        entry.0 = entry.0.saturating_add(r.count.max(1));
        if r.user_id == my_uid {
            entry.1 = true;
        }
    }
    order
        .into_iter()
        .filter_map(|icon| totals.remove(&icon).map(|(c, mine)| (icon, c, mine)))
        .collect()
}

fn hash_hidden_pin(pin: &str) -> String {
    sha256_hex(format!("zalo_rust_hidden_pin_v1:{}", pin.trim()).as_bytes())
}

fn sanitize_account_dir_segment(uid: &str) -> String {
    let clean: String = uid
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    }
}

impl ZaloEngine {
    pub(crate) fn current_uid(&self) -> String {
        self.session
            .as_ref()
            .map(|s| s.uid.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "me".into())
    }

    pub(crate) fn current_display_name(&self) -> String {
        self.session
            .as_ref()
            .map(|s| s.profile.display_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Bạn".into())
    }

    pub fn display_name_for_uid(&self, uid: &str) -> String {
        if let Some(sess) = &self.session {
            if sess.uid == uid && !sess.profile.display_name.is_empty() {
                return sess.profile.display_name.clone();
            }
        }
        if let Some(f) = self.friends.iter().find(|f| f.user_id == uid) {
            return f.effective_name().to_string();
        }
        for g in &self.groups {
            if let Some(m) = g.members.iter().find(|m| m.user_id == uid) {
                if !m.display_name.is_empty() {
                    return m.display_name.clone();
                }
            }
        }
        uid.to_string()
    }

    pub(crate) fn message_preview_text(msg: &Message) -> String {
        if msg.is_recalled {
            return RECALLED_PREVIEW_TEXT.into();
        }
        match msg.msg_type {
            msg_type::PHOTO | msg_type::PHOTO_2 | msg_type::PHOTO_GROUP => {
                if let Some(ref att) = msg.attachment {
                    format!("[Hình ảnh] {}", att.name)
                } else {
                    "[Hình ảnh]".into()
                }
            }
            msg_type::VIDEO => {
                if let Some(ref att) = msg.attachment {
                    format!("[Video] {}", att.name)
                } else {
                    "[Video]".into()
                }
            }
            msg_type::VOICE => {
                let dur = msg
                    .attachment
                    .as_ref()
                    .and_then(|a| a.duration_secs)
                    .unwrap_or(0);
                format!("[Tin nhắn thoại] {}:{:02}", dur / 60, dur % 60)
            }
            msg_type::FILE => {
                if let Some(ref att) = msg.attachment {
                    format!("[Tệp] {}", att.name)
                } else {
                    format!("[Tệp] {}", msg.content)
                }
            }
            msg_type::DOODLE => "[Hình vẽ Doodle]".into(),
            msg_type::STICKER | msg_type::STICKER_2 => format!("[Sticker] {}", msg.content),
            msg_type::CONTACT => format!("[Danh thiếp] {}", msg.content),
            msg_type::LOCATION => format!("[Vị trí] {}", msg.content),
            _ => msg.content.clone(),
        }
    }

    pub(crate) fn refresh_conversation_preview_after_change(
        &mut self,
        conv_id: &str,
        changed_msg_id: Option<&str>,
        was_recall: bool,
    ) {
        let latest = self
            .messages_by_conv
            .get(conv_id)
            .and_then(|list| list.last().cloned())
            .or_else(|| {
                self.storage
                    .get_messages(conv_id, 1, None)
                    .ok()
                    .and_then(|(v, _)| v.into_iter().last())
            });

        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            match latest {
                Some(ref m) => {
                    if was_recall
                        && changed_msg_id.is_some_and(|id| m.msg_id == id || m.cli_msg_id == id)
                    {
                        c.last_message_preview = RECALLED_PREVIEW_TEXT.into();
                    } else {
                        c.last_message_preview = Self::message_preview_text(m);
                    }
                    c.last_message_sender = if m.is_outgoing {
                        "Bạn".into()
                    } else {
                        m.sender_name.clone()
                    };
                    c.last_message_time_ms = m.timestamp_ms;
                }
                None => {
                    c.last_message_preview.clear();
                    c.last_message_sender.clear();
                }
            }
            let _ = self.storage.upsert_conversation(c);
        }
    }

    pub fn record_recent_emoji(&mut self, emoji: &str) {
        let trimmed = emoji.trim();
        if trimmed.is_empty() {
            return;
        }
        self.recent_emojis.retain(|e| e != trimmed);
        self.recent_emojis.insert(0, trimmed.to_string());
        self.recent_emojis.truncate(32);
        if let Ok(json) = serde_json::to_string(&self.recent_emojis) {
            let _ = self.storage.set_meta("recent_emojis_v1", &json);
        }
    }

    pub fn picker_emoji_categories(&self) -> Vec<EmojiCategory> {
        all_picker_emojis_with_recents(&self.recent_emojis)
    }

    pub fn add_sticker_category(&mut self, pack: StickerCategory) -> Result<()> {
        self.storage.upsert_sticker_pack(&pack)?;
        if let Some(existing) = self.sticker_categories.iter_mut().find(|c| c.id == pack.id) {
            *existing = pack;
        } else {
            self.sticker_categories.push(pack);
        }
        Ok(())
    }

    /// Toggle current user's reaction on `msg_id`: clicking an icon already reacted with
    /// REMOVES it cleanly in both RAM and SQLite; otherwise adds it.
    pub fn toggle_reaction(&mut self, conv_id: &str, msg_id: &str, icon: &str) {
        let my_uid = self.current_uid();
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                let already = m
                    .reactions
                    .iter()
                    .any(|r| r.user_id == my_uid && r.icon == icon);
                if already {
                    m.reactions
                        .retain(|r| !(r.user_id == my_uid && r.icon == icon));
                    let _ = self.storage.remove_reaction(msg_id, &my_uid, icon);
                } else {
                    let reaction = Reaction {
                        msg_id: msg_id.to_string(),
                        user_id: my_uid,
                        icon: icon.to_string(),
                        count: 1,
                    };
                    let _ = self.storage.upsert_reaction(&reaction);
                    m.reactions.push(reaction);
                }
                let _ = self.storage.upsert_message(m);
                return;
            }
        }

        if let Ok(Some(mut db_msg)) = self.storage.get_message_by_id(msg_id) {
            let already = db_msg
                .reactions
                .iter()
                .any(|r| r.user_id == my_uid && r.icon == icon);
            if already {
                db_msg
                    .reactions
                    .retain(|r| !(r.user_id == my_uid && r.icon == icon));
                let _ = self.storage.remove_reaction(msg_id, &my_uid, icon);
            } else {
                let reaction = Reaction {
                    msg_id: msg_id.to_string(),
                    user_id: my_uid,
                    icon: icon.to_string(),
                    count: 1,
                };
                let _ = self.storage.upsert_reaction(&reaction);
                db_msg.reactions.push(reaction);
            }
            let _ = self.storage.upsert_message(&db_msg);
        }
    }

    /// Aggregate reactions on `msg` into `(icon, total_count_across_users, reacted_by_me)`.
    pub fn aggregated_reactions(&self, msg: &Message) -> Vec<(String, u32, bool)> {
        let my_uid = self.current_uid();
        aggregate_reactions_for_user(msg, &my_uid)
    }

    /// Delete a message locally ("Delete for me") from RAM & SQLite and refresh conversation preview.
    pub fn delete_message_for_me(&mut self, conv_id: &str, msg_id: &str) -> Result<()> {
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            list.retain(|m| m.msg_id != msg_id);
        }
        self.storage.delete_message(msg_id)?;

        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        if meta.pinned_msg_ids.iter().any(|id| id == msg_id) {
            meta.pinned_msg_ids.retain(|id| id != msg_id);
            let next_pin = meta.pinned_msg_ids.first().cloned();
            let _ = self.storage.save_conversation_meta(conv_id, meta);
            if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
                c.pinned_msg_id = next_pin;
                let _ = self.storage.upsert_conversation(c);
            }
        }

        self.refresh_conversation_preview_after_change(conv_id, Some(msg_id), false);
        self.refresh_perf_metrics();
        Ok(())
    }

    /// Recall an outgoing message enforcing `limits::RECALL_MAX_MS` (5 minutes), updating
    /// SQLite, RAM, and refreshing `conv.last_message_preview` if it was the latest message.
    pub fn try_recall_message(&mut self, conv_id: &str, msg_id: &str) -> Result<()> {
        let my_uid = self.current_uid();
        let now = Utc::now().timestamp_millis();

        let existing = self
            .messages_by_conv
            .get(conv_id)
            .and_then(|list| list.iter().find(|m| m.msg_id == msg_id).cloned())
            .or_else(|| self.storage.get_message_by_id(msg_id).ok().flatten())
            .ok_or_else(|| anyhow!("Không tìm thấy tin nhắn {msg_id}"))?;

        if !existing.is_outgoing && existing.from_uid != my_uid {
            bail!("Chỉ có thể thu hồi tin nhắn của chính bạn");
        }
        if now.saturating_sub(existing.timestamp_ms) > limits::RECALL_MAX_MS {
            bail!("Chỉ có thể thu hồi tin nhắn trong vòng 5 phút sau khi gửi");
        }

        self.storage.mark_message_recalled(&existing.msg_id)?;
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == existing.msg_id) {
                m.is_recalled = true;
            }
        }
        self.refresh_conversation_preview_after_change(conv_id, Some(&existing.msg_id), true);
        Ok(())
    }

    /// Backward-compatible wrapper over `try_recall_message` (records error into `status_banner` if expired).
    pub fn recall_message(&mut self, conv_id: &str, msg_id: &str) {
        if let Err(e) = self.try_recall_message(conv_id, msg_id) {
            self.status_banner = Some(e.to_string());
        }
    }

    /// Forward any message (preserving attachments, stickers, links, polls, contact/location types)
    /// to one or more target conversations.
    pub fn forward_message_to(
        &mut self,
        src_msg: &Message,
        target_conv_ids: &[String],
    ) -> Result<Vec<Message>> {
        if target_conv_ids.is_empty() {
            bail!("chưa chọn hội thoại nhận tin nhắn chuyển tiếp");
        }
        let my_uid = self.current_uid();
        let my_name = self.current_display_name();
        let mut out = Vec::with_capacity(target_conv_ids.len());

        for (idx, target_id) in target_conv_ids.iter().enumerate() {
            let now = Utc::now().timestamp_millis() + idx as i64;
            let e2ee_wire = self.encrypt_outgoing_for_wire(target_id, &src_msg.content)?;
            let e2ee_status = if e2ee_wire.is_some() {
                msg_type::E2EE
            } else {
                0
            };

            let cloned_poll = src_msg.poll.as_ref().map(|p| {
                let mut np = p.clone();
                np.id = format!("poll_fwd_{now}_{idx}");
                np.conv_id = target_id.clone();
                np.created_ms = now;
                for opt in &mut np.options {
                    opt.voter_ids.clear();
                }
                np
            });

            let ttl_secs = self
                .conversations
                .iter()
                .find(|c| c.id == *target_id)
                .map(|c| c.auto_delete_ttl_secs)
                .unwrap_or(0);

            let fwd = Message {
                msg_id: format!("fwd_{now}_{}", rand::random::<u16>()),
                cli_msg_id: now.to_string(),
                conv_id: target_id.clone(),
                from_uid: my_uid.clone(),
                sender_name: my_name.clone(),
                msg_type: src_msg.msg_type,
                content: src_msg.content.clone(),
                timestamp_ms: now,
                status: msg_type::STATUS_SENT,
                is_outgoing: true,
                is_recalled: false,
                is_starred: false,
                is_pinned: false,
                e2ee_status,
                quote: None,
                mentions: vec![],
                reactions: vec![],
                attachment: src_msg.attachment.clone(),
                poll: cloned_poll,
                sticker_id: src_msg.sticker_id.clone(),
                ttl_secs,
            };

            self.storage.upsert_message(&fwd)?;
            self.messages_by_conv
                .entry(target_id.clone())
                .or_default()
                .push(fwd.clone());

            let preview = Self::message_preview_text(&fwd);
            if let Some(c) = self.conversations.iter_mut().find(|c| c.id == *target_id) {
                c.last_message_preview = preview;
                c.last_message_sender = "Bạn".into();
                c.last_message_time_ms = now;
                let _ = self.storage.upsert_conversation(c);
            }
            if let Some(wire) = e2ee_wire {
                self.last_prepared_e2ee = Some((fwd.msg_id.clone(), wire));
            }
            out.push(fwd);
        }

        self.sort_conversations();
        self.refresh_perf_metrics();
        Ok(out)
    }

    /// Mark an outgoing message as failed (`STATUS_FAIL = 1017`) in both RAM and SQLite.
    pub fn mark_message_send_failed(&mut self, conv_id: &str, msg_id: &str) {
        let _ = self
            .storage
            .update_message_status(msg_id, msg_type::STATUS_FAIL);
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list
                .iter_mut()
                .find(|m| m.msg_id == msg_id || m.cli_msg_id == msg_id)
            {
                m.status = msg_type::STATUS_FAIL;
            }
        }
    }

    pub fn update_sent_message_server_id(
        &mut self,
        conv_id: &str,
        local_msg_id: &str,
        server_msg_id: &str,
    ) -> Result<bool> {
        let srv = server_msg_id.trim();
        if srv.is_empty() {
            return Ok(false);
        }
        let mut target = self
            .messages_by_conv
            .get(conv_id)
            .and_then(|list| {
                list.iter()
                    .find(|m| m.msg_id == local_msg_id || m.cli_msg_id == local_msg_id)
                    .cloned()
            })
            .or_else(|| self.storage.get_message_by_id(local_msg_id).ok().flatten())
            .or_else(|| {
                self.storage
                    .get_message_by_cli_msg_id(local_msg_id)
                    .ok()
                    .flatten()
            });

        let Some(mut msg) = target.take() else {
            return Ok(false);
        };
        let old_id = msg.msg_id.clone();
        if old_id == srv {
            if matches!(msg.status, msg_type::STATUS_FAIL | msg_type::STATUS_LOCAL)
                || msg.status < msg_type::STATUS_SENT
            {
                msg.status = msg_type::STATUS_SENT;
            }
            self.storage.upsert_message(&msg)?;
            if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
                if let Some(slot) = list.iter_mut().find(|m| m.msg_id == srv) {
                    *slot = msg;
                }
            }
            return Ok(true);
        }

        let existing_srv = self
            .messages_by_conv
            .get(conv_id)
            .and_then(|list| list.iter().find(|m| m.msg_id == srv).cloned())
            .or_else(|| self.storage.get_message_by_id(srv).ok().flatten());

        let final_msg = if let Some(mut srv_msg) = existing_srv {
            crate::sync_events::merge_reconciled_attachment(
                msg.attachment.as_ref(),
                &mut srv_msg.attachment,
            );
            if srv_msg.cli_msg_id.is_empty() {
                srv_msg.cli_msg_id = msg.cli_msg_id;
            }
            srv_msg.is_starred |= msg.is_starred;
            srv_msg.is_pinned |= msg.is_pinned;
            if srv_msg.reactions.is_empty() && !msg.reactions.is_empty() {
                srv_msg.reactions = msg.reactions;
            }
            for r in &mut srv_msg.reactions {
                r.msg_id = srv.to_string();
            }
            if matches!(
                srv_msg.status,
                msg_type::STATUS_FAIL | msg_type::STATUS_LOCAL
            ) || srv_msg.status < msg_type::STATUS_SENT
            {
                srv_msg.status = msg_type::STATUS_SENT;
            }
            srv_msg
        } else {
            msg.msg_id = srv.to_string();
            if matches!(msg.status, msg_type::STATUS_FAIL | msg_type::STATUS_LOCAL)
                || msg.status < msg_type::STATUS_SENT
            {
                msg.status = msg_type::STATUS_SENT;
            }
            for r in &mut msg.reactions {
                r.msg_id = srv.to_string();
            }
            msg
        };

        self.storage.delete_message(&old_id)?;
        self.storage.upsert_message(&final_msg)?;

        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(pos) = list.iter().position(|m| m.msg_id == srv || m.msg_id == old_id) {
                list[pos] = final_msg;
                let mut idx = 0usize;
                list.retain(|m| {
                    let keep = idx == pos || (m.msg_id != srv && m.msg_id != old_id);
                    idx += 1;
                    keep
                });
            }
        }

        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        let mut pin_changed = false;
        for pid in &mut meta.pinned_msg_ids {
            if pid == &old_id {
                *pid = srv.to_string();
                pin_changed = true;
            }
        }
        if pin_changed {
            let _ = self.storage.save_conversation_meta(conv_id, meta);
        }
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            if c.pinned_msg_id.as_deref() == Some(old_id.as_str()) {
                c.pinned_msg_id = Some(srv.to_string());
                let _ = self.storage.upsert_conversation(c);
            }
        }
        Ok(true)
    }

    pub fn toggle_star_message(&mut self, conv_id: &str, msg_id: &str) {
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                m.is_starred = !m.is_starred;
                let _ = self.storage.upsert_message(m);
                return;
            }
        }
        if let Ok(Some(mut m)) = self.storage.get_message_by_id(msg_id) {
            m.is_starred = !m.is_starred;
            let _ = self.storage.upsert_message(&m);
        }
    }

    /// Return all starred messages across all conversations backed by SQLite `star_message`.
    pub fn list_starred_messages(&self) -> Vec<Message> {
        self.storage
            .list_starred_messages(None, 200)
            .unwrap_or_default()
    }

    pub fn list_starred_messages_in(&self, conv_id: &str) -> Vec<Message> {
        self.storage
            .list_starred_messages(Some(conv_id), 200)
            .unwrap_or_default()
    }

    /// Multi-pin toggle: pins or unpins `msg_id` without discarding other pinned messages,
    /// keeping both `conv.pinned_msg_id` and `conv_meta[conv_id].pinned_msg_ids` synced in SQLite.
    pub fn toggle_pin_message(&mut self, conv_id: &str, msg_id: &str) {
        let mut now_pinned = false;
        let mut found = false;
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                m.is_pinned = !m.is_pinned;
                now_pinned = m.is_pinned;
                let _ = self.storage.upsert_message(m);
                found = true;
            }
        }
        if !found {
            if let Ok(Some(mut m)) = self.storage.get_message_by_id(msg_id) {
                m.is_pinned = !m.is_pinned;
                now_pinned = m.is_pinned;
                let _ = self.storage.upsert_message(&m);
                found = true;
            }
        }
        if !found {
            return;
        }

        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        if now_pinned {
            meta.pinned_msg_ids.retain(|id| id != msg_id);
            meta.pinned_msg_ids.insert(0, msg_id.to_string());
        } else {
            meta.pinned_msg_ids.retain(|id| id != msg_id);
        }
        let primary_pin = meta.pinned_msg_ids.first().cloned();
        let _ = self.storage.save_conversation_meta(conv_id, meta);

        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.pinned_msg_id = primary_pin;
            let _ = self.storage.upsert_conversation(c);
        }
    }

    pub fn unpin_message(&mut self, conv_id: &str, msg_id: &str) {
        let is_currently_pinned = self
            .messages_by_conv
            .get(conv_id)
            .and_then(|l| l.iter().find(|m| m.msg_id == msg_id))
            .map(|m| m.is_pinned)
            .unwrap_or_else(|| {
                self.conv_meta
                    .get(conv_id)
                    .is_some_and(|meta| meta.pinned_msg_ids.iter().any(|id| id == msg_id))
            });
        if is_currently_pinned {
            self.toggle_pin_message(conv_id, msg_id);
        }
    }

    pub fn list_pinned_messages(&self, conv_id: &str) -> Vec<Message> {
        self.storage
            .list_pinned_messages(conv_id)
            .unwrap_or_default()
    }

    /// Load older history page for `conv_id` using composite `(localDttm, msgId)` keyset cursor
    /// so same-millisecond messages across boundaries are never dropped.
    pub fn load_older_messages(&mut self, conv_id: &str, page_size: usize) -> Result<usize> {
        let (oldest_ts, oldest_id) = self
            .messages_by_conv
            .get(conv_id)
            .and_then(|list| list.first())
            .map(|m| (Some(m.timestamp_ms), Some(m.msg_id.clone())))
            .unwrap_or((None, None));

        let (older, query_us) = self.storage.get_messages_before(
            conv_id,
            oldest_ts,
            oldest_id.as_deref(),
            page_size,
        )?;
        self.perf.db_query_us = query_us;
        if older.is_empty() {
            return Ok(0);
        }

        let entry = self.messages_by_conv.entry(conv_id.to_string()).or_default();
        let existing_ids: HashSet<String> = entry.iter().map(|m| m.msg_id.clone()).collect();
        let mut to_prepend: Vec<Message> = older
            .into_iter()
            .filter(|m| !existing_ids.contains(&m.msg_id))
            .collect();
        let added = to_prepend.len();
        if added > 0 {
            to_prepend.extend(std::mem::take(entry));
            *entry = to_prepend;
        }
        Ok(added)
    }

    /// Send a voice note message with duration and audio attachment metadata.
    pub fn send_voice_message(
        &mut self,
        conv_id: &str,
        audio_path: &Path,
        duration_secs: u32,
    ) -> Result<Message> {
        let meta = std::fs::metadata(audio_path)?;
        let head = std::fs::read(audio_path)
            .map(|b| b.into_iter().take(16).collect::<Vec<_>>())
            .unwrap_or_default();
        let mime = zfile::detect_mime(audio_path, &head).to_string();
        let name = audio_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("voice.opus")
            .to_string();

        let now = Utc::now().timestamp_millis();
        let ttl_secs = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| c.auto_delete_ttl_secs)
            .unwrap_or(0);
        let dur_label = format!("{}:{:02}", duration_secs / 60, duration_secs % 60);
        let msg = Message {
            msg_id: format!("voice_{now}_{}", rand::random::<u16>()),
            cli_msg_id: now.to_string(),
            conv_id: conv_id.to_string(),
            from_uid: self.current_uid(),
            sender_name: self.current_display_name(),
            msg_type: msg_type::VOICE,
            content: format!("Tin nhắn thoại ({dur_label})"),
            timestamp_ms: now,
            status: msg_type::STATUS_SENT,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: format!("v_{now}"),
                name,
                mime_type: mime,
                size_bytes: meta.len(),
                url: None,
                thumb_url: None,
                local_path: Some(audio_path.to_string_lossy().to_string()),
                width: None,
                height: None,
                duration_secs: Some(duration_secs),
                ocr_text: None,
                transfer_progress: Some(1.0),
                group_layout_id: None,
                id_in_group: None,
                total_item_in_group: None,
            }),
            poll: None,
            sticker_id: None,
            ttl_secs,
        };

        self.storage.upsert_message(&msg)?;
        self.messages_by_conv
            .entry(conv_id.to_string())
            .or_default()
            .push(msg.clone());
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.last_message_preview = format!("[Tin nhắn thoại] {dur_label}");
            c.last_message_sender = "Bạn".into();
            c.last_message_time_ms = now;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
        self.refresh_perf_metrics();
        Ok(msg)
    }

    pub fn start_voice_recording(&mut self) -> Result<PathBuf> {
        let now = Utc::now().timestamp_millis();
        let out_path = self
            .data_dir
            .join("voice")
            .join(format!("voice_{now}.wav"));
        let mic = self.call_engine.selected_mic.clone();
        self.voice_recorder.start(&out_path, mic.as_deref())?;
        Ok(out_path)
    }

    pub fn stop_and_send_voice_recording(&mut self, conv_id: &str) -> Result<Message> {
        let rec = self.voice_recorder.stop()?;
        let dur = rec.duration_secs.round().max(1.0) as u32;
        self.send_voice_message(conv_id, &rec.path, dur)
    }

    pub fn play_voice_message(&mut self, audio_path: &Path) -> Result<()> {
        let spk = self.call_engine.selected_speaker.clone();
        self.audio_player.play(audio_path, spk.as_deref())
    }

    pub fn stop_audio_playback(&mut self) {
        self.audio_player.stop();
    }

    /// Send a Zalo contact business card message (`msg_type::CONTACT`).
    pub fn send_contact_card_message(
        &mut self,
        conv_id: &str,
        contact_uid: &str,
        display_name: &str,
        phone: &str,
    ) -> Result<Message> {
        if display_name.trim().is_empty() && contact_uid.trim().is_empty() {
            bail!("danh thiếp trống");
        }
        let now = Utc::now().timestamp_millis();
        let content = if phone.trim().is_empty() {
            format!("Danh thiếp: {display_name} ({contact_uid})")
        } else {
            format!("Danh thiếp: {display_name} — {phone}")
        };
        let ttl_secs = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| c.auto_delete_ttl_secs)
            .unwrap_or(0);
        let msg = Message {
            msg_id: format!("card_{now}_{}", rand::random::<u16>()),
            cli_msg_id: now.to_string(),
            conv_id: conv_id.to_string(),
            from_uid: self.current_uid(),
            sender_name: self.current_display_name(),
            msg_type: msg_type::CONTACT,
            content,
            timestamp_ms: now,
            status: msg_type::STATUS_SENT,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: contact_uid.to_string(),
                name: display_name.to_string(),
                mime_type: "text/vcard".into(),
                size_bytes: 0,
                url: if phone.is_empty() {
                    None
                } else {
                    Some(format!("tel:{phone}"))
                },
                thumb_url: None,
                local_path: None,
                width: None,
                height: None,
                duration_secs: None,
                ocr_text: None,
                transfer_progress: Some(1.0),
                group_layout_id: None,
                id_in_group: None,
                total_item_in_group: None,
            }),
            poll: None,
            sticker_id: None,
            ttl_secs,
        };
        self.storage.upsert_message(&msg)?;
        self.messages_by_conv
            .entry(conv_id.to_string())
            .or_default()
            .push(msg.clone());
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.last_message_preview = format!("[Danh thiếp] {display_name}");
            c.last_message_sender = "Bạn".into();
            c.last_message_time_ms = now;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
        self.refresh_perf_metrics();
        Ok(msg)
    }

    /// Send a geographic location pin message (`msg_type::LOCATION`).
    pub fn send_location_message(
        &mut self,
        conv_id: &str,
        lat: f64,
        lon: f64,
        label: &str,
    ) -> Result<Message> {
        let now = Utc::now().timestamp_millis();
        let display_label = if label.trim().is_empty() {
            format!("{lat:.6}, {lon:.6}")
        } else {
            format!("{} ({lat:.6}, {lon:.6})", label.trim())
        };
        let maps_url = format!("https://maps.google.com/?q={lat:.6},{lon:.6}");
        let ttl_secs = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| c.auto_delete_ttl_secs)
            .unwrap_or(0);
        let msg = Message {
            msg_id: format!("loc_{now}_{}", rand::random::<u16>()),
            cli_msg_id: now.to_string(),
            conv_id: conv_id.to_string(),
            from_uid: self.current_uid(),
            sender_name: self.current_display_name(),
            msg_type: msg_type::LOCATION,
            content: display_label.clone(),
            timestamp_ms: now,
            status: msg_type::STATUS_SENT,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: format!("loc_{now}"),
                name: display_label.clone(),
                mime_type: "geo/location".into(),
                size_bytes: 0,
                url: Some(maps_url),
                thumb_url: None,
                local_path: None,
                width: None,
                height: None,
                duration_secs: None,
                ocr_text: None,
                transfer_progress: Some(1.0),
                group_layout_id: None,
                id_in_group: None,
                total_item_in_group: None,
            }),
            poll: None,
            sticker_id: None,
            ttl_secs,
        };
        self.storage.upsert_message(&msg)?;
        self.messages_by_conv
            .entry(conv_id.to_string())
            .or_default()
            .push(msg.clone());
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.last_message_preview = format!("[Vị trí] {display_label}");
            c.last_message_sender = "Bạn".into();
            c.last_message_time_ms = now;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
        self.refresh_perf_metrics();
        Ok(msg)
    }

    /// Full-database Vietnamese FTS5 search scoped to a single conversation (not capped to RAM!).
    pub fn search_in_conversation(&self, conv_id: &str, query: &str) -> Vec<SearchResult> {
        let q = query.trim();
        if q.is_empty() {
            return vec![];
        }
        let filter = SearchFilter {
            conv_id: Some(conv_id.to_string()),
            ..Default::default()
        };
        self.storage
            .search_messages_filtered(q, &filter, 100)
            .unwrap_or_default()
    }

    /// Set auto-delete TTL (seconds; `0` disables) for a conversation and persist in SQLite.
    pub fn set_conv_auto_delete_ttl(&mut self, conv_id: &str, ttl_secs: i64) -> Result<()> {
        let clean_ttl = ttl_secs.max(0);
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.auto_delete_ttl_secs = clean_ttl;
        }
        self.storage.set_conversation_flags(
            conv_id,
            &ConversationFlagsUpdate {
                auto_delete_ttl_secs: Some(clean_ttl),
                ..Default::default()
            },
        )?;
        Ok(())
    }

    /// Purge all expired TTL ephemeral messages up to `Utc::now()` from SQLite and RAM.
    pub fn purge_expired_messages(&mut self) -> usize {
        self.purge_expired_messages_at(Utc::now().timestamp_millis())
    }

    /// Deterministic TTL sweep at an explicit timestamp `now_ms`.
    pub fn purge_expired_messages_at(&mut self, now_ms: i64) -> usize {
        let Ok(purged_ids) = self.storage.purge_expired_ttl_messages(now_ms) else {
            return 0;
        };
        if purged_ids.is_empty() {
            return 0;
        }
        let purged_set: HashSet<&str> = purged_ids.iter().map(|s| s.as_str()).collect();
        let mut affected_convs = Vec::new();
        for (cid, list) in &mut self.messages_by_conv {
            let before = list.len();
            list.retain(|m| !purged_set.contains(m.msg_id.as_str()));
            if list.len() != before {
                affected_convs.push(cid.clone());
            }
        }
        for cid in affected_convs {
            self.refresh_conversation_preview_after_change(&cid, None, false);
        }
        self.refresh_perf_metrics();
        purged_ids.len()
    }

    pub fn set_conversation_draft(&mut self, conv_id: &str, draft: &str) -> Result<()> {
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.draft_text = draft.to_string();
        }
        self.storage.update_conversation_draft(conv_id, draft)
    }

    pub fn toggle_conv_pin(&mut self, conv_id: &str) {
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.pinned = !c.pinned;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
    }

    pub fn toggle_conv_mute(&mut self, conv_id: &str) {
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.muted = !c.muted;
            let _ = self.storage.upsert_conversation(c);
        }
    }

    pub fn toggle_archive_conv(&mut self, conv_id: &str) {
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.archived = !c.archived;
            let _ = self.storage.upsert_conversation(c);
        }
    }

    pub fn toggle_mark_unread(&mut self, conv_id: &str) {
        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        meta.unread_marked = !meta.unread_marked;
        let marked = meta.unread_marked;
        let _ = self.storage.save_conversation_meta(conv_id, meta);
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            if marked && c.unread_count == 0 {
                c.unread_count = 1;
            } else if !marked {
                c.unread_count = 0;
            }
            let _ = self.storage.upsert_conversation(c);
        }
    }

    pub fn toggle_other_tab(&mut self, conv_id: &str) {
        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        meta.is_other_tab = !meta.is_other_tab;
        let _ = self.storage.save_conversation_meta(conv_id, meta);
    }

    pub fn set_hidden_chat_pin(&mut self, pin: &str) -> Result<()> {
        let clean = pin.trim();
        if clean.len() < 4 {
            bail!("Mã PIN ẩn trò chuyện phải có ít nhất 4 ký tự");
        }
        self.settings.hidden_chat_pin_hash = hash_hidden_pin(clean);
        self.save_settings()?;
        Ok(())
    }

    pub fn hide_conv_with_pin(&mut self, conv_id: &str, pin: &str) -> Result<()> {
        let clean = pin.trim();
        if clean.len() < 4 {
            bail!("Mã PIN ẩn trò chuyện phải có ít nhất 4 ký tự");
        }
        let h = hash_hidden_pin(clean);
        if self.settings.hidden_chat_pin_hash.is_empty() {
            self.settings.hidden_chat_pin_hash = h;
            self.save_settings()?;
        } else if self.settings.hidden_chat_pin_hash != h {
            bail!("Mã PIN không chính xác");
        }
        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        meta.hidden = true;
        self.storage.save_conversation_meta(conv_id, meta)?;
        Ok(())
    }

    pub fn unhide_conv(&mut self, conv_id: &str) -> Result<()> {
        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        meta.hidden = false;
        self.storage.save_conversation_meta(conv_id, meta)?;
        Ok(())
    }

    pub fn unlock_hidden_convs(&mut self, pin: &str) -> bool {
        if self.settings.hidden_chat_pin_hash.is_empty() {
            return false;
        }
        if hash_hidden_pin(pin) == self.settings.hidden_chat_pin_hash {
            self.hidden_convs_unlocked = true;
            true
        } else {
            false
        }
    }

    pub fn lock_hidden_convs(&mut self) {
        self.hidden_convs_unlocked = false;
    }

    pub fn delete_conversation(&mut self, conv_id: &str) -> Result<()> {
        self.storage.delete_conversation(conv_id)?;
        self.conversations.retain(|c| c.id != conv_id);
        self.messages_by_conv.remove(conv_id);
        self.conv_meta.remove(conv_id);
        self.typing_expiries.retain(|(cid, _), _| cid != conv_id);
        if self.active_conv_id.as_deref() == Some(conv_id) {
            self.active_conv_id = self.conversations.first().map(|c| c.id.clone());
            if let Some(next_id) = self.active_conv_id.clone() {
                let _ = self.select_conversation(&next_id);
            }
        }
        self.refresh_perf_metrics();
        Ok(())
    }

    pub fn set_conv_label(&mut self, conv_id: &str, label_id: Option<i32>) {
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.label_id = label_id;
            let _ = self.storage.upsert_conversation(c);
        }
        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        match label_id {
            Some(lid) => {
                if !meta.label_ids.contains(&lid) {
                    meta.label_ids.insert(0, lid);
                }
            }
            None => meta.label_ids.clear(),
        }
        let _ = self.storage.save_conversation_meta(conv_id, meta);
    }

    pub fn create_label(&mut self, name: &str, color_rgb: [u8; 3]) -> Result<ConvLabel> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            bail!("Tên thẻ phân loại không được để trống");
        }
        let next_id = self
            .labels
            .iter()
            .map(|l| l.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let lbl = ConvLabel {
            id: next_id,
            name: trimmed.to_string(),
            color_rgb,
        };
        self.storage.upsert_label(&lbl)?;
        self.labels.push(lbl.clone());
        Ok(lbl)
    }

    pub fn update_label(&mut self, id: i32, name: &str, color_rgb: [u8; 3]) -> Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            bail!("Tên thẻ phân loại không được để trống");
        }
        let lbl = self
            .labels
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| anyhow!("Không tìm thấy thẻ phân loại #{id}"))?;
        lbl.name = trimmed.to_string();
        lbl.color_rgb = color_rgb;
        self.storage.upsert_label(lbl)?;
        Ok(())
    }

    pub fn delete_label(&mut self, id: i32) -> Result<()> {
        self.storage.delete_label(id)?;
        self.labels.retain(|l| l.id != id);
        for c in &mut self.conversations {
            let meta = self.conv_meta.entry(c.id.clone()).or_default();
            let had_in_meta = meta.label_ids.contains(&id);
            if had_in_meta {
                meta.label_ids.retain(|&x| x != id);
                let _ = self.storage.save_conversation_meta(&c.id, meta);
            }
            if c.label_id == Some(id) {
                c.label_id = meta.label_ids.first().copied();
                let _ = self.storage.upsert_conversation(c);
            }
        }
        Ok(())
    }

    /// Multi-label toggle on a conversation (keeps both `conv_meta.label_ids` and primary `conv.label_id` synced).
    pub fn toggle_conv_label(&mut self, conv_id: &str, label_id: i32) -> Result<()> {
        let meta = self.conv_meta.entry(conv_id.to_string()).or_default();
        if meta.label_ids.contains(&label_id) {
            meta.label_ids.retain(|&x| x != label_id);
        } else {
            meta.label_ids.push(label_id);
        }
        let primary = meta.label_ids.first().copied();
        self.storage.save_conversation_meta(conv_id, meta)?;
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.label_id = primary;
            self.storage.upsert_conversation(c)?;
        }
        Ok(())
    }

    pub fn close_poll(&mut self, conv_id: &str, msg_id: &str) -> Result<()> {
        let mut updated_msg = None;
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                let p = m
                    .poll
                    .as_mut()
                    .ok_or_else(|| anyhow!("Tin nhắn không có bình chọn"))?;
                p.closed = true;
                self.storage.upsert_poll(p)?;
                updated_msg = Some(m.clone());
            }
        }
        if let Some(m) = updated_msg {
            self.storage.upsert_message(&m)?;
            return Ok(());
        }
        if let Some(mut m) = self.storage.get_message_by_id(msg_id)? {
            let p = m
                .poll
                .as_mut()
                .ok_or_else(|| anyhow!("Tin nhắn không có bình chọn"))?;
            p.closed = true;
            self.storage.upsert_poll(p)?;
            self.storage.upsert_message(&m)?;
            return Ok(());
        }
        bail!("Không tìm thấy bình chọn {msg_id}")
    }

    pub fn add_poll_option(&mut self, conv_id: &str, msg_id: &str, option_text: &str) -> Result<()> {
        let text = option_text.trim();
        if text.is_empty() {
            bail!("Nội dung lựa chọn không được để trống");
        }
        let mut updated_msg = None;
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                let p = m
                    .poll
                    .as_mut()
                    .ok_or_else(|| anyhow!("Tin nhắn không có bình chọn"))?;
                if p.closed {
                    bail!("Bình chọn đã đóng");
                }
                let next_idx = p.options.len();
                p.options.push(PollOption {
                    id: format!("opt_{next_idx}_{}", Utc::now().timestamp_millis()),
                    text: text.to_string(),
                    voter_ids: vec![],
                });
                self.storage.upsert_poll(p)?;
                updated_msg = Some(m.clone());
            }
        }
        if let Some(m) = updated_msg {
            self.storage.upsert_message(&m)?;
            return Ok(());
        }
        if let Some(mut m) = self.storage.get_message_by_id(msg_id)? {
            let p = m
                .poll
                .as_mut()
                .ok_or_else(|| anyhow!("Tin nhắn không có bình chọn"))?;
            if p.closed {
                bail!("Bình chọn đã đóng");
            }
            let next_idx = p.options.len();
            p.options.push(PollOption {
                id: format!("opt_{next_idx}_{}", Utc::now().timestamp_millis()),
                text: text.to_string(),
                voter_ids: vec![],
            });
            self.storage.upsert_poll(p)?;
            self.storage.upsert_message(&m)?;
            return Ok(());
        }
        bail!("Không tìm thấy bình chọn {msg_id}")
    }

    /// Resolve human-readable voter names per option (hides identities when `poll.anonymous == true`).
    pub fn poll_voters_display(&self, poll: &Poll) -> Vec<(String, Vec<String>)> {
        poll.options
            .iter()
            .map(|opt| {
                let names = if poll.anonymous {
                    vec![]
                } else {
                    opt.voter_ids
                        .iter()
                        .map(|uid| self.display_name_for_uid(uid))
                        .collect()
                };
                (opt.text.clone(), names)
            })
            .collect()
    }

    pub fn add_board_topic(
        &mut self,
        conv_id: &str,
        title: &str,
        body: &str,
        is_reminder: bool,
        reminder_ms: Option<i64>,
    ) -> Result<BoardTopic> {
        let t = title.trim();
        if t.is_empty() {
            bail!("Tiêu đề ghi chú / nhắc hẹn không được để trống");
        }
        let now = Utc::now().timestamp_millis();
        let topic = BoardTopic {
            id: format!("board_{now}_{}", rand::random::<u16>()),
            conv_id: conv_id.to_string(),
            title: t.to_string(),
            body: body.trim().to_string(),
            author_name: self.current_display_name(),
            is_reminder,
            reminder_ms: if is_reminder {
                Some(reminder_ms.unwrap_or(now + 3_600_000))
            } else {
                reminder_ms
            },
            created_ms: now,
        };
        self.storage.upsert_board_topic(&topic)?;
        self.board_topics.insert(0, topic.clone());
        Ok(topic)
    }

    pub fn delete_board_topic(&mut self, topic_id: &str) -> Result<()> {
        self.storage.delete_board_topic(topic_id)?;
        self.board_topics.retain(|t| t.id != topic_id);
        Ok(())
    }

    pub fn add_quick_message(&mut self, shortcut: &str, content: &str) -> Result<()> {
        let sc = if shortcut.starts_with('/') {
            shortcut.to_string()
        } else {
            format!("/{shortcut}")
        };
        let qm = QuickMessage {
            id: format!("qm_{}_{}", Utc::now().timestamp_millis(), rand::random::<u16>()),
            shortcut: sc,
            content: content.to_string(),
        };
        self.storage.upsert_quick_message(&qm)?;
        self.quick_messages.push(qm);
        Ok(())
    }

    pub fn update_quick_message(&mut self, id: &str, shortcut: &str, content: &str) -> Result<()> {
        let sc = if shortcut.starts_with('/') {
            shortcut.to_string()
        } else {
            format!("/{shortcut}")
        };
        let qm = self
            .quick_messages
            .iter_mut()
            .find(|q| q.id == id)
            .ok_or_else(|| anyhow!("Không tìm thấy tin nhắn nhanh {id}"))?;
        qm.shortcut = sc;
        qm.content = content.to_string();
        self.storage.upsert_quick_message(qm)?;
        Ok(())
    }

    pub fn delete_quick_message(&mut self, id: &str) {
        self.quick_messages.retain(|q| q.id != id);
        let _ = self.storage.delete_quick_message(id);
    }

    /// Return quick messages matching a typed `/shortcut` prefix for live composer autocomplete.
    pub fn matching_quick_messages(&self, prefix: &str) -> Vec<&QuickMessage> {
        let p = prefix.trim().to_ascii_lowercase();
        if !p.starts_with('/') {
            return vec![];
        }
        self.quick_messages
            .iter()
            .filter(|q| q.shortcut.to_ascii_lowercase().starts_with(&p))
            .collect()
    }

    pub fn add_friend_local_or_request(
        &mut self,
        user_id: &str,
        display_name: &str,
        phone: &str,
        intro_msg: &str,
        is_incoming: bool,
    ) -> Result<FriendRequest> {
        if user_id.trim().is_empty() {
            bail!("user_id không được để trống");
        }
        let now = Utc::now().timestamp_millis();
        let req = FriendRequest {
            user_id: user_id.to_string(),
            display_name: if display_name.trim().is_empty() {
                user_id.to_string()
            } else {
                display_name.trim().to_string()
            },
            avatar_url: String::new(),
            message: intro_msg.trim().to_string(),
            created_ms: now,
            is_incoming,
        };
        if !phone.trim().is_empty() {
            self.pending_request_phones
                .insert(user_id.to_string(), phone.trim().to_string());
        }
        self.storage.upsert_friend_request(&req)?;
        self.friend_requests.retain(|r| r.user_id != user_id);
        self.friend_requests.insert(0, req.clone());
        Ok(req)
    }

    /// Accept a friend request: deletes request from SQLite, upserts `Friend`, AND automatically
    /// creates/ensures a `Conversation` row so opening the chat works immediately.
    pub fn accept_friend_request(&mut self, user_id: &str) -> Result<Friend> {
        let req = self
            .friend_requests
            .iter()
            .position(|r| r.user_id == user_id)
            .map(|idx| self.friend_requests.remove(idx));
        self.storage.delete_friend_request(user_id)?;

        let now = Utc::now().timestamp_millis();
        let phone = self
            .pending_request_phones
            .remove(user_id)
            .unwrap_or_default();
        let (display_name, avatar_url) = match req {
            Some(r) => (r.display_name, r.avatar_url),
            None => (user_id.to_string(), String::new()),
        };

        let friend = Friend {
            user_id: user_id.to_string(),
            display_name: display_name.clone(),
            alias: None,
            phone,
            avatar_url: avatar_url.clone(),
            status_text: "Bạn mới trên Zalo".into(),
            is_online: true,
            last_online_ms: now,
            is_close_friend: false,
            is_blocked: false,
        };
        self.storage.upsert_friend(&friend)?;
        if let Some(existing) = self.friends.iter_mut().find(|f| f.user_id == user_id) {
            *existing = friend.clone();
        } else {
            self.friends.push(friend.clone());
        }

        if !self.conversations.iter().any(|c| c.id == user_id) {
            let conv = Conversation {
                id: user_id.to_string(),
                title: friend.effective_name().to_string(),
                avatar_url,
                is_group: false,
                is_cloud: false,
                is_online: true,
                pinned: false,
                muted: false,
                archived: false,
                e2ee_enabled: self.settings.e2ee_default_new_chats,
                unread_count: 0,
                label_id: None,
                last_message_preview: "Các bạn đã trở thành bạn bè trên Zalo".into(),
                last_message_sender: "Hệ thống".into(),
                last_message_time_ms: now,
                pinned_msg_id: None,
                typing_users: vec![],
                draft_text: String::new(),
                auto_delete_ttl_secs: 0,
            };
            self.storage.upsert_conversation(&conv)?;
            self.conversations.push(conv);
        }
        self.sort_contacts_and_groups();
        self.sort_conversations();
        self.refresh_perf_metrics();
        Ok(friend)
    }

    pub fn reject_friend_request(&mut self, user_id: &str) -> Result<()> {
        self.friend_requests.retain(|r| r.user_id != user_id);
        self.pending_request_phones.remove(user_id);
        self.storage.delete_friend_request(user_id)?;
        Ok(())
    }

    pub fn toggle_block_friend(&mut self, user_id: &str) -> Result<bool> {
        let currently_blocked = self
            .friends
            .iter()
            .find(|f| f.user_id == user_id)
            .map(|f| f.is_blocked)
            .unwrap_or_else(|| self.blocked_friends.iter().any(|f| f.user_id == user_id));
        let next_blocked = !currently_blocked;
        self.storage.set_friend_blocked(user_id, next_blocked)?;
        if let Some(f) = self.friends.iter_mut().find(|f| f.user_id == user_id) {
            f.is_blocked = next_blocked;
        }
        self.blocked_friends = self.storage.list_blocked_friends()?;
        self.sort_contacts_and_groups();
        Ok(next_blocked)
    }

    pub fn set_friend_alias(&mut self, user_id: &str, alias: Option<String>) -> Result<()> {
        let clean = alias
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let f = self
            .friends
            .iter_mut()
            .find(|f| f.user_id == user_id)
            .ok_or_else(|| anyhow!("Không tìm thấy bạn bè {user_id}"))?;
        f.alias = clean;
        let new_title = f.effective_name().to_string();
        self.storage.upsert_friend(f)?;
        if let Some(c) = self
            .conversations
            .iter_mut()
            .find(|c| c.id == user_id && !c.is_group && !c.is_cloud)
        {
            c.title = new_title;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_contacts_and_groups();
        self.sort_conversations();
        Ok(())
    }

    pub fn remove_friend(&mut self, user_id: &str) -> Result<()> {
        self.storage.delete_friend(user_id)?;
        self.friends.retain(|f| f.user_id != user_id);
        self.blocked_friends.retain(|f| f.user_id != user_id);
        self.friend_meta.remove(user_id);
        Ok(())
    }

    pub fn set_friend_is_oa(&mut self, user_id: &str, is_oa: bool) -> Result<()> {
        self.storage.set_friend_is_oa(user_id, is_oa)?;
        self.friend_meta.entry(user_id.to_string()).or_default().is_oa = is_oa;
        Ok(())
    }

    pub fn create_group_local(&mut self, name: &str, member_ids: Vec<String>) -> Result<String> {
        let now = Utc::now().timestamp_millis();
        let gid = format!("g_{now}");
        let my_uid = self.current_uid();
        let my_name = self.current_display_name();

        let mut members = vec![GroupMember {
            user_id: my_uid.clone(),
            display_name: my_name,
            avatar_url: String::new(),
            is_admin: true,
            is_creator: true,
            is_online: true,
        }];
        for uid in member_ids {
            if uid == my_uid || members.iter().any(|m| m.user_id == uid) {
                continue;
            }
            if let Some(f) = self.friends.iter().find(|f| f.user_id == uid) {
                members.push(GroupMember {
                    user_id: f.user_id.clone(),
                    display_name: f.effective_name().to_string(),
                    avatar_url: f.avatar_url.clone(),
                    is_admin: false,
                    is_creator: false,
                    is_online: f.is_online,
                });
            }
        }
        let is_e2ee = self.settings.e2ee_default_new_chats;
        let g = Group {
            group_id: gid.clone(),
            name: name.to_string(),
            avatar_url: String::new(),
            description: String::new(),
            creator_id: my_uid,
            member_count: members.len(),
            members,
            invite_link: Some(format!("https://zalo.me/g/{now}")),
            is_e2ee,
            version: 1,
            visibility: 0,
        };
        self.storage.upsert_group(&g)?;
        self.groups.push(g);

        let conv = Conversation {
            id: gid.clone(),
            title: name.to_string(),
            avatar_url: String::new(),
            is_group: true,
            is_cloud: false,
            is_online: true,
            pinned: false,
            muted: false,
            archived: false,
            e2ee_enabled: is_e2ee,
            unread_count: 0,
            label_id: None,
            last_message_preview: "Nhóm mới được tạo".into(),
            last_message_sender: "Hệ thống".into(),
            last_message_time_ms: now,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        };
        self.storage.upsert_conversation(&conv)?;
        self.conversations.push(conv);
        self.sort_contacts_and_groups();
        self.sort_conversations();
        if is_e2ee {
            let _ = self.create_group_session(&gid);
        }
        self.select_conversation(&gid)?;
        Ok(gid)
    }

    pub fn add_group_member(&mut self, group_id: &str, user_id: &str) -> Result<()> {
        let friend_info = self
            .friends
            .iter()
            .find(|f| f.user_id == user_id)
            .map(|f| (f.effective_name().to_string(), f.avatar_url.clone(), f.is_online));
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.group_id == group_id)
            .ok_or_else(|| anyhow!("Không tìm thấy nhóm {group_id}"))?;
        if !g.members.iter().any(|m| m.user_id == user_id) {
            let (dname, avatar_url, is_online) =
                friend_info.unwrap_or_else(|| (user_id.to_string(), String::new(), false));
            g.members.push(GroupMember {
                user_id: user_id.to_string(),
                display_name: dname,
                avatar_url,
                is_admin: false,
                is_creator: false,
                is_online,
            });
            g.member_count = g.members.len();
            g.version += 1;
            self.storage.upsert_group(g)?;
        }
        Ok(())
    }

    pub fn remove_group_member(&mut self, group_id: &str, user_id: &str) -> Result<()> {
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.group_id == group_id)
            .ok_or_else(|| anyhow!("Không tìm thấy nhóm {group_id}"))?;
        let before = g.members.len();
        g.members.retain(|m| m.user_id != user_id);
        if g.members.len() != before {
            g.member_count = g.members.len();
            g.version += 1;
            self.storage.upsert_group(g)?;
        }
        Ok(())
    }

    pub fn toggle_group_admin(&mut self, group_id: &str, user_id: &str) -> Result<bool> {
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.group_id == group_id)
            .ok_or_else(|| anyhow!("Không tìm thấy nhóm {group_id}"))?;
        let mem = g
            .members
            .iter_mut()
            .find(|m| m.user_id == user_id)
            .ok_or_else(|| anyhow!("Thành viên {user_id} không thuộc nhóm {group_id}"))?;
        mem.is_admin = !mem.is_admin;
        let is_admin = mem.is_admin;
        g.version += 1;
        self.storage.upsert_group(g)?;
        Ok(is_admin)
    }

    pub fn rename_group(&mut self, group_id: &str, new_name: &str) -> Result<()> {
        let clean = new_name.trim();
        if clean.is_empty() {
            bail!("Tên nhóm không được để trống");
        }
        if let Some(g) = self.groups.iter_mut().find(|g| g.group_id == group_id) {
            g.name = clean.to_string();
            g.version += 1;
            self.storage.upsert_group(g)?;
        }
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == group_id) {
            c.title = clean.to_string();
            self.storage.upsert_conversation(c)?;
        }
        self.sort_contacts_and_groups();
        self.sort_conversations();
        Ok(())
    }

    pub fn leave_group(&mut self, group_id: &str) -> Result<()> {
        self.storage.delete_group(group_id)?;
        self.groups.retain(|g| g.group_id != group_id);
        self.delete_conversation(group_id)?;
        Ok(())
    }

    pub fn regenerate_group_invite_link(&mut self, group_id: &str) -> Result<String> {
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.group_id == group_id)
            .ok_or_else(|| anyhow!("Không tìm thấy nhóm {group_id}"))?;
        let token: u64 = rand::random();
        let link = format!("https://zalo.me/g/{:012x}", token & 0xFFFF_FFFF_FFFF);
        g.invite_link = Some(link.clone());
        g.version += 1;
        self.storage.upsert_group(g)?;
        Ok(link)
    }

    pub fn create_todo_item(&mut self, title: &str, desc: &str, conv_id: Option<String>) -> Result<()> {
        let my_uid = self.current_uid();
        let now = Utc::now().timestamp_millis();
        self.create_todo_full(title, desc, vec![my_uid], Some(now + 86_400_000), 1, conv_id)?;
        Ok(())
    }

    pub fn create_todo_full(
        &mut self,
        title: &str,
        description: &str,
        assignee_ids: Vec<String>,
        due_ms: Option<i64>,
        priority: u8,
        conv_id: Option<String>,
    ) -> Result<TodoItem> {
        let trimmed = title.trim();
        if trimmed.is_empty() {
            bail!("Tiêu đề công việc không được để trống");
        }
        let now = Utc::now().timestamp_millis();
        let my_uid = self.current_uid();
        let assignees = if assignee_ids.is_empty() {
            vec![my_uid.clone()]
        } else {
            assignee_ids
        };
        let item = TodoItem {
            id: format!("todo_{now}_{}", rand::random::<u16>()),
            title: trimmed.to_string(),
            description: description.to_string(),
            creator_id: my_uid,
            assignee_ids: assignees,
            conv_id,
            due_ms,
            done: false,
            priority: priority.min(2),
            created_ms: now,
        };
        self.storage.upsert_todo(&item)?;
        self.todos.insert(0, item.clone());
        Ok(item)
    }

    pub fn update_todo(
        &mut self,
        id: &str,
        title: &str,
        description: &str,
        assignee_ids: Vec<String>,
        due_ms: Option<i64>,
        priority: u8,
    ) -> Result<()> {
        let trimmed = title.trim();
        if trimmed.is_empty() {
            bail!("Tiêu đề công việc không được để trống");
        }
        let item = self
            .todos
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| anyhow!("Không tìm thấy công việc {id}"))?;
        item.title = trimmed.to_string();
        item.description = description.to_string();
        if !assignee_ids.is_empty() {
            item.assignee_ids = assignee_ids;
        }
        item.due_ms = due_ms;
        item.priority = priority.min(2);
        self.storage.upsert_todo(item)?;
        Ok(())
    }

    pub fn toggle_todo_item(&mut self, id: &str) {
        if let Some(t) = self.todos.iter_mut().find(|t| t.id == id) {
            t.done = !t.done;
            let _ = self.storage.upsert_todo(t);
        }
    }

    pub fn delete_todo_item(&mut self, id: &str) {
        self.todos.retain(|t| t.id != id);
        let _ = self.storage.delete_todo(id);
    }

    pub fn global_search(&mut self, query: &str) -> Vec<SearchResult> {
        let q_trim = query.trim();
        if q_trim.is_empty() {
            self.search_results.clear();
            return vec![];
        }

        let t0 = Instant::now();
        let now = Utc::now().timestamp_millis();
        let mut ranked_entities: Vec<(i64, SearchResult)> = Vec::new();
        let mut matched_group_ids: HashSet<String> = HashSet::new();
        let mut matched_friend_ids: HashSet<String> = HashSet::new();

        for f in &self.friends {
            if let Some(score) = score_contact_match(
                q_trim,
                &f.display_name,
                f.alias.as_deref(),
                &f.phone,
                &[],
                f.last_online_ms,
                now,
            ) {
                matched_friend_ids.insert(f.user_id.clone());
                let snippet = match &f.alias {
                    Some(al) if !al.is_empty() && al != &f.display_name => {
                        if f.phone.is_empty() {
                            f.display_name.clone()
                        } else {
                            format!("{} • {}", f.display_name, f.phone)
                        }
                    }
                    _ => {
                        if !f.phone.is_empty() {
                            f.phone.clone()
                        } else {
                            f.status_text.clone()
                        }
                    }
                };
                ranked_entities.push((
                    score,
                    SearchResult {
                        kind: SearchResultKind::Friend,
                        id: f.user_id.clone(),
                        conv_id: f.user_id.clone(),
                        title: f.effective_name().to_string(),
                        snippet,
                        timestamp_ms: f.last_online_ms,
                    },
                ));
            }
        }

        for g in &self.groups {
            let member_names: Vec<&str> = g
                .members
                .iter()
                .map(|m| m.display_name.as_str())
                .collect();
            let conv_ts = self
                .conversations
                .iter()
                .find(|c| c.id == g.group_id)
                .map(|c| c.last_message_time_ms)
                .unwrap_or(0);
            if let Some(score) = score_contact_match(
                q_trim,
                &g.name,
                None,
                "",
                &member_names,
                conv_ts,
                now,
            ) {
                matched_group_ids.insert(g.group_id.clone());
                let snippet = if !g.description.is_empty() {
                    g.description.clone()
                } else {
                    format!("{} thành viên", g.member_count.max(g.members.len()))
                };
                ranked_entities.push((
                    score,
                    SearchResult {
                        kind: SearchResultKind::Group,
                        id: g.group_id.clone(),
                        conv_id: g.group_id.clone(),
                        title: g.name.clone(),
                        snippet,
                        timestamp_ms: conv_ts,
                    },
                ));
            }
        }

        for c in &self.conversations {
            if c.is_group && matched_group_ids.contains(&c.id) {
                continue;
            }
            if !c.is_group && matched_friend_ids.contains(&c.id) {
                continue;
            }
            if let Some(score) = score_contact_match(
                q_trim,
                &c.title,
                None,
                "",
                &[],
                c.last_message_time_ms,
                now,
            ) {
                ranked_entities.push((
                    score,
                    SearchResult {
                        kind: if c.is_group {
                            SearchResultKind::Group
                        } else {
                            SearchResultKind::Conversation
                        },
                        id: c.id.clone(),
                        conv_id: c.id.clone(),
                        title: c.title.clone(),
                        snippet: c.last_message_preview.clone(),
                        timestamp_ms: c.last_message_time_ms,
                    },
                ));
            }
        }

        ranked_entities.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.timestamp_ms.cmp(&a.1.timestamp_ms))
        });

        let mut out: Vec<SearchResult> = ranked_entities.into_iter().map(|(_, r)| r).collect();

        if let Ok(msg_hits) =
            self.storage
                .search_messages_filtered(q_trim, &SearchFilter::default(), 40)
        {
            out.extend(msg_hits);
        }

        self.perf.search_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        self.search_results = out.clone();
        out
    }

    /// Update Zalo domain (`zalo.me` / `zaloapp.com`) immediately and recreate `ZaloApiClient`.
    pub fn update_domain(&mut self, new_domain: &str) -> Result<()> {
        let dom = new_domain.trim();
        if dom.is_empty() {
            bail!("Tên miền máy chủ không được để trống");
        }
        let imei = self.api.imei();
        let hostname = self.api.computer_name();
        let proxy_opt = if self.settings.proxy_url.trim().is_empty() {
            None
        } else {
            Some(self.settings.proxy_url.as_str())
        };
        let new_api = ZaloApiClient::new_with_proxy(dom, imei, hostname, proxy_opt)?;
        if let Some(sess) = &mut self.session {
            sess.domain = dom.to_string();
            if !sess.is_demo {
                let _ = new_api.set_session_credentials(
                    sess.uid.clone(),
                    sess.zpw_sek.clone(),
                    sess.zpw_enk.clone(),
                    Some(sess.endpoints.clone()),
                    Some(sess.cookies.clone()),
                );
            }
            let _ = self.storage.save_session(sess);
        }
        new_api.set_send2me_id(self.session_meta.send2me_id.clone());
        self.api = new_api;
        self.settings.domain = dom.to_string();
        self.save_settings()?;
        Ok(())
    }

    /// Update HTTP/SOCKS proxy URL immediately and rebuild `ZaloApiClient` preserving credentials.
    pub fn update_proxy(&mut self, proxy_url: &str) -> Result<()> {
        let trimmed = proxy_url.trim();
        let imei = self.api.imei();
        let hostname = self.api.computer_name();
        let dom = self.settings.domain.clone();
        let proxy_opt = if trimmed.is_empty() { None } else { Some(trimmed) };
        let new_api = ZaloApiClient::new_with_proxy(&dom, imei, hostname, proxy_opt)?;
        if let Some(sess) = &self.session {
            if !sess.is_demo {
                let _ = new_api.set_session_credentials(
                    sess.uid.clone(),
                    sess.zpw_sek.clone(),
                    sess.zpw_enk.clone(),
                    Some(sess.endpoints.clone()),
                    Some(sess.cookies.clone()),
                );
            }
        }
        new_api.set_send2me_id(self.session_meta.send2me_id.clone());
        self.api = new_api;
        self.settings.proxy_url = trimmed.to_string();
        self.save_settings()?;
        Ok(())
    }

    /// Translate bilingual status text according to active UI language.
    pub fn bi_status(&self, vi: &str, en: &str) -> String {
        match self.settings.language {
            Language::Vietnamese => vi.to_string(),
            Language::English => en.to_string(),
        }
    }

    /// Refresh known status banner text when switching UI language.
    pub fn refresh_status_banner_for_language(&mut self) {
        if let Some(cur) = self.status_banner.as_deref() {
            if cur == "Đang chạy Demo Workspace — Đầy đủ tính năng Zalo Rust Linux"
                || cur == "Running Demo Workspace — Full Zalo Rust Linux feature set"
            {
                self.status_banner = Some(self.bi_status(
                    "Đang chạy Demo Workspace — Đầy đủ tính năng Zalo Rust Linux",
                    "Running Demo Workspace — Full Zalo Rust Linux feature set",
                ));
            }
        }
    }

    /// Toggle Linux XDG autostart (`~/.config/autostart/zalo-rust.desktop`) and persist settings.
    pub fn set_launch_on_startup(&mut self, enabled: bool) -> Result<()> {
        os_linux::set_autostart_enabled(enabled)?;
        self.settings.launch_on_startup = enabled;
        self.save_settings()?;
        Ok(())
    }

    /// Testable variant of `set_launch_on_startup` writing into a custom XDG config directory.
    pub fn set_launch_on_startup_in(
        &mut self,
        config_dir: &Path,
        enabled: bool,
    ) -> Result<PathBuf> {
        let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("zalo-rust"));
        let path = os_linux::set_autostart_enabled_in(config_dir, &bin, enabled)?;
        self.settings.launch_on_startup = enabled;
        self.save_settings()?;
        Ok(path)
    }

    /// Garbage-collect unreferenced cached files and empty folders using `zalo_native::zfile::ZWalker`.
    pub fn clean_cache_with_zwalker(&self) -> Result<(usize, u64)> {
        let cache_dir = self.data_dir.join("cache");
        if !cache_dir.exists() {
            std::fs::create_dir_all(&cache_dir)?;
        }

        let mut tracked_refs: HashSet<String> = HashSet::new();
        for msgs in self.messages_by_conv.values() {
            for m in msgs {
                if let Some(ref att) = m.attachment {
                    if let Some(ref lp) = att.local_path {
                        tracked_refs.insert(lp.clone());
                        if let Some(fname) = Path::new(lp).file_name().and_then(|s| s.to_str()) {
                            tracked_refs.insert(fname.to_string());
                        }
                    }
                    if let Some(ref th) = att.thumb_url {
                        tracked_refs.insert(th.clone());
                        if let Some(fname) = Path::new(th).file_name().and_then(|s| s.to_str()) {
                            tracked_refs.insert(fname.to_string());
                        }
                    }
                }
            }
        }

        let walker = ZWalker::new();
        let _ = walker.scan_directory_tracked(&cache_dir, &[]);
        let res = walker.delete_homeless_files_with_ignores(
            &cache_dir,
            &["*.lock".to_string()],
            &tracked_refs,
        )?;
        let _ = walker.delete_empty_folders_detailed(&cache_dir);
        Ok((res.deleted_files, res.freed_bytes))
    }

    fn accounts_registry_path(&self) -> PathBuf {
        self.root_data_dir.join("accounts_registry.json")
    }

    pub(crate) fn register_current_account(&self) {
        let Some(ref sess) = self.session else { return };
        if sess.uid.is_empty() {
            return;
        }
        let mut accounts = self.list_accounts();
        let entry = AccountProfile {
            uid: sess.uid.clone(),
            display_name: sess.profile.display_name.clone(),
            avatar_url: sess.profile.avatar_url.clone(),
            domain: sess.domain.clone(),
            is_demo: sess.is_demo,
            data_dir: self.data_dir.clone(),
        };
        if let Some(existing) = accounts.iter_mut().find(|a| a.uid == entry.uid) {
            *existing = entry;
        } else {
            accounts.push(entry);
        }
        let reg_path = self.accounts_registry_path();
        if let Some(parent) = reg_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&accounts) {
            let _ = std::fs::write(&reg_path, json);
        }
    }

    /// List all known local account profiles registered under this Zalo Rust installation.
    pub fn list_accounts(&self) -> Vec<AccountProfile> {
        let reg_path = self.accounts_registry_path();
        let mut list: Vec<AccountProfile> = std::fs::read_to_string(&reg_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if let Some(ref sess) = self.session {
            if !sess.uid.is_empty() && !list.iter().any(|a| a.uid == sess.uid) {
                list.push(AccountProfile {
                    uid: sess.uid.clone(),
                    display_name: sess.profile.display_name.clone(),
                    avatar_url: sess.profile.avatar_url.clone(),
                    domain: sess.domain.clone(),
                    is_demo: sess.is_demo,
                    data_dir: self.data_dir.clone(),
                });
            }
        }
        list
    }

    /// Switch active engine storage & state to another account's isolated SQLite database
    /// (preserving current theme/language settings).
    pub fn switch_account(&mut self, uid: &str) -> Result<()> {
        let clean_uid = uid.trim();
        if clean_uid.is_empty() {
            bail!("uid tài khoản không được để trống");
        }
        if let Some(h) = self.socket_handle.take() {
            h.shutdown();
        }
        self.ws_rx = None;
        self.api.clear_session();

        let preserved_theme = self.settings.theme;
        let preserved_lang = self.settings.language;

        let target_dir = self
            .list_accounts()
            .into_iter()
            .find(|a| a.uid == clean_uid)
            .map(|a| a.data_dir)
            .unwrap_or_else(|| {
                self.root_data_dir
                    .join("accounts")
                    .join(sanitize_account_dir_segment(clean_uid))
            });
        std::fs::create_dir_all(&target_dir)?;

        let db_path = target_dir.join("zalo_v26.db");
        let imei = self.api.imei();
        let new_storage = Arc::new(ZaloStorage::open(&db_path, &imei)?);

        self.clear_in_memory_user_state();
        self.data_dir = target_dir;
        self.storage = new_storage;
        self.settings = self.storage.load_settings().unwrap_or_default();
        self.settings.theme = preserved_theme;
        self.settings.language = preserved_lang;
        let _ = self.storage.save_settings(&self.settings);

        if let Ok(Some(saved)) = self.storage.load_session() {
            if let Some(ref dkey) = saved.dkey {
                if !dkey.trim().is_empty() {
                    self.storage.rekey_cipher(dkey);
                }
            }
            if !saved.is_demo {
                let _ = self.api.set_session_credentials(
                    saved.uid.clone(),
                    saved.zpw_sek.clone(),
                    saved.zpw_enk.clone(),
                    Some(saved.endpoints.clone()),
                    Some(saved.cookies.clone()),
                );
            }
            self.session_meta.send2me_id = self
                .storage
                .get_meta("session_send2me_id")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty());
            self.api
                .set_send2me_id(self.session_meta.send2me_id.clone());
            self.restore_or_init_e2ee_identity(&saved.uid)?;
            self.session = Some(saved);
            self.ensure_cloud_conversation()?;
            self.hydrate_from_storage()?;
        } else {
            self.e2ee = E2eeEngine::new("local");
            self.sticker_categories = default_sticker_categories();
        }

        self.perf.db_tables_count = self.storage.count_tables().unwrap_or(0);
        self.refresh_perf_metrics();
        Ok(())
    }

    pub(crate) fn clear_in_memory_user_state(&mut self) {
        self.session = None;
        self.qr_session = None;
        self.session_meta = SessionMeta::default();
        self.auth_expired = false;
        self.active_conv_id = None;
        self.conversations.clear();
        self.messages_by_conv.clear();
        self.friends.clear();
        self.blocked_friends.clear();
        self.friend_requests.clear();
        self.groups.clear();
        self.labels.clear();
        self.todos.clear();
        self.quick_messages.clear();
        self.board_topics.clear();
        self.search_results.clear();
        self.conv_meta.clear();
        self.friend_meta.clear();
        self.typing_expiries.clear();
        self.e2ee_conv_states.clear();
        self.e2ee_bundle_submitted = false;
        self.last_prepared_e2ee = None;
        self.recent_sticker_ids.clear();
        self.recent_emojis.clear();
        self.hidden_convs_unlocked = false;
        self.pending_request_phones.clear();
        self.status_banner = None;
        self.perf.ws_connected = false;
    }

    /// Clean logout: stops WebSocket, clears API cookies/credentials, wipes ALL in-memory
    /// user state & SQLite user tables via `storage.clear_user_data()` (preserving theme/language
    /// settings!), and resets `e2ee`.
    pub fn logout(&mut self) -> Result<()> {
        if let Some(h) = self.socket_handle.take() {
            h.shutdown();
        }
        self.ws_rx = None;
        self.api.clear_session();
        self.clear_in_memory_user_state();
        self.storage.clear_user_data()?;
        self.e2ee = E2eeEngine::new("local");
        self.sticker_categories = default_sticker_categories();
        self.refresh_perf_metrics();
        Ok(())
    }
}
