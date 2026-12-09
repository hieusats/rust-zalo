//! Chat timeline, message bubbles, composer bar (Emoji/Sticker/GIF/Voice/Mentions/Shortcuts),
//! Cloud of Me category filters, and Right Conversation Info Panel (3-tab Media/Files/Links,
//! Group Management, Board Notes/Reminders, Polls, Auto-delete TTL, Hide/Block/Delete).

use chrono::Utc;
use cpui::{Align, Color, FileDialog, IconName, Key, Side, Ui};
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::warn;

use zalo_core::e2ee_bridge::E2eeConvState;
use zalo_core::emoji::{suggest_emojis, QUICK_REACTIONS};
use zalo_core::features::extract_first_url;
use zalo_protocol::constants::{limits, msg_type};
use zalo_protocol::endpoints::ServiceDomain;
use zalo_protocol::models::*;

use crate::app::{
    emit_live_send_result, extract_sticker_image_url, AsyncEvent, CloudCategoryFilter,
    DownloadOpenMode, InfoMediaTab, ZaloCpuiApp, CLOUD_MAX_MSG_ID,
};
use crate::modals::HiddenPinMode;
use crate::theme::{
    bi, color_from_rgb, format_date_divider, format_due_date, format_full_time, format_short_time,
    local_day_key, status_dot, truncate_str, zalo_avatar_with_bitmap, ZaloColors,
};

struct OpenPhotoRequest {
    msg_id: Option<String>,
    local_path: Option<PathBuf>,
    remote_url: Option<String>,
    title: String,
}

impl ZaloCpuiApp {
    pub(crate) fn render_chat_area(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        let Some(conv) = self.engine.active_conversation().cloned() else {
            ui.column().fill().center().gap(8).children(|ui| {
                ui.heading(bi(
                    lang,
                    "Chào mừng đến với Zalo Rust CPUI trên Linux",
                    "Welcome to Zalo Rust CPUI on Linux",
                ));
                ui.text(bi(
                    lang,
                    "Chọn một hội thoại bên trái để bắt đầu nhắn tin tốc độ cao.",
                    "Select a conversation on the left to start messaging.",
                ))
                .muted();
            });
            return;
        };

        let mut react_action: Option<(String, String, String)> = None;
        let mut vote_action: Option<(String, String, String)> = None;
        let mut close_poll_action: Option<(String, String)> = None;
        let mut add_poll_opt_action: Option<(String, String, String)> = None;
        let mut view_voters_action: Option<Poll> = None;
        let mut recall_action: Option<(String, String)> = None;
        let mut delete_for_me_action: Option<(String, String)> = None;
        let mut star_action: Option<String> = None;
        let mut pin_action: Option<(String, bool)> = None;
        let mut retry_action: Option<String> = None;
        let mut open_photo: Option<OpenPhotoRequest> = None;
        let mut download_file_req: Option<(String, String, DownloadOpenMode, String)> = None;
        let mut play_voice_req: Option<(String, Option<String>, Option<String>)> = None;
        let mut ai_translate_req: Option<(String, String)> = None;
        let mut ai_voice2text_req: Option<(String, String)> = None;
        let mut forward_req: Option<Message> = None;
        let mut load_older_req = false;
        let mut trigger_send_now = false;
        let mut send_sticker_req: Option<StickerItem> = None;
        let mut send_gif_req: Option<(String, String)> = None;
        let mut relogin_req = false;
        let mut paste_image_png: Option<Vec<u8>> = None;
        let mut screenshot_req = false;
        let mut voice_record_toggle = false;
        let mut sync_empty_conv_req = false;
        let mut trigger_sync_now = false;

        let conv_ava_bmp =
            self.resolve_conv_avatar(&conv.id, &conv.avatar_url, conv.is_group, conv.is_cloud);
        let active_group = if conv.is_group {
            self.engine.groups.iter().find(|g| g.group_id == conv.id).cloned()
        } else {
            None
        };
        let is_live = self.is_live_session();

        let all_msgs = self.engine.active_messages().to_vec();
        let mut msg_thumbs: HashMap<String, cpui::Bitmap> = HashMap::new();
        let mut sender_avatars: HashMap<String, cpui::Bitmap> = HashMap::new();
        let photo_carousel = build_photo_carousel(&all_msgs);
        let max_auto_bytes = self
            .engine
            .settings
            .auto_download_media_mb
            .saturating_mul(1024 * 1024);

        let _ = self.cached_friend_avatar_urls();

        let mut sticker_urls_to_resolve: Vec<(String, i32)> = Vec::new();

        for m in &all_msgs {
            if !m.is_outgoing && !sender_avatars.contains_key(&m.from_uid) {
                let avatar_url = self
                    .friend_avatar_cache
                    .1
                    .get(&m.from_uid)
                    .cloned()
                    .or_else(|| {
                        active_group.as_ref().and_then(|g| {
                            g.members
                                .iter()
                                .find(|mem| mem.user_id == m.from_uid && !mem.avatar_url.is_empty())
                                .map(|mem| mem.avatar_url.clone())
                        })
                    });
                if let Some(url) = avatar_url {
                    if let Some(bmp) = self.get_or_fetch_remote_avatar(&url) {
                        sender_avatars.insert(m.from_uid.clone(), bmp);
                    }
                }
            }

            if is_sticker_msg_type(m.msg_type) {
                let direct_url = m
                    .attachment
                    .as_ref()
                    .and_then(|a| {
                        a.thumb_url
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .or_else(|| a.url.as_deref().filter(|s| !s.is_empty()))
                    })
                    .map(str::to_string);
                if let Some(url) = direct_url {
                    if let Some(bmp) = self.get_or_fetch_remote_image(&url) {
                        msg_thumbs.insert(m.msg_id.clone(), bmp);
                    }
                } else if let Some(ref sid_str) = m.sticker_id {
                    if let Some(cached_url) = self.sticker_url_cache.get(sid_str).cloned() {
                        if let Some(bmp) = self.get_or_fetch_remote_image(&cached_url) {
                            msg_thumbs.insert(m.msg_id.clone(), bmp);
                        }
                    } else if let Some(pack_url) = self
                        .engine
                        .sticker_categories
                        .iter()
                        .flat_map(|c| c.stickers.iter())
                        .find(|s| &s.id == sid_str)
                        .and_then(|s| s.url.clone())
                        .filter(|u| !u.is_empty())
                    {
                        self.sticker_url_cache.insert(sid_str.clone(), pack_url.clone());
                        if let Some(bmp) = self.get_or_fetch_remote_image(&pack_url) {
                            msg_thumbs.insert(m.msg_id.clone(), bmp);
                        }
                    } else if is_live && !self.inflight_stickers.contains(sid_str) {
                        if let Ok(sid_num) = sid_str.parse::<i32>() {
                            self.inflight_stickers.insert(sid_str.clone());
                            sticker_urls_to_resolve.push((sid_str.clone(), sid_num));
                        }
                    }
                }
            }

            if let Some(att) = &m.attachment {
                if is_inline_photo_type(m.msg_type) {
                    if let Some(lp) = &att.local_path {
                        if let Some(bmp) = self.get_or_load_thumb(lp) {
                            msg_thumbs.insert(m.msg_id.clone(), bmp);
                        }
                    } else {
                        let thumb_opt = att.thumb_url.as_deref().filter(|s| !s.is_empty());
                        let full_opt = att.url.as_deref().filter(|s| !s.is_empty());
                        if let Some(url) = thumb_opt.or(full_opt) {
                            let within_auto_limit = thumb_opt.is_some()
                                || att.size_bytes == 0
                                || att.size_bytes <= max_auto_bytes;
                            if within_auto_limit {
                                if let Some(bmp) = self.get_or_fetch_remote_image(url) {
                                    msg_thumbs.insert(m.msg_id.clone(), bmp);
                                }
                            } else if let Some(key) = crate::app::normalize_remote_media_url(url) {
                                if let Some(bmp) = self.thumb_cache.get(&key) {
                                    msg_thumbs.insert(m.msg_id.clone(), bmp);
                                }
                            }
                        }
                    }
                } else if m.msg_type == msg_type::VIDEO {
                    if let Some(th) = &att.thumb_url {
                        if let Some(bmp) = self.get_or_load_thumb(th) {
                            msg_thumbs.insert(m.msg_id.clone(), bmp);
                        }
                    }
                }
            }
        }

        for (sid_str, sid_num) in sticker_urls_to_resolve {
            let api = self.engine.api.clone();
            let tx = self.async_tx.clone();
            let w = ui.waker();
            self.rt.spawn(async move {
                let url = api
                    .call_encrypted_get(
                        ServiceDomain::Sticker,
                        "/api/message/sticker/sticker_detail",
                        &json!({ "sid": sid_num }),
                    )
                    .await
                    .ok()
                    .and_then(|v| extract_sticker_image_url(&v));
                let _ = tx.send(AsyncEvent::StickerDetailLoaded {
                    sticker_id: sid_str,
                    url,
                });
                w.wake();
            });
        }

        let pinned_msgs = self.cached_conv_ui(&conv.id).pinned_msgs.clone();
        let e2ee_state = self.engine.e2ee_state_for(&conv.id);
        let ws_connected = self.engine.perf.ws_connected;

        ui.column()
            .fill()
            .min_w(0)
            .overflow_hidden()
            .bg(colors.chat_bg)
            .children(|ui| {
            // 0. Optional inline dismissible Status / AuthExpired Banner (strictly inside chat pane top,
            // so left rail, sidebar, and bottom composer coordinates never move!)
            if let Some(banner) = self.engine.status_banner.clone() {
                let auth_exp = self.engine.auth_expired;
                let bg = if auth_exp {
                    colors.danger.alpha(0.14)
                } else {
                    colors.surface
                };
                ui.row()
                    .w_fill()
                    .bg(bg)
                    .border(1, if auth_exp { colors.danger } else { colors.border })
                    .px(12)
                    .py(4)
                    .gap(8)
                    .items_center()
                    .children(|ui| {
                        ui.icon(if auth_exp { IconName::Alert } else { IconName::Info })
                            .size(14)
                            .text_color(if auth_exp { colors.danger } else { colors.primary });
                        ui.text(&banner).text_size(12.0).truncate().w_fill();
                        if auth_exp
                            && ui
                                .button(bi(lang, "Đăng nhập lại", "Sign In Again"))
                                .small()
                                .primary()
                                .clicked()
                        {
                            relogin_req = true;
                        }
                        if ui
                            .button(bi(lang, "Đóng", "Dismiss"))
                            .icon(IconName::Close)
                            .icon_only()
                            .small()
                            .ghost()
                            .clicked()
                        {
                            self.engine.status_banner = None;
                        }
                    });
            }

            ui.column()
                .w_fill()
                .bg(colors.panel_bg)
                .border(1, colors.border)
                .px(14)
                .py(10)
                .gap(6)
                .children(|ui| {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        zalo_avatar_with_bitmap(
                            ui,
                            &conv.id,
                            &conv.title,
                            38.0,
                            conv.is_online,
                            conv.is_cloud,
                            conv_ava_bmp.as_ref(),
                            colors,
                        );
                        ui.column().w_fill().gap(2).children(|ui| {
                            ui.row().gap(8).items_center().children(|ui| {
                                ui.text(&conv.title).text_size(15.5).font_semibold().truncate();
                                if conv.e2ee_enabled {
                                    let e2ee_lbl = match e2ee_state {
                                        E2eeConvState::PendingHandshake => {
                                            bi(lang, "E2EE (Đang bắt tay...)", "E2EE (Handshake...)")
                                        }
                                        _ => "Signal E2EE",
                                    };
                                    let b = ui
                                        .button(e2ee_lbl)
                                        .icon(IconName::ShieldCheck)
                                        .small()
                                        .outline()
                                        .tooltip(self.engine.i18n.t(lang, "E2EE_VERIFY_TITLE"));
                                    if b.clicked() {
                                        self.modals.e2ee_modal_conv = Some(conv.id.clone());
                                        ui.open_dialog("e2ee_verify");
                                    }
                                }
                                if is_live {
                                    let dot_col = if ws_connected {
                                        colors.online
                                    } else {
                                        colors.warning
                                    };
                                    let (_, ws_resp) = ui
                                        .row()
                                        .gap(4)
                                        .items_center()
                                        .children_with_response(|ui| {
                                            status_dot(ui, dot_col, 7.0);
                                        });
                                    ui.tooltip(
                                        &ws_resp,
                                        if ws_connected {
                                            format!(
                                                "{} ({:.0} ms)",
                                                bi(lang, "WebSocket đã kết nối", "WebSocket connected"),
                                                self.engine.perf.ws_rtt_ms
                                            )
                                        } else {
                                            bi(lang, "Đang kết nối lại WebSocket...", "Reconnecting WebSocket...")
                                                .into()
                                        },
                                    );
                                }
                            });

                            let subtitle = if !conv.typing_users.is_empty() {
                                let names: Vec<String> = conv
                                    .typing_users
                                    .iter()
                                    .map(|u| self.engine.display_name_for_uid(u))
                                    .collect();
                                format!("{} {}", names.join(", "), self.engine.i18n.t(lang, "TYPING"))
                            } else if conv.is_cloud {
                                self.engine.i18n.t(lang, "CLOUD_HINT").to_string()
                            } else if conv.is_group {
                                let n = active_group
                                    .as_ref()
                                    .map(|g| g.member_count.max(g.members.len()))
                                    .unwrap_or(2);
                                format!("{n} {}", self.engine.i18n.t(lang, "MEMBERS"))
                            } else if conv.is_online {
                                self.engine.i18n.t(lang, "ONLINE").to_string()
                            } else {
                                self.engine.i18n.t(lang, "OFFLINE").to_string()
                            };
                            if !conv.typing_users.is_empty() {
                                ui.text(subtitle).text_sm().text_color(colors.primary);
                            } else {
                                ui.text(subtitle).text_sm().muted();
                            }
                        });

                        if !conv.is_cloud {
                            if ui
                                .button(self.engine.i18n.t(lang, "CALL_AUDIO"))
                                .icon(IconName::Phone)
                                .icon_only()
                                .ghost()
                                .tooltip(self.engine.i18n.t(lang, "CALL_AUDIO"))
                                .clicked()
                            {
                                let kind = if conv.is_group {
                                    CallKind::GroupAudio
                                } else {
                                    CallKind::Audio
                                };
                                self.start_call_and_sync(
                                    &conv.id,
                                    &conv.title,
                                    kind,
                                    vec![conv.id.clone()],
                                );
                            }
                            if ui
                                .button(self.engine.i18n.t(lang, "CALL_VIDEO"))
                                .icon(IconName::Video)
                                .icon_only()
                                .ghost()
                                .tooltip(self.engine.i18n.t(lang, "CALL_VIDEO"))
                                .clicked()
                            {
                                let kind = if conv.is_group {
                                    CallKind::GroupVideo
                                } else {
                                    CallKind::Video
                                };
                                self.start_call_and_sync(
                                    &conv.id,
                                    &conv.title,
                                    kind,
                                    vec![conv.id.clone()],
                                );
                            }
                        }

                        if ui
                            .button(bi(lang, "Tin nhắn sao", "Starred"))
                            .icon(IconName::Star)
                            .icon_only()
                            .ghost()
                            .tooltip(bi(lang, "Xem tin nhắn đã đánh dấu sao", "View starred messages"))
                            .clicked()
                        {
                            ui.open_dialog("starred_msgs");
                        }

                        if ui
                            .button(bi(lang, "Tìm trong chat", "Search in chat"))
                            .icon(IconName::Search)
                            .icon_only()
                            .ghost()
                            .tooltip(bi(lang, "Tìm trong hội thoại (Ctrl+F)", "Search in chat (Ctrl+F)"))
                            .clicked()
                        {
                            self.in_chat_search_open = !self.in_chat_search_open;
                            if self.in_chat_search_open {
                                self.focus_in_chat_search = true;
                            } else {
                                self.in_chat_search.clear();
                                self.in_chat_hits.clear();
                                self.highlighted_msg_id = None;
                            }
                        }

                        if !self.compact_mode
                            && ui
                                .button(bi(lang, "Thông tin", "Info"))
                                .icon(IconName::PanelRight)
                                .icon_only()
                                .ghost()
                                .tooltip(self.engine.i18n.t(lang, "INFO_PANEL_TITLE"))
                                .clicked()
                        {
                            self.show_info_panel = !self.show_info_panel;
                        }
                    });

                    if conv.is_cloud {
                        let filtered_msgs: Vec<&Message> = all_msgs
                            .iter()
                            .filter(|m| matches_cloud_filter(m, self.cloud_filter))
                            .collect();
                        let total_bytes: u64 = filtered_msgs
                            .iter()
                            .filter_map(|m| m.attachment.as_ref().map(|a| a.size_bytes))
                            .sum();
                        ui.row().w_fill().gap(4).items_center().flex_wrap().children(|ui| {
                            for (cf, lbl) in [
                                (CloudCategoryFilter::All, self.engine.i18n.t(lang, "FILTER_ALL")),
                                (CloudCategoryFilter::Photos, bi(lang, "Ảnh", "Photos")),
                                (CloudCategoryFilter::Files, bi(lang, "Tệp", "Files")),
                                (CloudCategoryFilter::Links, bi(lang, "Liên kết", "Links")),
                                (CloudCategoryFilter::Notes, bi(lang, "Ghi chú", "Notes")),
                            ] {
                                let b = ui.button(lbl).small();
                                let hit = if self.cloud_filter == cf {
                                    b.primary().clicked()
                                } else {
                                    b.ghost().clicked()
                                };
                                if hit {
                                    self.cloud_filter = cf;
                                }
                            }
                            ui.spacer();
                            ui.text(format_args!(
                                "{} {} • {}",
                                filtered_msgs.len(),
                                bi(lang, "mục", "items"),
                                zalo_native::zfile::format_bytes(total_bytes)
                            ))
                            .text_size(11.5)
                            .muted();
                            if ui
                                .button(if self.sync_in_progress {
                                    bi(lang, "Đang đồng bộ...", "Syncing...")
                                } else {
                                    bi(lang, "Đồng bộ tin nhắn", "Sync Messages")
                                })
                                .icon(IconName::Sync)
                                .small()
                                .outline()
                                .disabled(self.sync_in_progress)
                                .clicked()
                            {
                                trigger_sync_now = true;
                            }
                        });
                    }

                    if self.in_chat_search_open {
                        ui.row().w_fill().gap(6).items_center().children(|ui| {
                            let sr = ui
                                .text_input(&mut self.in_chat_search)
                                .placeholder(bi(
                                    lang,
                                    "Tìm toàn bộ lịch sử hội thoại (FTS5)...",
                                    "Search full conversation history (FTS5)...",
                                ))
                                .icon(IconName::Search)
                                .small()
                                .w_fill()
                                .response();
                            if std::mem::take(&mut self.focus_in_chat_search) {
                                ui.focus(&sr);
                            }
                            if sr.changed() {
                                self.in_chat_hits = self
                                    .engine
                                    .search_in_conversation(&conv.id, &self.in_chat_search);
                                self.in_chat_hit_idx = 0;
                                self.highlighted_msg_id =
                                    self.in_chat_hits.first().map(|h| h.id.clone());
                            }
                            if !self.in_chat_search.trim().is_empty() {
                                let total = self.in_chat_hits.len();
                                let cur = if total > 0 { self.in_chat_hit_idx + 1 } else { 0 };
                                ui.text(format!("{cur}/{total}")).text_sm().muted();
                                if ui
                                    .button(bi(lang, "Trước", "Prev"))
                                    .icon(IconName::ChevronUp)
                                    .icon_only()
                                    .small()
                                    .outline()
                                    .disabled(total == 0)
                                    .clicked()
                                {
                                    self.in_chat_hit_idx = if self.in_chat_hit_idx == 0 {
                                        total - 1
                                    } else {
                                        self.in_chat_hit_idx - 1
                                    };
                                    self.highlighted_msg_id = self
                                        .in_chat_hits
                                        .get(self.in_chat_hit_idx)
                                        .map(|h| h.id.clone());
                                }
                                if ui
                                    .button(bi(lang, "Sau", "Next"))
                                    .icon(IconName::ChevronDown)
                                    .icon_only()
                                    .small()
                                    .outline()
                                    .disabled(total == 0)
                                    .clicked()
                                {
                                    self.in_chat_hit_idx = (self.in_chat_hit_idx + 1) % total;
                                    self.highlighted_msg_id = self
                                        .in_chat_hits
                                        .get(self.in_chat_hit_idx)
                                        .map(|h| h.id.clone());
                                }
                            }
                            if ui
                                .button(bi(lang, "Đóng", "Close"))
                                .icon(IconName::Close)
                                .icon_only()
                                .small()
                                .ghost()
                                .clicked()
                            {
                                self.in_chat_search.clear();
                                self.in_chat_hits.clear();
                                self.highlighted_msg_id = None;
                                self.in_chat_search_open = false;
                            }
                        });
                    }
                });

            if !pinned_msgs.is_empty() {
                let show_count = if self.pinned_banner_expanded {
                    pinned_msgs.len()
                } else {
                    1
                };
                ui.column()
                    .w_fill()
                    .bg(colors.surface)
                    .border(1, colors.border)
                    .px(14)
                    .py(5)
                    .gap(4)
                    .children(|ui| {
                        for (pi, pinned) in pinned_msgs.iter().take(show_count).enumerate() {
                            ui.key(&pinned.msg_id, |ui| {
                                ui.row().w_fill().gap(8).items_center().children(|ui| {
                                    ui.icon(IconName::Pin).size(13).text_color(colors.primary);
                                    ui.text(format!(
                                        "{}:",
                                        self.engine.i18n.t(lang, "PIN")
                                    ))
                                    .font_semibold()
                                    .text_sm()
                                    .text_color(colors.primary);
                                    let (_, jump_r) = ui
                                        .row()
                                        .w_fill()
                                        .children_with_response(|ui| {
                                            ui.text(truncate_str(&pinned.content, 68))
                                                .text_sm()
                                                .truncate();
                                        });
                                    if jump_r.clicked() {
                                        self.highlighted_msg_id = Some(pinned.msg_id.clone());
                                    }
                                    if pi == 0 && pinned_msgs.len() > 1 {
                                        if ui
                                            .button(format!("+{}", pinned_msgs.len() - 1))
                                            .small()
                                            .outline()
                                            .clicked()
                                        {
                                            self.pinned_banner_expanded = !self.pinned_banner_expanded;
                                        }
                                    }
                                    if ui
                                        .button(self.engine.i18n.t(lang, "UNPIN"))
                                        .small()
                                        .ghost()
                                        .clicked()
                                    {
                                        pin_action = Some((pinned.msg_id.clone(), true));
                                    }
                                });
                            });
                        }
                    });
            }

            let filter_folded = zalo_storage::fold_vietnamese(&self.in_chat_search);
            let matched_ids: std::collections::HashSet<&str> = self
                .in_chat_hits
                .iter()
                .map(|h| h.id.as_str())
                .collect();

            let (_, scroll_resp) = ui
                .scroll()
                .fill()
                .stick_to_end()
                .p(14)
                .children_with_response(|ui| {
                    ui.column().w_fill().gap(8).children(|ui| {
                        if !all_msgs.is_empty() {
                            ui.row().w_fill().justify_center().children(|ui| {
                                if ui
                                    .button(bi(lang, "Tải tin nhắn cũ hơn", "Load older messages"))
                                    .icon(IconName::History)
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    load_older_req = true;
                                }
                            });
                        }

                        let mut prev_day: Option<(i32, u32, u32)> = None;
                        let mut prev_ts: i64 = 0;
                        let mut shown_count: usize = 0;

                        let visible_msgs: Vec<Message> = if conv.is_cloud {
                            all_msgs
                                .iter()
                                .filter(|m| matches_cloud_filter(m, self.cloud_filter))
                                .cloned()
                                .collect()
                        } else {
                            all_msgs.clone()
                        };
                        let timeline_entries = group_timeline_messages(&visible_msgs);

                        for entry in &timeline_entries {
                            let (first_m, last_m, entry_count) = match entry {
                                TimelineEntry::Single(m) => (*m, *m, 1usize),
                                TimelineEntry::PhotoGroup(g) => (g[0], g[g.len() - 1], g.len()),
                            };
                            shown_count += entry_count;

                            let cur_day = local_day_key(first_m.timestamp_ms);
                            if cur_day.is_some() && cur_day != prev_day {
                                prev_day = cur_day;
                                let day_lbl = format_date_divider(first_m.timestamp_ms, lang);
                                ui.row().w_fill().justify_center().py(4).children(|ui| {
                                    ui.row()
                                        .px(10)
                                        .py(2)
                                        .rounded_full()
                                        .bg(colors.surface)
                                        .border(1, colors.border)
                                        .children(|ui| {
                                            ui.text(day_lbl).text_size(11.0).muted();
                                        });
                                });
                            } else if prev_ts > 0
                                && first_m.timestamp_ms.saturating_sub(prev_ts)
                                    >= limits::THREAD_BREAK_MS
                            {
                                ui.row().w_fill().justify_center().py(2).children(|ui| {
                                    ui.text(format_short_time(first_m.timestamp_ms))
                                        .text_size(11.0)
                                        .muted();
                                });
                            }
                            prev_ts = last_m.timestamp_ms;

                            if let TimelineEntry::PhotoGroup(group_msgs) = entry {
                                let is_search_hit = !filter_folded.is_empty()
                                    && group_msgs.iter().any(|m| {
                                        matched_ids.contains(m.msg_id.as_str())
                                            || zalo_storage::fold_vietnamese(&m.content)
                                                .contains(&filter_folded)
                                    });
                                let is_highlighted = group_msgs.iter().any(|m| {
                                    self.highlighted_msg_id.as_deref() == Some(m.msg_id.as_str())
                                });
                                let any_failed = group_msgs
                                    .iter()
                                    .find(|m| m.status == msg_type::STATUS_FAIL)
                                    .copied();
                                let any_starred = group_msgs.iter().any(|m| m.is_starred);
                                let agg_reactions = self.engine.aggregated_reactions(last_m);
                                let group_key = format!("pg_{}", first_m.msg_id);
                                let grid_w = if self.compact_mode { 290.0 } else { 384.0 };
                                let bubble_max_w = if self.compact_mode { 320.0 } else { 416.0 };
                                let dims: Vec<(Option<u32>, Option<u32>)> = group_msgs
                                    .iter()
                                    .map(|gm| {
                                        if let Some(bmp) = msg_thumbs.get(&gm.msg_id) {
                                            let (bw, bh) = bmp.size();
                                            (Some(bw), Some(bh))
                                        } else if let Some(att) = &gm.attachment {
                                            (att.width, att.height)
                                        } else {
                                            (None, None)
                                        }
                                    })
                                    .collect();
                                let album_layout =
                                    compute_photo_group_layout(&dims, grid_w, self.compact_mode);
                                let user_caption = group_msgs.iter().find_map(|gm| {
                                    let trimmed = gm.content.trim();
                                    if is_photo_placeholder_text(trimmed) {
                                        return None;
                                    }
                                    let is_filename = gm
                                        .attachment
                                        .as_ref()
                                        .is_some_and(|a| a.name.trim() == trimmed);
                                    if is_filename {
                                        None
                                    } else {
                                        Some(trimmed)
                                    }
                                });
                                let count_label = format!(
                                    "{} {}",
                                    group_msgs.len(),
                                    bi(lang, "ảnh", "photos")
                                );

                                ui.key(&group_key, |ui| {
                                    let row = ui.row().w_fill().gap(8).items_start();
                                    let row = if first_m.is_outgoing {
                                        row.justify_end()
                                    } else {
                                        row.justify_start()
                                    };
                                    row.children(|ui| {
                                        if !first_m.is_outgoing {
                                            let sender_bmp =
                                                sender_avatars.get(&first_m.from_uid).or_else(
                                                    || {
                                                        (!conv.is_group)
                                                            .then_some(conv_ava_bmp.as_ref())
                                                            .flatten()
                                                    },
                                                );
                                            zalo_avatar_with_bitmap(
                                                ui,
                                                &first_m.from_uid,
                                                &first_m.sender_name,
                                                30.0,
                                                false,
                                                false,
                                                sender_bmp,
                                                colors,
                                            );
                                        }

                                        let bubble_bg = if is_highlighted {
                                            colors.highlight_bg
                                        } else if first_m.is_outgoing {
                                            colors.bubble_out
                                        } else {
                                            colors.bubble_in
                                        };
                                        let bubble_border = if is_highlighted || is_search_hit {
                                            colors.primary
                                        } else if any_failed.is_some() {
                                            colors.danger
                                        } else {
                                            colors.border
                                        };

                                        ui.column()
                                            .max_w(bubble_max_w)
                                            .min_w(0)
                                            .bg(bubble_bg)
                                            .border(
                                                if is_highlighted { 2 } else { 1 },
                                                bubble_border,
                                            )
                                            .rounded_lg()
                                            .px(10)
                                            .py(8)
                                            .gap(6)
                                            .children(|ui| {
                                                if !first_m.is_outgoing && conv.is_group {
                                                    ui.text(&first_m.sender_name)
                                                        .text_size(12.0)
                                                        .font_semibold()
                                                        .text_color(colors.primary);
                                                }

                                                if let Some(q) = &first_m.quote {
                                                    ui.column()
                                                        .w_fill()
                                                        .bg(colors.surface)
                                                        .border(1, colors.border)
                                                        .rounded_sm()
                                                        .px(8)
                                                        .py(4)
                                                        .gap(2)
                                                        .children(|ui| {
                                                            ui.text(&q.sender_name)
                                                                .text_size(11.5)
                                                                .font_semibold()
                                                                .text_color(colors.primary);
                                                            ui.text(truncate_str(&q.preview, 70))
                                                                .text_size(12.0)
                                                                .muted();
                                                        });
                                                }

                                                let header_muted = if first_m.is_outgoing {
                                                    colors.bubble_out_muted
                                                } else {
                                                    colors.text_secondary
                                                };
                                                if let Some(caption) = user_caption {
                                                    ui.row()
                                                        .w_fill()
                                                        .gap(6)
                                                        .items_center()
                                                        .justify_between()
                                                        .children(|ui| {
                                                            ui.text(caption).w_fill();
                                                            ui.text(&count_label)
                                                                .text_size(11.0)
                                                                .text_color(header_muted);
                                                        });
                                                } else {
                                                    ui.row()
                                                        .gap(4)
                                                        .items_center()
                                                        .children(|ui| {
                                                            ui.icon(IconName::Image)
                                                                .size(12)
                                                                .text_color(header_muted);
                                                            ui.text(&count_label)
                                                                .text_size(11.0)
                                                                .text_color(header_muted);
                                                        });
                                                }

                                                ui.column()
                                                    .gap(album_layout.spacing)
                                                    .children(|ui| {
                                                        for (ri, arow) in
                                                            album_layout.rows.iter().enumerate()
                                                        {
                                                            ui.key(ri, |ui| {
                                                                ui.row()
                                                                    .gap(album_layout.spacing)
                                                                    .items_center()
                                                                    .children(|ui| {
                                                                        for tile in &arow.tiles {
                                                                            let tm = group_msgs
                                                                                [tile.index];
                                                                            ui.key(
                                                                                &tm.msg_id,
                                                                                |ui| {
                                                                                    let att = tm
                                                                                        .attachment
                                                                                        .as_ref();
                                                                                    let remote_dl_url = att.and_then(|a| {
                                                                                        a.url
                                                                                            .as_deref()
                                                                                            .filter(|s| !s.is_empty())
                                                                                            .or_else(|| {
                                                                                                a.thumb_url
                                                                                                    .as_deref()
                                                                                                    .filter(|s| !s.is_empty())
                                                                                            })
                                                                                    });
                                                                                    let dl_name = att
                                                                                        .map(|a| {
                                                                                            if a.name.trim().is_empty() {
                                                                                                format!("{}.jpg", tm.msg_id)
                                                                                            } else {
                                                                                                a.name.clone()
                                                                                            }
                                                                                        })
                                                                                        .unwrap_or_else(|| {
                                                                                            format!("{}.jpg", tm.msg_id)
                                                                                        });
                                                                                    let tile_resp = if let Some(bmp) =
                                                                                        msg_thumbs.get(&tm.msg_id)
                                                                                    {
                                                                                        let (bw, bh) = bmp.size();
                                                                                        let (draw_w, draw_h, ox, oy) =
                                                                                            cover_fit_rect(
                                                                                                bw,
                                                                                                bh,
                                                                                                tile.width,
                                                                                                tile.height,
                                                                                            );
                                                                                        let (_, r) = ui
                                                                                            .stack()
                                                                                            .size(tile.width, tile.height)
                                                                                            .rounded_sm()
                                                                                            .overflow_hidden()
                                                                                            .bg(colors.surface)
                                                                                            .children_with_response(|ui| {
                                                                                                ui.image(bmp)
                                                                                                    .size(draw_w, draw_h)
                                                                                                    .offset(ox, oy);
                                                                                            });
                                                                                        r
                                                                                    } else {
                                                                                        let (_, r) = ui
                                                                                            .column()
                                                                                            .size(tile.width, tile.height)
                                                                                            .center()
                                                                                            .bg(colors.surface)
                                                                                            .border(1, colors.border)
                                                                                            .rounded_sm()
                                                                                            .overflow_hidden()
                                                                                            .children_with_response(|ui| {
                                                                                                ui.icon(IconName::Image)
                                                                                                    .size(22)
                                                                                                    .text_color(colors.text_secondary);
                                                                                            });
                                                                                        r
                                                                                    };
                                                                                    ui.tooltip(
                                                                                        &tile_resp,
                                                                                        bi(
                                                                                            lang,
                                                                                            "Bấm để xem ảnh lớn & trích xuất chữ OCR",
                                                                                            "Click to open Photo Viewer & OCR",
                                                                                        ),
                                                                                    );
                                                                                    if tile_resp.clicked() {
                                                                                        let local_p = att
                                                                                            .and_then(|a| a.local_path.as_deref())
                                                                                            .filter(|s| !s.is_empty());
                                                                                        let title = photo_display_title(local_p, &dl_name);
                                                                                        open_photo = Some(OpenPhotoRequest {
                                                                                            msg_id: Some(tm.msg_id.clone()),
                                                                                            local_path: local_p.map(PathBuf::from),
                                                                                            remote_url: remote_dl_url.map(str::to_string),
                                                                                            title,
                                                                                        });
                                                                                    }
                                                                                },
                                                                            );
                                                                        }
                                                                    });
                                                            });
                                                        }
                                                    });

                                                let footer_muted = if first_m.is_outgoing {
                                                    colors.bubble_out_muted
                                                } else {
                                                    colors.text_secondary
                                                };
                                                ui.row()
                                                    .w_fill()
                                                    .gap(5)
                                                    .items_center()
                                                    .flex_wrap()
                                                    .children(|ui| {
                                                        let t_resp = ui
                                                            .text(format_short_time(
                                                                last_m.timestamp_ms,
                                                            ))
                                                            .text_size(11.0)
                                                            .text_color(footer_muted)
                                                            .response();
                                                        ui.tooltip(
                                                            &t_resp,
                                                            format_full_time(last_m.timestamp_ms),
                                                        );

                                                        if last_m.e2ee_status == msg_type::E2EE {
                                                            ui.icon(IconName::Lock)
                                                                .size(11)
                                                                .text_color(colors.e2ee);
                                                        }
                                                        if any_starred {
                                                            ui.icon(IconName::Star)
                                                                .size(11)
                                                                .text_color(colors.star);
                                                        }
                                                        if first_m.is_outgoing {
                                                            if let Some(failed_m) = any_failed {
                                                                ui.text(bi(
                                                                    lang,
                                                                    "Gửi lỗi",
                                                                    "Failed",
                                                                ))
                                                                .text_size(10.5)
                                                                .text_color(colors.danger);
                                                                if ui
                                                                    .button(
                                                                        self.engine
                                                                            .i18n
                                                                            .t(lang, "RETRY"),
                                                                    )
                                                                    .icon(IconName::Refresh)
                                                                    .small()
                                                                    .outline()
                                                                    .clicked()
                                                                {
                                                                    retry_action =
                                                                        Some(failed_m.msg_id.clone());
                                                                }
                                                            } else {
                                                                let st_lbl = match last_m.status {
                                                                    msg_type::STATUS_SEEN
                                                                    | msg_type::STATUS_READ => {
                                                                        bi(lang, "Đã xem", "Seen")
                                                                    }
                                                                    msg_type::STATUS_DELIVERED => {
                                                                        bi(
                                                                            lang,
                                                                            "Đã nhận",
                                                                            "Delivered",
                                                                        )
                                                                    }
                                                                    _ => {
                                                                        bi(lang, "Đã gửi", "Sent")
                                                                    }
                                                                };
                                                                ui.text(st_lbl)
                                                                    .text_size(10.5)
                                                                    .text_color(footer_muted);
                                                            }
                                                        }

                                                        for (ri, (icon, cnt, mine)) in
                                                            agg_reactions.iter().enumerate()
                                                        {
                                                            ui.key(ri, |ui| {
                                                                let btn = ui
                                                                    .button(format!(
                                                                        "{icon} {cnt}"
                                                                    ))
                                                                    .small();
                                                                let hit = if *mine {
                                                                    btn.primary().clicked()
                                                                } else {
                                                                    btn.outline().clicked()
                                                                };
                                                                if hit {
                                                                    react_action = Some((
                                                                        last_m.msg_id.clone(),
                                                                        last_m.cli_msg_id.clone(),
                                                                        icon.clone(),
                                                                    ));
                                                                }
                                                            });
                                                        }

                                                        ui.spacer();
                                                        let more = ui
                                                            .button("⋯")
                                                            .small()
                                                            .ghost()
                                                            .tooltip(bi(
                                                                lang,
                                                                "Tùy chọn nhóm ảnh",
                                                                "Photo album actions",
                                                            ))
                                                            .response();
                                                        ui.popover(&more)
                                                            .align(Align::End)
                                                            .children(|ui| {
                                                                ui.row()
                                                                    .w_fill()
                                                                    .gap(2)
                                                                    .items_center()
                                                                    .justify_between()
                                                                    .children(|ui| {
                                                                        for emo in QUICK_REACTIONS {
                                                                            if ui
                                                                                .button(*emo)
                                                                                .small()
                                                                                .ghost()
                                                                                .clicked()
                                                                            {
                                                                                react_action =
                                                                                    Some((
                                                                                        last_m
                                                                                            .msg_id
                                                                                            .clone(),
                                                                                        last_m
                                                                                            .cli_msg_id
                                                                                            .clone(),
                                                                                        (*emo)
                                                                                            .to_string(),
                                                                                    ));
                                                                                ui.close_popover();
                                                                            }
                                                                        }
                                                                    });
                                                                ui.menu_separator();
                                                                ui.column().w_fill().gap(0).children(|ui| {
                                                                    if ui
                                                                        .menu_item(self.engine.i18n.t(lang, "REPLY"))
                                                                        .icon(IconName::Quote)
                                                                        .clicked()
                                                                    {
                                                                        self.reply_quote = Some(QuoteRef {
                                                                            msg_id: last_m.msg_id.clone(),
                                                                            cli_msg_id: last_m.cli_msg_id.clone(),
                                                                            from_uid: last_m.from_uid.clone(),
                                                                            sender_name: last_m.sender_name.clone(),
                                                                            preview: count_label.clone(),
                                                                            msg_type: last_m.msg_type,
                                                                            ts_ms: last_m.timestamp_ms,
                                                                        });
                                                                    }
                                                                    if ui
                                                                        .menu_item(self.engine.i18n.t(lang, "FORWARD"))
                                                                        .icon(IconName::Share)
                                                                        .clicked()
                                                                    {
                                                                        forward_req = Some(last_m.clone());
                                                                    }
                                                                    if ui
                                                                        .menu_item(if last_m.is_starred {
                                                                            self.engine.i18n.t(lang, "UNSTAR")
                                                                        } else {
                                                                            self.engine.i18n.t(lang, "STAR")
                                                                        })
                                                                        .icon(IconName::Star)
                                                                        .clicked()
                                                                    {
                                                                        star_action = Some(last_m.msg_id.clone());
                                                                    }
                                                                    if ui
                                                                        .menu_item(if last_m.is_pinned {
                                                                            self.engine.i18n.t(lang, "UNPIN")
                                                                        } else {
                                                                            self.engine.i18n.t(lang, "PIN")
                                                                        })
                                                                        .icon(IconName::Pin)
                                                                        .clicked()
                                                                    {
                                                                        pin_action = Some((last_m.msg_id.clone(), last_m.is_pinned));
                                                                    }
                                                                    ui.menu_separator();
                                                                    if ui
                                                                        .menu_item(bi(lang, "Xóa chỉ ở phía tôi", "Delete for me"))
                                                                        .icon(IconName::Trash)
                                                                        .clicked()
                                                                    {
                                                                        delete_for_me_action = Some((
                                                                            last_m.msg_id.clone(),
                                                                            last_m.cli_msg_id.clone(),
                                                                        ));
                                                                    }
                                                                    if last_m.is_outgoing
                                                                        && ui
                                                                            .menu_item(self.engine.i18n.t(lang, "RECALL"))
                                                                            .icon(IconName::Undo)
                                                                            .danger()
                                                                            .clicked()
                                                                    {
                                                                        recall_action = Some((
                                                                            last_m.msg_id.clone(),
                                                                            last_m.cli_msg_id.clone(),
                                                                        ));
                                                                    }
                                                                });
                                                            });
                                                    });
                                            });
                                    });
                                });
                                continue;
                            }

                            let m = first_m;
                            let is_search_hit = !filter_folded.is_empty()
                                && (matched_ids.contains(m.msg_id.as_str())
                                    || zalo_storage::fold_vietnamese(&m.content)
                                        .contains(&filter_folded));
                            let is_highlighted =
                                self.highlighted_msg_id.as_deref() == Some(m.msg_id.as_str());

                            let agg_reactions = self.engine.aggregated_reactions(m);

                            ui.key(&m.msg_id, |ui| {
                                let row = ui.row().w_fill().gap(8).items_start();
                                let row = if m.is_outgoing {
                                    row.justify_end()
                                } else {
                                    row.justify_start()
                                };
                                row.children(|ui| {
                                    if !m.is_outgoing {
                                        let sender_bmp = sender_avatars.get(&m.from_uid).or_else(|| {
                                            (!conv.is_group)
                                                .then_some(conv_ava_bmp.as_ref())
                                                .flatten()
                                        });
                                        zalo_avatar_with_bitmap(
                                            ui,
                                            &m.from_uid,
                                            &m.sender_name,
                                            30.0,
                                            false,
                                            false,
                                            sender_bmp,
                                            colors,
                                        );
                                    }

                                    let bubble_bg = if is_highlighted {
                                        colors.highlight_bg
                                    } else if m.is_outgoing {
                                        colors.bubble_out
                                    } else {
                                        colors.bubble_in
                                    };
                                    let bubble_border = if is_highlighted || is_search_hit {
                                        colors.primary
                                    } else if m.status == msg_type::STATUS_FAIL {
                                        colors.danger
                                    } else {
                                        colors.border
                                    };
                                    let bubble_max_w = if self.compact_mode { 330.0 } else { 440.0 };

                                    ui.column()
                                        .max_w(bubble_max_w)
                                        .min_w(0)
                                        .bg(bubble_bg)
                                        .border(if is_highlighted { 2 } else { 1 }, bubble_border)
                                        .rounded_lg()
                                        .px(12)
                                        .py(8)
                                        .gap(5)
                                        .children(|ui| {
                                            if !m.is_outgoing && conv.is_group {
                                                ui.text(&m.sender_name)
                                                    .text_size(12.0)
                                                    .font_semibold()
                                                    .text_color(colors.primary);
                                            }

                                            if let Some(q) = &m.quote {
                                                ui.column()
                                                    .w_fill()
                                                    .bg(colors.surface)
                                                    .border(1, colors.border)
                                                    .rounded_sm()
                                                    .px(8)
                                                    .py(4)
                                                    .gap(2)
                                                    .children(|ui| {
                                                        ui.text(&q.sender_name)
                                                            .text_size(11.5)
                                                            .font_semibold()
                                                            .text_color(colors.primary);
                                                        ui.text(truncate_str(&q.preview, 70))
                                                            .text_size(12.0)
                                                            .muted();
                                                    });
                                            }

                                            if m.is_recalled {
                                                ui.text(self.engine.i18n.t(lang, "RECALLED_MSG"))
                                                    .italic()
                                                    .muted();
                                            } else if is_sticker_msg_type(m.msg_type) {
                                                if let Some(bmp) = msg_thumbs.get(&m.msg_id) {
                                                    let (bw, bh) = bmp.size();
                                                    let (sw, sh) =
                                                        inline_photo_display_size(bw, bh, 120.0, 120.0);
                                                    ui.row()
                                                        .size(sw, sh)
                                                        .rounded_sm()
                                                        .overflow_hidden()
                                                        .children(|ui| {
                                                            ui.image(bmp).size(sw, sh);
                                                        });
                                                } else {
                                                    ui.text(&m.content).text_size(22.0).font_semibold();
                                                }
                                            } else if m.msg_type == msg_type::VOICE {
                                                let playing = self.playing_voice_id.as_deref() == Some(m.msg_id.as_str());
                                                let dur = m.attachment.as_ref().and_then(|a| a.duration_secs).unwrap_or(10).max(1);
                                                let elapsed = if playing {
                                                    self.engine.audio_player.elapsed_secs()
                                                } else {
                                                    0.0
                                                };
                                                let prog = if playing {
                                                    (elapsed / dur as f64).clamp(0.05, 1.0)
                                                } else {
                                                    0.0
                                                };
                                                ui.row().gap(8).items_center().children(|ui| {
                                                    if ui
                                                        .button(if playing { "Stop" } else { "Play" })
                                                        .icon(if playing { IconName::Stop } else { IconName::Play })
                                                        .icon_only()
                                                        .primary()
                                                        .small()
                                                        .clicked()
                                                    {
                                                        play_voice_req = Some((
                                                            m.msg_id.clone(),
                                                            m.attachment.as_ref().and_then(|a| a.local_path.clone()),
                                                            m.attachment.as_ref().and_then(|a| a.url.clone()),
                                                        ));
                                                    }
                                                    ui.progress(prog).w(140);
                                                    let cur_s = elapsed.floor() as u32;
                                                    ui.text(if playing {
                                                        format!("{}:{:02} / {}:{:02}", cur_s / 60, cur_s % 60, dur / 60, dur % 60)
                                                    } else {
                                                        format!("{}:{:02} Audio", dur / 60, dur % 60)
                                                    })
                                                    .text_sm()
                                                    .muted();
                                                });
                                                if let Some(tr) = self.ai_transcripts.get(&m.msg_id) {
                                                    ui.card().w_fill().p(6).children(|ui| {
                                                        ui.text(format!("AI Voice2Text: {tr}")).text_size(12.0).muted();
                                                    });
                                                }
                                            } else if m.msg_type == msg_type::CONTACT {
                                                ui.row().gap(8).items_center().bg(colors.surface).p(8).rounded_md().children(|ui| {
                                                    ui.icon(IconName::User).size(20).text_color(colors.primary);
                                                    ui.column().gap(2).children(|ui| {
                                                        ui.text(bi(lang, "Danh thiếp Zalo", "Zalo Contact Card"))
                                                            .text_size(11.0)
                                                            .text_color(colors.primary)
                                                            .font_semibold();
                                                        ui.text(&m.content).text_sm().font_semibold();
                                                    });
                                                });
                                            } else if m.msg_type == msg_type::LOCATION {
                                                let map_url = m
                                                    .attachment
                                                    .as_ref()
                                                    .and_then(|a| a.url.clone())
                                                    .unwrap_or_default();
                                                let (_, loc_r) = ui
                                                    .row()
                                                    .gap(8)
                                                    .items_center()
                                                    .bg(colors.surface)
                                                    .p(8)
                                                    .rounded_md()
                                                    .children_with_response(|ui| {
                                                        ui.icon(IconName::MapPin).size(20).text_color(colors.danger);
                                                        ui.column().gap(2).children(|ui| {
                                                            ui.text(bi(lang, "Vị trí được chia sẻ", "Shared Location"))
                                                                .text_size(11.0)
                                                                .text_color(colors.primary)
                                                                .font_semibold();
                                                            ui.text(&m.content).text_sm();
                                                        });
                                                    });
                                                if loc_r.clicked() && !map_url.is_empty() {
                                                    let _ = zalo_native::zfile::open_with_system(&map_url);
                                                }
                                            } else if let Some(poll) = &m.poll {
                                                ui.row().gap(6).items_center().children(|ui| {
                                                    ui.icon(IconName::ListOrdered).size(16).text_color(colors.primary);
                                                    ui.text(&poll.question).font_semibold().w_fill();
                                                    if poll.closed {
                                                        ui.badge(bi(lang, "Đã đóng", "Closed"));
                                                    }
                                                });
                                                let total_votes: usize =
                                                    poll.options.iter().map(|o| o.voter_ids.len()).sum();
                                                for opt in &poll.options {
                                                    let ratio = if total_votes > 0 {
                                                        opt.voter_ids.len() as f64 / total_votes as f64
                                                    } else {
                                                        0.0
                                                    };
                                                    ui.key(&opt.id, |ui| {
                                                        let (_, opt_resp) = ui
                                                            .row()
                                                            .w_fill()
                                                            .min_w(0)
                                                            .px(8)
                                                            .py(5)
                                                            .gap(6)
                                                            .items_center()
                                                            .bg(colors.surface)
                                                            .border(1, colors.border)
                                                            .rounded_md()
                                                            .hover(|s| {
                                                                if poll.closed {
                                                                    s
                                                                } else {
                                                                    s.border(1, colors.primary)
                                                                }
                                                            })
                                                            .children_with_response(|ui| {
                                                                ui.text(&opt.text).text_sm().w_fill();
                                                                ui.text(format!(
                                                                    "{} {} ({:.0}%)",
                                                                    opt.voter_ids.len(),
                                                                    bi(lang, "phiếu", "votes"),
                                                                    ratio * 100.0
                                                                ))
                                                                .text_size(11.0)
                                                                .muted();
                                                            });
                                                        if !poll.closed && opt_resp.clicked() {
                                                            vote_action = Some((
                                                                m.msg_id.clone(),
                                                                poll.id.clone(),
                                                                opt.id.clone(),
                                                            ));
                                                        }
                                                        ui.progress(ratio).w_fill();
                                                    });
                                                }
                                                if !poll.closed {
                                                    let opt_buf = self
                                                        .poll_new_opt_inputs
                                                        .entry(m.msg_id.clone())
                                                        .or_default();
                                                    ui.row().w_fill().gap(4).items_center().children(|ui| {
                                                        let sub = ui
                                                            .text_input(opt_buf)
                                                            .placeholder(bi(lang, "Thêm lựa chọn...", "Add option..."))
                                                            .small()
                                                            .w_fill()
                                                            .submitted();
                                                        let add_hit = ui
                                                            .button(bi(lang, "Thêm", "Add"))
                                                            .icon(IconName::Plus)
                                                            .small()
                                                            .outline()
                                                            .disabled(opt_buf.trim().is_empty())
                                                            .clicked();
                                                        if (sub && !opt_buf.trim().is_empty()) || add_hit {
                                                            let txt = opt_buf.trim().to_string();
                                                            opt_buf.clear();
                                                            add_poll_opt_action =
                                                                Some((m.msg_id.clone(), poll.id.clone(), txt));
                                                        }
                                                    });
                                                }
                                                ui.row().w_fill().gap(6).flex_wrap().children(|ui| {
                                                    if ui
                                                        .button(bi(lang, "Xem người chọn", "View Voters"))
                                                        .icon(IconName::Users)
                                                        .small()
                                                        .ghost()
                                                        .clicked()
                                                    {
                                                        view_voters_action = Some(poll.clone());
                                                    }
                                                    if !poll.closed
                                                        && ui
                                                            .button(bi(lang, "Đóng bình chọn", "Close Poll"))
                                                            .icon(IconName::Lock)
                                                            .small()
                                                            .ghost()
                                                            .clicked()
                                                    {
                                                        close_poll_action =
                                                            Some((m.msg_id.clone(), poll.id.clone()));
                                                    }
                                                });
                                            } else {
                                                if !m.mentions.is_empty() {
                                                    ui.flow().gap(4).children(|ui| {
                                                        for mn in &m.mentions {
                                                            ui.badge(format!("@{}", mn.display_name)).primary();
                                                        }
                                                    });
                                                }

                                                let hide_photo_placeholder =
                                                    is_inline_photo_type(m.msg_type)
                                                        && m.attachment.is_some()
                                                        && is_photo_placeholder_text(&m.content);
                                                if !m.content.is_empty() && !hide_photo_placeholder {
                                                    ui.text(&m.content);
                                                }

                                                let detected_url = m
                                                    .attachment
                                                    .as_ref()
                                                    .filter(|a| a.mime_type == "text/uri-list")
                                                    .and_then(|a| a.url.clone())
                                                    .or_else(|| extract_first_url(&m.content));
                                                if let Some(url) = detected_url {
                                                    let card_bg = if m.is_outgoing {
                                                        colors.bubble_out_card
                                                    } else {
                                                        colors.surface
                                                    };
                                                    let parsed_meta = self.link_previews.get(&m.msg_id);
                                                    let (_, link_resp) = ui
                                                        .column()
                                                        .w_fill()
                                                        .bg(card_bg)
                                                        .border(1, colors.border)
                                                        .rounded_md()
                                                        .p(8)
                                                        .gap(3)
                                                        .children_with_response(|ui| {
                                                            ui.row().gap(4).items_center().children(|ui| {
                                                                ui.icon(IconName::Link)
                                                                    .size(13)
                                                                    .text_color(colors.link_text);
                                                                ui.text(
                                                                    parsed_meta
                                                                        .map(|(t, _)| t.as_str())
                                                                        .filter(|t| !t.is_empty())
                                                                        .unwrap_or_else(|| {
                                                                            bi(lang, "Liên kết xem trước", "Link Preview")
                                                                        }),
                                                                )
                                                                .text_size(12.0)
                                                                .font_semibold()
                                                                .text_color(colors.link_text);
                                                            });
                                                            if let Some((_, desc)) = parsed_meta {
                                                                if !desc.is_empty() {
                                                                    ui.text(truncate_str(desc, 90))
                                                                        .text_size(11.5)
                                                                        .muted();
                                                                }
                                                            }
                                                            ui.text(&url)
                                                                .text_size(11.5)
                                                                .text_color(colors.link_text)
                                                                .truncate();
                                                        });
                                                    if link_resp.clicked() {
                                                        let _ = zalo_native::zfile::open_with_system(&url);
                                                    }
                                                }

                                                if let Some(att) = &m.attachment {
                                                    if att.mime_type == "text/uri-list" {
                                                    } else if is_inline_photo_type(m.msg_type) {
                                                        let remote_dl_url = att
                                                            .url
                                                            .as_deref()
                                                            .filter(|s| !s.is_empty())
                                                            .or_else(|| {
                                                                att.thumb_url
                                                                    .as_deref()
                                                                    .filter(|s| !s.is_empty())
                                                            });
                                                        let dl_name = if att.name.trim().is_empty() {
                                                            format!("{}.jpg", m.msg_id)
                                                        } else {
                                                            att.name.clone()
                                                        };
                                                        if let Some(bmp) = msg_thumbs.get(&m.msg_id) {
                                                            let (bw, bh) = bmp.size();
                                                            let max_photo_w = if self.compact_mode {
                                                                250.0
                                                            } else {
                                                                300.0
                                                            };
                                                            let (disp_w, disp_h) =
                                                                inline_photo_display_size(
                                                                    bw,
                                                                    bh,
                                                                    max_photo_w,
                                                                    360.0,
                                                                );
                                                            let (_, img_resp) = ui
                                                                .row()
                                                                .size(disp_w, disp_h)
                                                                .rounded_md()
                                                                .overflow_hidden()
                                                                .children_with_response(|ui| {
                                                                    ui.image(bmp)
                                                                        .size(disp_w, disp_h);
                                                                });
                                                            ui.tooltip(
                                                                &img_resp,
                                                                bi(
                                                                    lang,
                                                                    "Bấm để xem ảnh lớn & trích xuất chữ OCR",
                                                                    "Click to open Photo Viewer & OCR",
                                                                ),
                                                            );
                                                            if img_resp.clicked() {
                                                                let local_p = att
                                                                    .local_path
                                                                    .as_deref()
                                                                    .filter(|s| !s.is_empty());
                                                                open_photo = Some(OpenPhotoRequest {
                                                                    msg_id: Some(m.msg_id.clone()),
                                                                    local_path: local_p.map(PathBuf::from),
                                                                    remote_url: remote_dl_url.map(str::to_string),
                                                                    title: photo_display_title(
                                                                        local_p,
                                                                        &dl_name,
                                                                    ),
                                                                });
                                                            }
                                                        } else {
                                                            let max_photo_w = if self.compact_mode {
                                                                250.0
                                                            } else {
                                                                300.0
                                                            };
                                                            let (skel_w, skel_h) = match (att.width, att.height) {
                                                                (Some(w), Some(h)) if w > 0 && h > 0 => {
                                                                    let (dw, dh) = inline_photo_display_size(
                                                                        w,
                                                                        h,
                                                                        max_photo_w,
                                                                        360.0,
                                                                    );
                                                                    (dw.max(120.0), dh.max(64.0))
                                                                }
                                                                _ => (
                                                                    if self.compact_mode { 200.0 } else { 220.0 },
                                                                    165.0,
                                                                ),
                                                            };
                                                            let (_, skel_resp) = ui
                                                                .column()
                                                                .size(skel_w, skel_h)
                                                                .center()
                                                                .bg(colors.surface)
                                                                .border(1, colors.border)
                                                                .rounded_md()
                                                                .overflow_hidden()
                                                                .children_with_response(|ui| {
                                                                    ui.icon(IconName::Image)
                                                                        .size(28)
                                                                        .text_color(colors.text_secondary);
                                                                });
                                                            ui.tooltip(
                                                                &skel_resp,
                                                                bi(
                                                                    lang,
                                                                    "Bấm để tải & xem hình ảnh",
                                                                    "Click to load & view photo",
                                                                ),
                                                            );
                                                            if skel_resp.clicked()
                                                                && (att.local_path.is_some()
                                                                    || remote_dl_url.is_some())
                                                            {
                                                                let local_p = att
                                                                    .local_path
                                                                    .as_deref()
                                                                    .filter(|s| !s.is_empty());
                                                                open_photo = Some(OpenPhotoRequest {
                                                                    msg_id: Some(m.msg_id.clone()),
                                                                    local_path: local_p.map(PathBuf::from),
                                                                    remote_url: remote_dl_url.map(str::to_string),
                                                                    title: photo_display_title(
                                                                        local_p,
                                                                        &dl_name,
                                                                    ),
                                                                });
                                                            }
                                                        }
                                                    } else if m.msg_type == msg_type::VIDEO {
                                                        let dur_s = att.duration_secs.unwrap_or(0);
                                                        let (_, vid_resp) = ui
                                                            .column()
                                                            .w_fill()
                                                            .bg(colors.surface)
                                                            .border(1, colors.border)
                                                            .rounded_md()
                                                            .p(8)
                                                            .gap(6)
                                                            .children_with_response(|ui| {
                                                                if let Some(bmp) = msg_thumbs.get(&m.msg_id) {
                                                                    let (bw, bh) = bmp.size();
                                                                    let scale = (280.0 / (bw.max(1) as f32)).min(1.0);
                                                                    ui.image(bmp).size(bw as f32 * scale, bh as f32 * scale);
                                                                }
                                                                ui.row().w_fill().gap(8).items_center().children(|ui| {
                                                                    ui.icon(IconName::PlaySquare)
                                                                        .size(20)
                                                                        .text_color(colors.primary);
                                                                    ui.column().w_fill().gap(1).children(|ui| {
                                                                        ui.text(&att.name).font_semibold().text_sm().truncate();
                                                                        ui.text(format_args!(
                                                                            "{}:{:02} • {}",
                                                                            dur_s / 60,
                                                                            dur_s % 60,
                                                                            zalo_native::zfile::format_bytes(att.size_bytes)
                                                                        ))
                                                                        .text_size(11.5)
                                                                        .muted();
                                                                    });
                                                                });
                                                            });
                                                        if vid_resp.clicked() {
                                                            if let Some(lp) = &att.local_path {
                                                                let _ = zalo_native::zfile::open_with_system(lp);
                                                            } else if let Some(url) = &att.url {
                                                                download_file_req = Some((
                                                                    url.clone(),
                                                                    att.name.clone(),
                                                                    DownloadOpenMode::System,
                                                                    m.msg_id.clone(),
                                                                ));
                                                            }
                                                        }
                                                    } else {
                                                        let (_, file_resp) = ui
                                                            .row()
                                                            .w_fill()
                                                            .bg(colors.surface)
                                                            .border(1, colors.border)
                                                            .rounded_md()
                                                            .p(8)
                                                            .gap(8)
                                                            .items_center()
                                                            .hover(|s| s.border(1, colors.primary))
                                                            .children_with_response(|ui| {
                                                                ui.icon(IconName::FileText)
                                                                    .size(20)
                                                                    .text_color(colors.primary);
                                                                ui.column().w_fill().gap(2).children(|ui| {
                                                                    ui.text(&att.name).font_semibold().text_sm().truncate();
                                                                    ui.text(format_args!(
                                                                        "{} • {}",
                                                                        zalo_native::zfile::format_bytes(att.size_bytes),
                                                                        att.mime_type
                                                                    ))
                                                                    .text_size(11.5)
                                                                    .muted();
                                                                });
                                                                ui.icon(if att.local_path.is_some() {
                                                                    IconName::ExternalLink
                                                                } else {
                                                                    IconName::Download
                                                                })
                                                                .size(15)
                                                                .text_color(colors.primary);
                                                            });
                                                        ui.tooltip(
                                                            &file_resp,
                                                            if att.local_path.is_some() {
                                                                bi(lang, "Bấm để mở tệp", "Click to open file")
                                                            } else {
                                                                bi(lang, "Bấm để tải xuống tệp", "Click to download file")
                                                            },
                                                        );
                                                        if file_resp.clicked() {
                                                            if let Some(lp) = &att.local_path {
                                                                let _ = zalo_native::zfile::open_with_system(lp);
                                                            } else if let Some(url) = &att.url {
                                                                download_file_req = Some((
                                                                    url.clone(),
                                                                    att.name.clone(),
                                                                    DownloadOpenMode::System,
                                                                    m.msg_id.clone(),
                                                                ));
                                                            }
                                                        }
                                                    }
                                                }
                                            }

                                            if let Some(tr_txt) = self.ai_translations.get(&m.msg_id) {
                                                ui.card().w_fill().p(6).children(|ui| {
                                                    ui.text(format!("🌐 {tr_txt}")).text_size(12.0).muted();
                                                });
                                            }

                                            let footer_muted = if m.is_outgoing {
                                                colors.bubble_out_muted
                                            } else {
                                                colors.text_secondary
                                            };
                                            ui.row().w_fill().gap(5).items_center().flex_wrap().children(|ui| {
                                                let t_resp = ui
                                                    .text(format_short_time(m.timestamp_ms))
                                                    .text_size(11.0)
                                                    .text_color(footer_muted)
                                                    .response();
                                                ui.tooltip(&t_resp, format_full_time(m.timestamp_ms));

                                                if m.e2ee_status == msg_type::E2EE {
                                                    ui.icon(IconName::Lock).size(11).text_color(colors.e2ee);
                                                }
                                                if m.is_starred {
                                                    ui.icon(IconName::Star).size(11).text_color(colors.star);
                                                }
                                                if m.is_outgoing {
                                                    if m.status == msg_type::STATUS_FAIL {
                                                        let err_label = match self
                                                            .send_error_reasons
                                                            .get(&m.msg_id)
                                                        {
                                                            Some(reason)
                                                                if !reason.trim().is_empty() =>
                                                            {
                                                                format!(
                                                                    "{}: {}",
                                                                    bi(lang, "Gửi lỗi", "Failed"),
                                                                    truncate_str(reason.trim(), 48)
                                                                )
                                                            }
                                                            _ => bi(lang, "Gửi lỗi", "Failed")
                                                                .to_string(),
                                                        };
                                                        let fail_resp = ui
                                                            .text(err_label)
                                                            .text_size(10.5)
                                                            .text_color(colors.danger)
                                                            .response();
                                                        if let Some(full_reason) =
                                                            self.send_error_reasons.get(&m.msg_id)
                                                        {
                                                            ui.tooltip(&fail_resp, full_reason);
                                                        }
                                                        if ui
                                                            .button(self.engine.i18n.t(lang, "RETRY"))
                                                            .icon(IconName::Refresh)
                                                            .small()
                                                            .outline()
                                                            .clicked()
                                                        {
                                                            retry_action = Some(m.msg_id.clone());
                                                        }
                                                    } else {
                                                        let st_lbl = match m.status {
                                                            msg_type::STATUS_SEEN | msg_type::STATUS_READ => {
                                                                bi(lang, "Đã xem", "Seen")
                                                            }
                                                            msg_type::STATUS_DELIVERED => {
                                                                bi(lang, "Đã nhận", "Delivered")
                                                            }
                                                            _ => bi(lang, "Đã gửi", "Sent"),
                                                        };
                                                        ui.text(st_lbl).text_size(10.5).text_color(footer_muted);
                                                    }
                                                }

                                                for (ri, (icon, cnt, mine)) in agg_reactions.iter().enumerate() {
                                                    ui.key(ri, |ui| {
                                                        let btn = ui.button(format!("{icon} {cnt}")).small();
                                                        let hit = if *mine {
                                                            btn.primary().clicked()
                                                        } else {
                                                            btn.outline().clicked()
                                                        };
                                                        if hit {
                                                            react_action = Some((
                                                                m.msg_id.clone(),
                                                                m.cli_msg_id.clone(),
                                                                icon.clone(),
                                                            ));
                                                        }
                                                    });
                                                }

                                                ui.spacer();
                                                if !m.is_recalled {
                                                    let more = ui
                                                        .button("⋯")
                                                        .small()
                                                        .ghost()
                                                        .tooltip(bi(lang, "Tùy chọn tin nhắn", "Message actions"))
                                                        .response();
                                                    ui.popover(&more).align(Align::End).children(|ui| {
                                                        ui.row()
                                                            .w_fill()
                                                            .gap(2)
                                                            .items_center()
                                                            .justify_between()
                                                            .children(|ui| {
                                                                for emo in QUICK_REACTIONS {
                                                                    if ui
                                                                        .button(*emo)
                                                                        .small()
                                                                        .ghost()
                                                                        .tooltip(format!(
                                                                            "{} {emo}",
                                                                            bi(lang, "Thả cảm xúc", "React")
                                                                        ))
                                                                        .clicked()
                                                                    {
                                                                        react_action = Some((
                                                                            m.msg_id.clone(),
                                                                            m.cli_msg_id.clone(),
                                                                            (*emo).to_string(),
                                                                        ));
                                                                        ui.close_popover();
                                                                    }
                                                                }
                                                            });
                                                        ui.menu_separator();
                                                        ui.column().w_fill().gap(0).children(|ui| {
                                                        if ui
                                                            .menu_item(self.engine.i18n.t(lang, "REPLY"))
                                                            .icon(IconName::Quote)
                                                            .clicked()
                                                        {
                                                            self.reply_quote = Some(QuoteRef {
                                                                msg_id: m.msg_id.clone(),
                                                                cli_msg_id: m.cli_msg_id.clone(),
                                                                from_uid: m.from_uid.clone(),
                                                                sender_name: m.sender_name.clone(),
                                                                preview: m.content.clone(),
                                                                msg_type: m.msg_type,
                                                                ts_ms: m.timestamp_ms,
                                                            });
                                                        }
                                                        if ui
                                                            .menu_item(self.engine.i18n.t(lang, "FORWARD"))
                                                            .icon(IconName::Share)
                                                            .clicked()
                                                        {
                                                            forward_req = Some(m.clone());
                                                        }
                                                        if ui
                                                            .menu_item(self.engine.i18n.t(lang, "COPY"))
                                                            .icon(IconName::Copy)
                                                            .clicked()
                                                        {
                                                            ui.copy_text(&m.content);
                                                            ui.toast(bi(
                                                                lang,
                                                                "Đã sao chép tin nhắn",
                                                                "Message copied",
                                                            ))
                                                            .success();
                                                        }
                                                        if ui
                                                            .menu_item(if m.is_starred {
                                                                self.engine.i18n.t(lang, "UNSTAR")
                                                            } else {
                                                                self.engine.i18n.t(lang, "STAR")
                                                            })
                                                            .icon(IconName::Star)
                                                            .clicked()
                                                        {
                                                            star_action = Some(m.msg_id.clone());
                                                        }
                                                        if ui
                                                            .menu_item(if m.is_pinned {
                                                                self.engine.i18n.t(lang, "UNPIN")
                                                            } else {
                                                                self.engine.i18n.t(lang, "PIN")
                                                            })
                                                            .icon(IconName::Pin)
                                                            .clicked()
                                                        {
                                                            pin_action = Some((m.msg_id.clone(), m.is_pinned));
                                                        }
                                                        if !m.content.trim().is_empty()
                                                            && ui
                                                                .menu_item(bi(lang, "Dịch AI / Nhận diện ngôn ngữ", "AI Translate / Detect Language"))
                                                                .icon(IconName::Globe)
                                                                .clicked()
                                                        {
                                                            ai_translate_req = Some((m.msg_id.clone(), m.content.clone()));
                                                        }
                                                        if m.msg_type == msg_type::VOICE
                                                            && ui
                                                                .menu_item(bi(lang, "Chuyển giọng nói thành chữ (AI)", "Voice to Text (AI)"))
                                                                .icon(IconName::Mic)
                                                                .clicked()
                                                        {
                                                            let vurl = m
                                                                .attachment
                                                                .as_ref()
                                                                .and_then(|a| a.url.clone())
                                                                .unwrap_or_default();
                                                            ai_voice2text_req = Some((m.msg_id.clone(), vurl));
                                                        }
                                                        ui.menu_separator();
                                                        if ui
                                                            .menu_item(bi(lang, "Xóa chỉ ở phía tôi", "Delete for me"))
                                                            .icon(IconName::Trash)
                                                            .clicked()
                                                        {
                                                            delete_for_me_action =
                                                                Some((m.msg_id.clone(), m.cli_msg_id.clone()));
                                                        }
                                                        if m.is_outgoing
                                                            && ui
                                                                .menu_item(self.engine.i18n.t(lang, "RECALL"))
                                                                .icon(IconName::Undo)
                                                                .danger()
                                                                .clicked()
                                                        {
                                                            recall_action =
                                                                Some((m.msg_id.clone(), m.cli_msg_id.clone()));
                                                        }
                                                        });
                                                    });
                                                }
                                            });
                                        });
                                });
                            });
                        }

                        if all_msgs.is_empty() {
                            ui.column()
                                .w_fill()
                                .py(40)
                                .center()
                                .children(|ui| {
                                    ui.card().p(18).children(|ui| {
                                        ui.column().items_center().gap(8).children(|ui| {
                                            ui.icon(IconName::Sync)
                                                .size(28)
                                                .text_color(colors.text_secondary);
                                            ui.text(bi(
                                                lang,
                                                "Chưa có tin nhắn cục bộ trong hội thoại này.",
                                                "No local messages synced in this conversation yet.",
                                            ))
                                            .text_sm()
                                            .muted();
                                            if ui
                                                .button(if self.sync_in_progress {
                                                    bi(lang, "Đang đồng bộ...", "Syncing...")
                                                } else {
                                                    bi(lang, "Đồng bộ tin nhắn", "Sync Messages")
                                                })
                                                .icon(IconName::Sync)
                                                .small()
                                                .outline()
                                                .disabled(self.sync_in_progress)
                                                .clicked()
                                            {
                                                sync_empty_conv_req = true;
                                            }
                                        });
                                    });
                                });
                        } else if conv.is_cloud && shown_count == 0 {
                            ui.column()
                                .w_fill()
                                .py(40)
                                .gap(6)
                                .center()
                                .children(|ui| {
                                    ui.icon(IconName::Cloud)
                                        .size(28)
                                        .text_color(colors.text_secondary);
                                    ui.text(bi(
                                        lang,
                                        "Không có mục nào trong danh mục này.",
                                        "No items match this Cloud filter.",
                                    ))
                                    .text_sm()
                                    .muted();
                                });
                        }
                    });
                });

            if std::mem::take(&mut self.jump_to_bottom_requested) {
                ui.scroll_to_end(&scroll_resp);
            } else if !ui.is_scrolled_to_end(&scroll_resp) {
                ui.row().w_fill().justify_end().px(14).py(2).children(|ui| {
                    if ui
                        .button(bi(lang, "Xuống cuối", "Jump to bottom"))
                        .icon(IconName::ArrowDown)
                        .small()
                        .outline()
                        .clicked()
                    {
                        ui.scroll_to_end(&scroll_resp);
                    }
                });
            }

            // 4. Composer Bar — keeps single-row toolbar & exact bottom positions:
            //    e2ee-toggle (895, 700), composer (560, 735), send-btn (895, 735).
            //    Keyed so dynamic strips (/shortcut, @mentions, reply) never shift text_input ID or drop focus!
            ui.key("chat_composer_area", |ui| {
            ui.column()
                .w_fill()
                .min_w(0)
                .bg(colors.panel_bg)
                .border(1, colors.border)
                .px(if self.compact_mode { 8 } else { 12 })
                .py(8)
                .gap(6)
                .children(|ui| {
                    ui.key("composer_strips", |ui| {
                    if let Some(q) = self.reply_quote.clone() {
                        ui.row()
                            .w_fill()
                            .gap(8)
                            .items_center()
                            .bg(colors.surface)
                            .px(8)
                            .py(4)
                            .rounded_sm()
                            .children(|ui| {
                                ui.icon(IconName::Quote).size(13).text_color(colors.primary);
                                ui.text(format_args!(
                                    "{} {}: {}",
                                    self.engine.i18n.t(lang, "REPLY"),
                                    q.sender_name,
                                    truncate_str(&q.preview, 54)
                                ))
                                .text_sm()
                                .w_fill()
                                .truncate();
                                if ui
                                    .button(self.engine.i18n.t(lang, "CANCEL"))
                                    .icon(IconName::Close)
                                    .icon_only()
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    self.reply_quote = None;
                                }
                            });
                    }

                    if self.composer_text.starts_with('/') && !self.composer_text.contains(' ') {
                        let matches: Vec<QuickMessage> = self
                            .engine
                            .matching_quick_messages(&self.composer_text)
                            .into_iter()
                            .cloned()
                            .take(5)
                            .collect();
                        if !matches.is_empty() {
                            ui.row()
                                .w_fill()
                                .gap(4)
                                .bg(colors.surface)
                                .p(4)
                                .rounded_sm()
                                .flex_wrap()
                                .children(|ui| {
                                    for q in matches {
                                        if ui
                                            .button(format!("{} → {}", q.shortcut, truncate_str(&q.content, 24)))
                                            .small()
                                            .outline()
                                            .clicked()
                                        {
                                            self.composer_text = q.content;
                                        }
                                    }
                                });
                        }
                    }

                    if conv.is_group {
                        if let Some((at_byte_idx, query_str)) = active_at_mention_query(&self.composer_text) {
                            let q_fold = zalo_storage::fold_vietnamese(query_str);
                            let mut candidates: Vec<(String, String)> = Vec::new();
                            if q_fold.is_empty() || "all".starts_with(&q_fold) {
                                candidates.push(("-1".into(), "All".into()));
                            }
                            if let Some(ref g) = active_group {
                                for mem in &g.members {
                                    if q_fold.is_empty()
                                        || zalo_storage::fold_vietnamese(&mem.display_name)
                                            .contains(&q_fold)
                                    {
                                        candidates.push((mem.user_id.clone(), mem.display_name.clone()));
                                    }
                                }
                            }
                            if !candidates.is_empty() {
                                ui.row()
                                    .w_fill()
                                    .gap(4)
                                    .bg(colors.surface)
                                    .p(4)
                                    .rounded_sm()
                                    .flex_wrap()
                                    .children(|ui| {
                                        for (uid, dname) in candidates.into_iter().take(6) {
                                            if ui.button(format!("@{dname}")).small().outline().clicked() {
                                                let prefix = self.composer_text[..at_byte_idx].to_string();
                                                let char_pos = prefix.chars().count();
                                                let token = format!("@{dname}");
                                                let char_len = token.chars().count();
                                                self.composer_text = format!("{prefix}{token} ");
                                                self.pending_mentions.push(Mention {
                                                    uid,
                                                    pos: char_pos,
                                                    len: char_len,
                                                    display_name: dname,
                                                });
                                            }
                                        }
                                    });
                            }
                        }
                    }

                    if self.engine.voice_recorder.is_recording() {
                        let rec_s = self.engine.voice_recorder.elapsed_secs().floor() as u32;
                        ui.row()
                            .w_fill()
                            .gap(8)
                            .items_center()
                            .bg(colors.danger.alpha(0.12))
                            .px(8)
                            .py(4)
                            .rounded_sm()
                            .children(|ui| {
                                status_dot(ui, colors.danger, 9.0);
                                ui.text(format!(
                                    "{} {:02}:{:02}",
                                    bi(lang, "Đang ghi âm tin nhắn thoại...", "Recording voice message..."),
                                    rec_s / 60,
                                    rec_s % 60
                                ))
                                .text_sm()
                                .text_color(colors.danger)
                                .w_fill();
                                if ui
                                    .button(bi(lang, "Dừng & Gửi", "Stop & Send"))
                                    .icon(IconName::Send)
                                    .small()
                                    .danger()
                                    .clicked()
                                {
                                    voice_record_toggle = true;
                                }
                            });
                    }

                    });

                    // Toolbar row (fits on 1 single row at 580px so E2EE stays at (895, 700)!)
                    ui.key("composer_toolbar", |ui| {
                    ui.row()
                        .w_fill()
                        .gap(if self.compact_mode { 2 } else { 4 })
                        .items_center()
                        .flex_wrap()
                        .children(|ui| {
                        let emo_btn = ui
                            .button(self.engine.i18n.t(lang, "EMOJI_BTN"))
                            .icon(IconName::Smile)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "EMOJI_BTN"))
                            .response();
                        ui.popover(&emo_btn).side(Side::Top).children(|ui| {
                            let cats = self.engine.picker_emoji_categories();
                            ui.column().w(340).gap(6).children(|ui| {
                                ui.text_input(&mut self.emoji_search)
                                    .placeholder(bi(
                                        lang,
                                        "Tìm emoji VI/EN (vd: ngọt, happy, heart)...",
                                        "Search VI/EN emoji (e.g., happy, sweet, heart)...",
                                    ))
                                    .icon(IconName::Search)
                                    .small()
                                    .w_fill();

                                if !self.emoji_search.trim().is_empty() {
                                    let found = suggest_emojis(&self.emoji_search);
                                    ui.scroll().w_fill().h(130).children(|ui| {
                                        if found.is_empty() {
                                            ui.text(bi(lang, "Không tìm thấy emoji phù hợp", "No matching emojis"))
                                                .text_sm()
                                                .muted();
                                        } else {
                                            ui.flow().w_fill().gap(3).children(|ui| {
                                                for emo in found {
                                                    if ui.button(&emo).small().ghost().clicked() {
                                                        self.composer_text.push_str(&emo);
                                                        self.engine.record_recent_emoji(&emo);
                                                    }
                                                }
                                            });
                                        }
                                    });
                                } else {
                                    ui.row().w_fill().gap(2).flex_wrap().children(|ui| {
                                        for (ci, c) in cats.iter().enumerate() {
                                            let b = ui.button(&c.icon).small().tooltip(&c.name);
                                            let hit = if self.active_emoji_cat == ci {
                                                b.outline().clicked()
                                            } else {
                                                b.ghost().clicked()
                                            };
                                            if hit {
                                                self.active_emoji_cat = ci;
                                            }
                                        }
                                    });
                                    let idx = self.active_emoji_cat.min(cats.len().saturating_sub(1));
                                    if let Some(cat) = cats.get(idx) {
                                        ui.text(&cat.name).text_size(11.5).font_semibold().muted();
                                        ui.scroll().w_fill().h(130).children(|ui| {
                                            ui.flow().w_fill().gap(3).children(|ui| {
                                                for emo in &cat.emojis {
                                                    if ui.button(emo).small().ghost().clicked() {
                                                        self.composer_text.push_str(emo);
                                                        self.engine.record_recent_emoji(emo);
                                                    }
                                                }
                                            });
                                        });
                                    }
                                }
                            });
                        });

                        let stk_btn = ui
                            .button(self.engine.i18n.t(lang, "STICKER_BTN"))
                            .icon(IconName::Sparkle)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "STICKER_BTN"))
                            .response();
                        ui.popover(&stk_btn).side(Side::Top).children(|ui| {
                            let cats = self.engine.sticker_categories.clone();
                            let recent_ids = self.engine.recent_sticker_ids.clone();
                            ui.column().w(320).gap(6).children(|ui| {
                                ui.row().gap(4).flex_wrap().children(|ui| {
                                    if !recent_ids.is_empty() {
                                        let b = ui.button(bi(lang, "Gần đây", "Recent")).small();
                                        let hit = if self.active_sticker_cat == usize::MAX {
                                            b.primary().clicked()
                                        } else {
                                            b.ghost().clicked()
                                        };
                                        if hit {
                                            self.active_sticker_cat = usize::MAX;
                                        }
                                    }
                                    for (i, c) in cats.iter().enumerate() {
                                        let b = ui.button(&c.name).small();
                                        let hit = if self.active_sticker_cat == i {
                                            b.primary().clicked()
                                        } else {
                                            b.ghost().clicked()
                                        };
                                        if hit {
                                            self.active_sticker_cat = i;
                                        }
                                    }
                                });
                                if self.active_sticker_cat == usize::MAX {
                                    ui.flow().w_fill().gap(4).children(|ui| {
                                        for rid in &recent_ids {
                                            if let Some(st) = cats
                                                .iter()
                                                .flat_map(|c| c.stickers.iter())
                                                .find(|s| &s.id == rid)
                                            {
                                                if ui
                                                    .button(format!("{} {}", st.emoji_fallback, st.label))
                                                    .small()
                                                    .outline()
                                                    .clicked()
                                                {
                                                    send_sticker_req = Some(st.clone());
                                                    ui.close_popover();
                                                }
                                            }
                                        }
                                    });
                                } else if let Some(cat) = cats.get(self.active_sticker_cat) {
                                    ui.scroll().w_fill().max_h(210).children(|ui| {
                                        ui.flow().w_fill().gap(4).children(|ui| {
                                            for st in &cat.stickers {
                                                let stk_bmp = st
                                                    .url
                                                    .as_deref()
                                                    .filter(|u| !u.is_empty())
                                                    .and_then(|u| self.get_or_fetch_remote_image(u));
                                                if let Some(bmp) = stk_bmp {
                                                    let (bw, bh) = bmp.size();
                                                    let (sw, sh) =
                                                        inline_photo_display_size(bw, bh, 48.0, 48.0);
                                                    let (_, r) = ui
                                                        .row()
                                                        .size(54, 54)
                                                        .center()
                                                        .rounded_md()
                                                        .border(1, colors.border)
                                                        .hover(|s| s.bg(colors.surface))
                                                        .children_with_response(|ui| {
                                                            ui.image(&bmp).size(sw, sh);
                                                        });
                                                    ui.tooltip(&r, &st.label);
                                                    if r.clicked() {
                                                        send_sticker_req = Some(st.clone());
                                                        ui.close_popover();
                                                    }
                                                } else if ui
                                                    .button(format!("{} {}", st.emoji_fallback, st.label))
                                                    .small()
                                                    .outline()
                                                    .clicked()
                                                {
                                                    send_sticker_req = Some(st.clone());
                                                    ui.close_popover();
                                                }
                                            }
                                        });
                                    });
                                }
                            });
                        });

                        let gif_btn = ui
                            .button("GIF")
                            .icon(IconName::Film)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip("GIF")
                            .response();
                        ui.popover(&gif_btn).side(Side::Top).children(|ui| {
                            ui.column().w(300).gap(6).children(|ui| {
                                ui.row().w_fill().gap(4).children(|ui| {
                                    let sub = ui
                                        .text_input(&mut self.gif_query)
                                        .placeholder(bi(lang, "Tìm kiếm GIF...", "Search GIFs..."))
                                        .small()
                                        .w_fill()
                                        .submitted();
                                    let go = ui
                                        .button(bi(lang, "Tìm", "Go"))
                                        .small()
                                        .primary()
                                        .clicked();
                                    if (sub || go) && !self.gif_query.trim().is_empty() && is_live {
                                        let api = self.engine.api.clone();
                                        let q = self.gif_query.trim().to_string();
                                        let tx = self.async_tx.clone();
                                        let w = ui.waker();
                                        self.rt.spawn(async move {
                                            if let Ok(v) = api.search_gifs(&q, 0, 12).await {
                                                let mut items = Vec::new();
                                                if let Some(arr) = v["data"]["items"]
                                                    .as_array()
                                                    .or_else(|| v["data"].as_array())
                                                {
                                                    for it in arr {
                                                        let url = it["url"]
                                                            .as_str()
                                                            .or_else(|| it["gifUrl"].as_str())
                                                            .unwrap_or_default();
                                                        let title = it["title"]
                                                            .as_str()
                                                            .unwrap_or("GIF");
                                                        if !url.is_empty() {
                                                            items.push((title.to_string(), url.to_string()));
                                                        }
                                                    }
                                                }
                                                let _ = tx.send(AsyncEvent::GifSearchLoaded { items });
                                                w.wake();
                                            }
                                        });
                                    }
                                });
                                let gifs = self.gif_results.clone();
                                ui.flow().w_fill().gap(4).children(|ui| {
                                    for (title, url) in gifs {
                                        if ui.button(&title).small().outline().clicked() {
                                            send_gif_req = Some((title, url));
                                            ui.close_popover();
                                        }
                                    }
                                });
                            });
                        });

                        if ui
                            .button(self.engine.i18n.t(lang, "ATTACH_FILE"))
                            .icon(IconName::Paperclip)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "ATTACH_FILE"))
                            .clicked()
                        {
                            ui.show_file_dialog(
                                "attach_chat",
                                FileDialog::open_files()
                                    .title(bi(lang, "Chọn tệp hoặc ảnh gửi Zalo", "Select files or photos")),
                            );
                        }

                        if ui
                            .button(self.engine.i18n.t(lang, "SCREENSHOT_REGION_BTN"))
                            .icon(IconName::Camera)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "SCREENSHOT_REGION_BTN"))
                            .clicked()
                        {
                            screenshot_req = true;
                        }

                        if ui
                            .button(self.engine.i18n.t(lang, "DOODLE_BTN"))
                            .icon(IconName::PenTool)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "DOODLE_BTN"))
                            .clicked()
                        {
                            ui.open_dialog("doodle");
                        }

                        let is_rec = self.engine.voice_recorder.is_recording();
                        let mic_btn = ui
                            .button(if is_rec {
                                self.engine.i18n.t(lang, "VOICE_STOP_BTN")
                            } else {
                                self.engine.i18n.t(lang, "VOICE_RECORD_BTN")
                            })
                            .icon(if is_rec { IconName::Stop } else { IconName::Mic })
                            .icon_only()
                            .small()
                            .tooltip(if is_rec {
                                self.engine.i18n.t(lang, "VOICE_STOP_BTN")
                            } else {
                                self.engine.i18n.t(lang, "VOICE_RECORD_BTN")
                            });
                        let mic_clicked = if is_rec {
                            mic_btn.danger().clicked()
                        } else {
                            mic_btn.ghost().clicked()
                        };
                        if mic_clicked {
                            voice_record_toggle = true;
                        }

                        if ui
                            .button(self.engine.i18n.t(lang, "CREATE_POLL"))
                            .icon(IconName::ListOrdered)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "CREATE_POLL"))
                            .clicked()
                        {
                            ui.open_dialog("create_poll");
                        }

                        if ui
                            .button(self.engine.i18n.t(lang, "CREATE_TODO"))
                            .icon(IconName::SquareCheck)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "CREATE_TODO"))
                            .clicked()
                        {
                            let my_uid = self
                                .engine
                                .session
                                .as_ref()
                                .map(|s| s.uid.clone())
                                .unwrap_or_default();
                            self.modals.open_create_todo(ui, &my_uid);
                        }

                        let qm_btn = ui
                            .button(self.engine.i18n.t(lang, "QUICK_MSG_BTN"))
                            .icon(IconName::Zap)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(self.engine.i18n.t(lang, "QUICK_MSG_BTN"))
                            .response();
                        ui.popover(&qm_btn).side(Side::Top).children(|ui| {
                            let qms = self.engine.quick_messages.clone();
                            ui.column().w(290).gap(4).children(|ui| {
                                for q in qms {
                                    if ui
                                        .button(format!("{} — {}", q.shortcut, truncate_str(&q.content, 28)))
                                        .small()
                                        .ghost()
                                        .w_fill()
                                        .clicked()
                                    {
                                        self.composer_text = q.content;
                                        ui.close_popover();
                                    }
                                }
                            });
                        });

                        if ui
                            .button(bi(lang, "Danh thiếp / Vị trí", "Contact Card / Location"))
                            .icon(IconName::PlusCircle)
                            .icon_only()
                            .small()
                            .ghost()
                            .tooltip(bi(lang, "Gửi Danh thiếp hoặc Vị trí", "Send Contact Card or Location"))
                            .clicked()
                        {
                            ui.open_dialog("send_card_loc");
                        }

                        ui.spacer();

                        let e2ee_btn = ui
                            .button(if conv.e2ee_enabled { "E2EE ON" } else { "E2EE" })
                            .icon(if conv.e2ee_enabled { IconName::Lock } else { IconName::Unlock })
                            .small();
                        let toggled = if conv.e2ee_enabled {
                            e2ee_btn.primary().clicked()
                        } else {
                            e2ee_btn.outline().clicked()
                        };
                        if toggled {
                            self.engine.toggle_conv_e2ee(&conv.id);
                        }
                    });
                    });

                    let shift_held = ui.input().shift;
                    let ctrl_held = ui.input().command;
                    let enter_pressed = ui.key_pressed(Key::Enter);
                    let is_multiline = self.composer_text.contains('\n');
                    let multiline_rows = self.composer_text.lines().count().clamp(2, 4) as u32;
                    let pre_input_text = self.composer_text.clone();
                    ui.key("composer_input_row", |ui| {
                    ui.row()
                        .w_fill()
                        .min_w(0)
                        .gap(if self.compact_mode { 6 } else { 8 })
                        .items_center()
                        .children(|ui| {
                        let hint = format!("{}{}", self.engine.i18n.t(lang, "COMPOSER_HINT"), conv.title);
                        let inp_el = ui
                            .text_input(&mut self.composer_text)
                            .placeholder(hint)
                            .w_fill();
                        let comp_resp = if is_multiline {
                            inp_el.multiline(multiline_rows).response()
                        } else {
                            inp_el.response()
                        };

                        if comp_resp.pasted() {
                            if let Some(img) = ui.clipboard_image() {
                                paste_image_png = Some(img.into_png());
                            }
                        }

                        if comp_resp.changed()
                            && is_live
                            && !conv.is_cloud
                            && self.engine.settings.send_typing_indicator
                        {
                            let should_send = self
                                .last_typing_sent
                                .as_ref()
                                .map(|(cid, ts)| cid != &conv.id || ts.elapsed() >= Duration::from_secs(4))
                                .unwrap_or(true);
                            if should_send {
                                self.last_typing_sent = Some((conv.id.clone(), Instant::now()));
                                let api = self.engine.api.clone();
                                let cid_t = conv.id.clone();
                                let is_grp = conv.is_group;
                                self.rt.spawn(async move {
                                    let _ = api.send_typing(&cid_t, is_grp).await;
                                });
                            }
                        }

                        if resolve_composer_enter_action(
                            &mut self.composer_text,
                            &pre_input_text,
                            is_multiline,
                            comp_resp.focused(),
                            comp_resp.submitted(),
                            enter_pressed,
                            shift_held,
                            ctrl_held,
                            self.engine.settings.enter_to_send,
                        ) {
                            trigger_send_now = true;
                        }

                        let clicked = ui
                            .button(self.engine.i18n.t(lang, "SEND"))
                            .icon(IconName::Send)
                            .primary()
                            .clicked();
                        if clicked {
                            trigger_send_now = true;
                        }
                    });
                    });
                });
            });
        });

        if relogin_req {
            self.perform_logout(ui);
            return;
        }
        if trigger_send_now {
            self.trigger_send_composer(ui);
        }
        if let Some(png_bytes) = paste_image_png {
            let media_dir = self.engine.data_dir.join("media");
            if std::fs::create_dir_all(&media_dir).is_ok() {
                let p = media_dir.join(format!("paste_{}.png", Utc::now().timestamp_millis()));
                if std::fs::write(&p, png_bytes).is_ok() {
                    self.send_attachment_and_sync(&conv.id, &p, false, ui);
                }
            }
        }
        if screenshot_req {
            let shot = self
                .engine
                .data_dir
                .join("media")
                .join(format!("shot_{}.png", Utc::now().timestamp_millis()));
            if let Some(par) = shot.parent() {
                let _ = std::fs::create_dir_all(par);
            }
            let cid = conv.id.clone();
            let tx = self.async_tx.clone();
            let w = ui.waker();
            self.rt.spawn_blocking(move || {
                let res = zalo_native::zimage::capture_screenshot_region(&shot)
                    .map(|()| shot)
                    .map_err(|e| e.to_string());
                let _ = tx.send(AsyncEvent::ScreenshotCaptured { conv_id: cid, path: res });
                w.wake();
            });
        }
        if voice_record_toggle {
            if self.engine.voice_recorder.is_recording() {
                match self.engine.stop_and_send_voice_recording(&conv.id) {
                    Ok(sent) => {
                        self.jump_to_bottom_requested = true;
                        if self.is_live_session() {
                            ui.toast(bi(
                                lang,
                                "Đang gửi tin nhắn thoại...",
                                "Sending voice message...",
                            ));
                            if let Some(lp) = sent.attachment.as_ref().and_then(|a| a.local_path.clone()) {
                                let local_cid = conv.id.clone();
                                let local_msg_id = sent.msg_id.clone();
                                match self.resolve_live_target_conv_id(&conv.id) {
                                    Ok(target_cid) => {
                                        let api = self.engine.api.clone();
                                        let tx = self.async_tx.clone();
                                        let w = ui.waker();
                                        let is_grp = conv.is_group;
                                        let client_id = sent
                                            .cli_msg_id
                                            .parse::<i64>()
                                            .unwrap_or(sent.timestamp_ms);
                                        let fname = Path::new(&lp)
                                            .file_name()
                                            .and_then(|n| n.to_str())
                                            .unwrap_or("voice.wav")
                                            .to_string();
                                        self.rt.spawn(async move {
                                            let res = match tokio::fs::read(&lp).await {
                                                Ok(bytes) => {
                                                    api.send_voice_multipart(
                                                        &target_cid, is_grp, &fname, bytes, client_id,
                                                    )
                                                    .await
                                                }
                                                Err(e) => Err(anyhow::anyhow!(e)),
                                            };
                                            emit_live_send_result(&tx, local_cid, local_msg_id, res);
                                            w.wake();
                                        });
                                    }
                                    Err(reason) => {
                                        warn!("Live voice send blocked for {local_cid}: {reason}");
                                        let _ = self.async_tx.send(AsyncEvent::MessageSendFailed {
                                            conv_id: local_cid,
                                            msg_id: local_msg_id,
                                            reason,
                                        });
                                        ui.waker().wake();
                                    }
                                }
                            }
                        } else {
                            ui.toast(bi(lang, "Đã gửi tin nhắn thoại!", "Voice message sent!"))
                                .success();
                        }
                    }
                    Err(e) => {
                        ui.toast(format!("{}: {e}", bi(lang, "Lỗi ghi âm", "Voice error"))).danger();
                    }
                }
            } else if let Err(e) = self.engine.start_voice_recording() {
                ui.toast(format!("{}: {e}", bi(lang, "Không thể ghi âm", "Cannot start recording")))
                    .warning();
            }
        }
        if let Some(st) = send_sticker_req {
            if let Ok(sent) = self.engine.send_sticker_message(&conv.id, &st) {
                self.jump_to_bottom_requested = true;
                if self.is_live_session() {
                    if let Ok(sid) = st.id.parse::<i32>() {
                        let local_cid = conv.id.clone();
                        let local_msg_id = sent.msg_id.clone();
                        match self.resolve_live_target_conv_id(&conv.id) {
                            Ok(target_cid) => {
                                let api = self.engine.api.clone();
                                let tx = self.async_tx.clone();
                                let w = ui.waker();
                                let is_grp = conv.is_group;
                                let visibility = if is_grp {
                                    self.group_visibility_for(&conv.id)
                                } else {
                                    0
                                };
                                let cate_id = st.cate_id;
                                let stype = st.sticker_type;
                                let client_id = sent
                                    .cli_msg_id
                                    .parse::<i64>()
                                    .unwrap_or(sent.timestamp_ms);
                                self.rt.spawn(async move {
                                    let res = api
                                        .send_sticker_with_visibility(
                                            &target_cid,
                                            is_grp,
                                            sid,
                                            cate_id,
                                            stype,
                                            client_id,
                                            visibility,
                                        )
                                        .await;
                                    emit_live_send_result(&tx, local_cid, local_msg_id, res);
                                    w.wake();
                                });
                            }
                            Err(reason) => {
                                warn!("Live sticker send blocked for {local_cid}: {reason}");
                                let _ = self.async_tx.send(AsyncEvent::MessageSendFailed {
                                    conv_id: local_cid,
                                    msg_id: local_msg_id,
                                    reason,
                                });
                                ui.waker().wake();
                            }
                        }
                    }
                }
            }
        }
        if let Some((title, url)) = send_gif_req {
            let now = Utc::now().timestamp_millis();
            let my_uid = self
                .engine
                .session
                .as_ref()
                .map(|s| s.uid.clone())
                .unwrap_or_default();
            let my_name = self
                .engine
                .session
                .as_ref()
                .map(|s| s.profile.display_name.clone())
                .unwrap_or_else(|| "Bạn".into());
            let seq = self.engine.active_messages().len();
            let gif_msg = Message {
                msg_id: format!("gif_{now}_{seq}"),
                cli_msg_id: now.to_string(),
                conv_id: conv.id.clone(),
                from_uid: my_uid,
                sender_name: my_name,
                msg_type: msg_type::GIF,
                content: title.clone(),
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
                    id: format!("gif_{now}_{seq}"),
                    name: title.clone(),
                    mime_type: "image/gif".into(),
                    size_bytes: 0,
                    url: Some(url.clone()),
                    thumb_url: Some(url.clone()),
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
                ttl_secs: conv.auto_delete_ttl_secs,
            };
            let _ = self.engine.storage.upsert_message(&gif_msg);
            self.engine
                .messages_by_conv
                .entry(conv.id.clone())
                .or_default()
                .push(gif_msg.clone());
            if let Some(c) = self.engine.conversations.iter_mut().find(|c| c.id == conv.id) {
                c.last_message_preview = format!("[GIF] {title}");
                c.last_message_sender = "Bạn".into();
                c.last_message_time_ms = now;
                let _ = self.engine.storage.upsert_conversation(c);
            }
            self.engine.sort_conversations();
            self.jump_to_bottom_requested = true;
            if self.is_live_session() {
                let local_cid = conv.id.clone();
                let local_msg_id = gif_msg.msg_id.clone();
                match self.resolve_live_target_conv_id(&conv.id) {
                    Ok(target_cid) => {
                        let api = self.engine.api.clone();
                        let tx = self.async_tx.clone();
                        let w = ui.waker();
                        let is_grp = conv.is_group;
                        let visibility = if is_grp {
                            self.group_visibility_for(&conv.id)
                        } else {
                            0
                        };
                        self.rt.spawn(async move {
                            let res = api
                                .send_gif_with_visibility(
                                    &target_cid,
                                    is_grp,
                                    &url,
                                    &url,
                                    320,
                                    240,
                                    &title,
                                    now,
                                    visibility,
                                )
                                .await;
                            emit_live_send_result(&tx, local_cid, local_msg_id, res);
                            w.wake();
                        });
                    }
                    Err(reason) => {
                        warn!("Live GIF send blocked for {local_cid}: {reason}");
                        let _ = self.async_tx.send(AsyncEvent::MessageSendFailed {
                            conv_id: local_cid,
                            msg_id: local_msg_id,
                            reason,
                        });
                        ui.waker().wake();
                    }
                }
            }
        }
        if trigger_sync_now {
            self.request_message_sync_action(ui);
        }
        if sync_empty_conv_req {
            if self.is_live_session() {
                if conv.is_group || conv.is_cloud {
                    if let Ok(target_cid) = self.resolve_live_target_conv_id(&conv.id) {
                        let api = self.engine.api.clone();
                        let tx = self.async_tx.clone();
                        let w = ui.waker();
                        let local_cid = conv.id.clone();
                        self.rt.spawn(async move {
                            match api.get_cloud_recent(&target_cid, CLOUD_MAX_MSG_ID, 30).await {
                                Ok(raw) => {
                                    let _ = tx.send(AsyncEvent::GroupCloudMessagesLoaded {
                                        conv_id: local_cid,
                                        raw,
                                    });
                                    w.wake();
                                }
                                Err(e) => {
                                    warn!("empty-conv get_cloud_recent({target_cid}) failed: {e}");
                                    let _ = tx.send(AsyncEvent::GroupCloudFetchFailed {
                                        conv_id: local_cid,
                                    });
                                    w.wake();
                                }
                            }
                        });
                    }
                }
                self.request_message_sync_action(ui);
            } else {
                self.request_message_sync_action(ui);
            }
        }
        if load_older_req {
            match self.engine.load_older_messages(&conv.id, 50) {
                Ok(0) => {
                    if self.is_live_session() && (conv.is_cloud || conv.is_group) {
                        match self.resolve_live_target_conv_id(&conv.id) {
                            Ok(target_cid) => {
                                let oldest_msg_id = self
                                    .engine
                                    .active_messages()
                                    .iter()
                                    .find(|m| {
                                        !m.msg_id.is_empty()
                                            && m.msg_id.chars().all(|c| c.is_ascii_digit())
                                    })
                                    .map(|m| m.msg_id.clone())
                                    .unwrap_or_else(|| CLOUD_MAX_MSG_ID.to_string());
                                let api = self.engine.api.clone();
                                let tx = self.async_tx.clone();
                                let w = ui.waker();
                                let local_cid = conv.id.clone();
                                self.rt.spawn(async move {
                                    match api.get_cloud_old(&target_cid, &oldest_msg_id, 30).await {
                                        Ok(v) => {
                                            let _ = tx.send(AsyncEvent::GroupCloudMessagesLoaded {
                                                conv_id: local_cid,
                                                raw: v,
                                            });
                                            w.wake();
                                        }
                                        Err(e) => {
                                            warn!("get_cloud_old({target_cid}) failed: {e}");
                                        }
                                    }
                                });
                                ui.toast(if conv.is_cloud {
                                    bi(
                                        lang,
                                        "Đang tải thêm lịch sử Cloud...",
                                        "Loading older Cloud history...",
                                    )
                                } else {
                                    bi(
                                        lang,
                                        "Đang tải thêm lịch sử nhóm...",
                                        "Loading older group history...",
                                    )
                                });
                            }
                            Err(e) => {
                                ui.toast(e).warning();
                            }
                        }
                    } else {
                        ui.toast(bi(lang, "Đã tải toàn bộ lịch sử tin nhắn", "All message history loaded"));
                    }
                }
                Ok(n) => {
                    ui.toast(format!(
                        "{} {n} {}",
                        bi(lang, "Đã tải thêm", "Loaded"),
                        bi(lang, "tin nhắn cũ", "older messages")
                    ))
                    .success();
                }
                Err(e) => {
                    ui.toast(e.to_string()).danger();
                }
            }
        }
        if let Some((mid, cli_mid, icon)) = react_action {
            let my_uid = self
                .engine
                .session
                .as_ref()
                .map(|s| s.uid.clone())
                .unwrap_or_default();
            let target_msg_type = self
                .engine
                .messages_by_conv
                .get(&conv.id)
                .and_then(|list| list.iter().find(|m| m.msg_id == mid))
                .map(|m| m.msg_type)
                .unwrap_or(msg_type::TEXT);
            self.engine.toggle_reaction(&conv.id, &mid, &icon);
            if self.is_live_session() {
                let has_reaction = self
                    .engine
                    .messages_by_conv
                    .get(&conv.id)
                    .and_then(|list| list.iter().find(|m| m.msg_id == mid))
                    .is_some_and(|m| {
                        m.reactions
                            .iter()
                            .any(|r| r.user_id == my_uid && r.icon == icon)
                    });
                let wire_icon = if has_reaction { icon } else { String::new() };
                let api = self.engine.api.clone();
                let cid = conv.id.clone();
                let is_grp = conv.is_group;
                self.rt.spawn(async move {
                    let _ = api
                        .send_reaction_for_msg(
                            &cid,
                            is_grp,
                            &mid,
                            &cli_mid,
                            target_msg_type,
                            &wire_icon,
                        )
                        .await;
                });
            }
        }
        if let Some((mid, pid, oid)) = vote_action {
            self.engine.vote_poll(&conv.id, &mid, &oid);
            if self.is_live_session() {
                if let (Ok(poll_i64), Ok(opt_i64)) = (
                    pid.trim_start_matches("poll_").parse::<i64>(),
                    oid.trim_start_matches("opt_").parse::<i64>(),
                ) {
                    let api = self.engine.api.clone();
                    self.rt.spawn(async move {
                        let _ = api.vote_poll(poll_i64, &[opt_i64]).await;
                    });
                }
            }
        }
        if let Some((mid, pid)) = close_poll_action {
            if self.engine.close_poll(&conv.id, &mid).is_ok() {
                ui.toast(bi(lang, "Đã đóng bình chọn", "Poll closed")).success();
                if self.is_live_session() {
                    if let Ok(poll_i64) = pid.trim_start_matches("poll_").parse::<i64>() {
                        let api = self.engine.api.clone();
                        self.rt.spawn(async move {
                            let _ = api.end_poll(poll_i64).await;
                        });
                    }
                }
            }
        }
        if let Some((mid, pid, opt_text)) = add_poll_opt_action {
            if self.engine.add_poll_option(&conv.id, &mid, &opt_text).is_ok() {
                if self.is_live_session() {
                    if let Ok(poll_i64) = pid.trim_start_matches("poll_").parse::<i64>() {
                        let api = self.engine.api.clone();
                        self.rt.spawn(async move {
                            let _ = api.add_poll_option(poll_i64, &[opt_text], &[]).await;
                        });
                    }
                }
            }
        }
        if let Some(poll) = view_voters_action {
            self.modals.open_poll_voters(ui, poll);
        }
        if let Some((mid, cli_mid)) = recall_action {
            match self.engine.try_recall_message(&conv.id, &mid) {
                Ok(()) => {
                    ui.toast(bi(lang, "Đã thu hồi tin nhắn", "Message recalled")).success();
                    if self.is_live_session() {
                        let api = self.engine.api.clone();
                        let cid = conv.id.clone();
                        let is_grp = conv.is_group;
                        let client_id = Utc::now().timestamp_millis();
                        self.rt.spawn(async move {
                            let _ = api
                                .undo_message(&cid, is_grp, &mid, &cli_mid, client_id)
                                .await;
                        });
                    }
                }
                Err(e) => {
                    ui.toast(e.to_string()).warning();
                }
            }
        }
        if let Some((mid, cli_mid)) = delete_for_me_action {
            let my_uid = self
                .engine
                .session
                .as_ref()
                .map(|s| s.uid.clone())
                .unwrap_or_default();
            let owner_id = self
                .engine
                .messages_by_conv
                .get(&conv.id)
                .and_then(|list| list.iter().find(|m| m.msg_id == mid))
                .map(|m| m.from_uid.clone())
                .unwrap_or_else(|| my_uid.clone());
            if self.engine.delete_message_for_me(&conv.id, &mid).is_ok() {
                ui.toast(bi(lang, "Đã xóa tin nhắn ở phía bạn", "Message deleted for you")).success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let cid = conv.id.clone();
                    let is_grp = conv.is_group;
                    let cli_i64 = cli_mid
                        .parse::<i64>()
                        .unwrap_or_else(|_| Utc::now().timestamp_millis());
                    let msgs_payload =
                        build_delete_message_payload(&cid, is_grp, &my_uid, &mid, &cli_mid, &owner_id);
                    self.rt.spawn(async move {
                        let _ = api
                            .delete_message(&cid, is_grp, cli_i64, msgs_payload, true)
                            .await;
                    });
                }
            }
        }
        if let Some(mid) = star_action {
            self.engine.toggle_star_message(&conv.id, &mid);
        }
        if let Some((mid, was_pinned)) = pin_action {
            self.engine.toggle_pin_message(&conv.id, &mid);
            if self.is_live_session() && conv.is_group {
                let api = self.engine.api.clone();
                let gid = conv.id.clone();
                self.rt.spawn(async move {
                    if was_pinned {
                        let _ = api
                            .unpin_board_message(&gid, json!({ "topicId": mid }), 0)
                            .await;
                    } else {
                        let _ = api.pin_board_message(&gid, &mid, 2).await;
                    }
                });
            }
        }
        if let Some(mid) = retry_action {
            self.retry_failed_message(&conv.id, &mid, ui);
        }
        if let Some(msg) = forward_req {
            self.modals.open_forward(ui, msg);
        }
        if let Some(req) = open_photo {
            self.photo_viewer.open_entry_with_carousel(
                ui,
                req.msg_id.as_deref(),
                req.local_path.as_deref(),
                req.remote_url,
                req.title,
                photo_carousel,
                lang,
            );
        }
        if let Some((url, name, open_mode, mid)) = download_file_req {
            self.download_remote_attachment(
                url,
                name,
                open_mode,
                Some(conv.id.clone()),
                Some(mid),
                ui,
            );
        }
        if let Some((mid, local_p, remote_url)) = play_voice_req {
            if self.playing_voice_id.as_deref() == Some(mid.as_str()) {
                self.engine.stop_audio_playback();
                self.playing_voice_id = None;
            } else if let Some(lp) = local_p {
                match self.engine.play_voice_message(std::path::Path::new(&lp)) {
                    Ok(()) => {
                        self.playing_voice_id = Some(mid);
                    }
                    Err(e) => {
                        ui.toast(format!("{}: {e}", bi(lang, "Lỗi phát âm thanh", "Audio playback error")))
                            .warning();
                    }
                }
            } else if let Some(url) = remote_url {
                self.download_remote_attachment(
                    url,
                    format!("{mid}.opus"),
                    DownloadOpenMode::None,
                    Some(conv.id.clone()),
                    Some(mid),
                    ui,
                );
            } else {
                ui.toast(bi(
                    lang,
                    "Tin nhắn thoại mẫu không có tệp âm thanh cục bộ",
                    "Sample voice message has no local audio file",
                ));
            }
        }
        if let Some((mid, txt)) = ai_translate_req {
            let det = zalo_native::zlang::detect_languages(&txt, 2);
            let det_summary = det
                .first()
                .map(|d| format!("{} ({:.0}%)", d.language.to_uppercase(), d.confidence * 100.0))
                .unwrap_or_else(|| "UNKNOWN".into());
            let target_lang = if det.first().map(|d| d.language) == Some("vi") {
                "en"
            } else {
                "vi"
            };
            if self.is_live_session() {
                let api = self.engine.api.clone();
                let tx = self.async_tx.clone();
                let w = ui.waker();
                let src = det.first().map(|d| d.language);
                self.rt.spawn(async move {
                    let res = api
                        .ai_translate_manual(&txt, target_lang, src)
                        .await
                        .map(|v| {
                            v["data"]["translatedText"]
                                .as_str()
                                .or_else(|| v["data"]["text"].as_str())
                                .map(|s| format!("[{det_summary} → {target_lang}] {s}"))
                                .unwrap_or_else(|| format!("[{det_summary}] {txt}"))
                        })
                        .map_err(|e| e.to_string());
                    let _ = tx.send(AsyncEvent::AiTranslateResult {
                        msg_id: mid,
                        translated: res,
                    });
                    w.wake();
                });
            } else {
                self.ai_translations.insert(
                    mid,
                    format!(
                        "{}: {det_summary} ({})",
                        bi(lang, "Ngôn ngữ phát hiện (zlang)", "Detected language (zlang)"),
                        bi(
                            lang,
                            "Dịch trực tuyến khả dụng khi đăng nhập live",
                            "Live AI translation active when signed in"
                        )
                    ),
                );
            }
        }
        if let Some((mid, voice_url)) = ai_voice2text_req {
            if self.is_live_session() && !voice_url.is_empty() {
                let api = self.engine.api.clone();
                let tx = self.async_tx.clone();
                let w = ui.waker();
                self.rt.spawn(async move {
                    let res = api
                        .ai_voice2text(&voice_url, &mid)
                        .await
                        .map(|v| {
                            v["data"]["text"]
                                .as_str()
                                .unwrap_or("(empty)")
                                .to_string()
                        })
                        .map_err(|e| e.to_string());
                    let _ = tx.send(AsyncEvent::AiVoice2TextResult {
                        msg_id: mid,
                        transcript: res,
                    });
                    w.wake();
                });
            } else {
                self.ai_transcripts.insert(
                    mid,
                    bi(
                        lang,
                        "Voice2Text khả dụng khi đăng nhập phiên Zalo live có URL âm thanh.",
                        "Voice2Text is available in live sessions with uploaded voice URLs.",
                    )
                    .into(),
                );
            }
        }
    }

    pub(crate) fn render_right_info_panel(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let Some(conv) = self.engine.active_conversation().cloned() else {
            return;
        };
        let lang = self.engine.settings.language;
        let conv_ava_bmp =
            self.resolve_conv_avatar(&conv.id, &conv.avatar_url, conv.is_group, conv.is_cloud);

        let mut open_photo: Option<(PathBuf, String)> = None;
        let mut download_req: Option<(String, String, DownloadOpenMode, Option<String>)> = None;
        let mut mute_clicked = false;
        let mut pin_clicked = false;
        let mut label_toggle: Option<i32> = None;
        let mut clear_labels = false;
        let mut rename_group_req: Option<String> = None;
        let mut add_member_req: Option<String> = None;
        let mut remove_member_req: Option<String> = None;
        let mut toggle_admin_req: Option<String> = None;
        let mut regen_invite_req = false;
        let mut leave_group_req = false;
        let mut add_board_req = false;
        let mut del_board_req: Option<String> = None;
        let mut ttl_change_req: Option<i64> = None;
        let mut hide_conv_req = false;
        let mut block_toggle_req = false;
        let mut delete_conv_req = false;

        let (conv_mfl, conv_polls) = {
            let cached = self.cached_conv_ui(&conv.id);
            (cached.mfl.clone(), cached.polls.clone())
        };
        let is_blocked_peer = !conv.is_group
            && !conv.is_cloud
            && self
                .engine
                .friends
                .iter()
                .find(|f| f.user_id == conv.id)
                .is_some_and(|f| f.is_blocked);

        let max_auto_bytes = self
            .engine
            .settings
            .auto_download_media_mb
            .saturating_mul(1024 * 1024);
        let mut media_bmps: HashMap<String, cpui::Bitmap> = HashMap::new();
        if self.show_info_panel && self.info_media_tab == InfoMediaTab::Media {
            for img in &conv_mfl.media {
                if let Some(ref lp) = img.local_path {
                    if let Some(bmp) = self.get_or_load_thumb(lp) {
                        media_bmps.insert(img.media_id.clone(), bmp);
                    }
                } else if !img.url.is_empty() {
                    let active_att = self
                        .engine
                        .messages_by_conv
                        .get(&conv.id)
                        .and_then(|msgs| {
                            msgs.iter().find_map(|m| {
                                m.attachment.as_ref().filter(|a| {
                                    a.id == img.media_id || m.msg_id == img.media_id
                                })
                            })
                        });
                    let thumb_url = active_att
                        .and_then(|a| a.thumb_url.as_deref())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let size_bytes = active_att
                        .map(|a| a.size_bytes)
                        .filter(|&sz| sz > 0)
                        .or_else(|| {
                            conv_mfl
                                .files
                                .iter()
                                .find(|f| f.media_id == img.media_id)
                                .map(|f| f.size_bytes)
                        })
                        .unwrap_or(0);
                    let fetch_url = thumb_url.as_deref().unwrap_or(img.url.as_str());
                    let within_auto_limit = thumb_url.is_some()
                        || size_bytes == 0
                        || size_bytes <= max_auto_bytes;
                    if within_auto_limit {
                        if let Some(bmp) = self.get_or_fetch_remote_image(fetch_url) {
                            media_bmps.insert(img.media_id.clone(), bmp);
                        }
                    } else if let Some(key) = crate::app::normalize_remote_media_url(fetch_url) {
                        if let Some(bmp) = self.thumb_cache.get(&key) {
                            media_bmps.insert(img.media_id.clone(), bmp);
                        }
                    }
                }
            }
        }

        ui.column()
            .w(276)
            .h_fill()
            .bg(colors.panel_bg)
            .border(1, colors.border)
            .p(12)
            .gap(10)
            .children(|ui| {
                ui.column().w_fill().items_center().gap(6).children(|ui| {
                    ui.text(self.engine.i18n.t(lang, "INFO_PANEL_TITLE")).font_semibold();
                    ui.separator();
                    zalo_avatar_with_bitmap(
                        ui,
                        &conv.id,
                        &conv.title,
                        54.0,
                        conv.is_online,
                        conv.is_cloud,
                        conv_ava_bmp.as_ref(),
                        colors,
                    );
                    ui.text(&conv.title).text_size(15.0).font_semibold();
                    ui.row().gap(6).children(|ui| {
                        if ui
                            .button(if conv.muted {
                                bi(lang, "Bật TB", "Unmute")
                            } else {
                                bi(lang, "Tắt TB", "Mute")
                            })
                            .icon(if conv.muted { IconName::Bell } else { IconName::BellOff })
                            .small()
                            .outline()
                            .clicked()
                        {
                            mute_clicked = true;
                        }
                        if ui
                            .button(if conv.pinned {
                                self.engine.i18n.t(lang, "UNPIN")
                            } else {
                                self.engine.i18n.t(lang, "PIN")
                            })
                            .icon(IconName::Pin)
                            .small()
                            .outline()
                            .clicked()
                        {
                            pin_clicked = true;
                        }
                    });
                });

                ui.separator();

                ui.scroll().fill().children(|ui| {
                    ui.column().w_fill().gap(10).children(|ui| {
                        if conv.e2ee_enabled {
                            ui.card().w_fill().p(10).gap(6).children(|ui| {
                                ui.row().gap(6).items_center().children(|ui| {
                                    ui.icon(IconName::ShieldCheck).size(15).text_color(colors.e2ee);
                                    ui.text(self.engine.i18n.t(lang, "E2EE_PROTECTED"))
                                        .font_semibold()
                                        .text_sm()
                                        .text_color(colors.e2ee);
                                });
                                if ui
                                    .button(self.engine.i18n.t(lang, "E2EE_SAFETY_NUMBER"))
                                    .small()
                                    .outline()
                                    .w_fill()
                                    .clicked()
                                {
                                    self.modals.e2ee_modal_conv = Some(conv.id.clone());
                                    ui.open_dialog("e2ee_verify");
                                }
                            });
                        }

                        ui.column().w_fill().gap(4).children(|ui| {
                            ui.row().w_fill().justify_between().items_center().children(|ui| {
                                ui.text(bi(lang, "Thẻ phân loại", "Labels"))
                                    .font_semibold()
                                    .text_sm();
                                ui.row().gap(4).children(|ui| {
                                    if conv.label_id.is_some()
                                        && ui
                                            .button(bi(lang, "Xóa nhãn", "Clear"))
                                            .small()
                                            .ghost()
                                            .clicked()
                                    {
                                        clear_labels = true;
                                    }
                                    if ui
                                        .button(bi(lang, "Sửa", "Edit"))
                                        .icon(IconName::Tag)
                                        .icon_only()
                                        .small()
                                        .ghost()
                                        .tooltip(bi(lang, "Quản lý thẻ phân loại", "Manage Labels"))
                                        .clicked()
                                    {
                                        ui.open_dialog("manage_labels");
                                    }
                                });
                            });
                            let conv_meta = self
                                .engine
                                .conv_meta
                                .get(&conv.id)
                                .cloned()
                                .unwrap_or_default();
                            ui.flow().w_fill().gap(4).children(|ui| {
                                for l in &self.engine.labels.clone() {
                                    let c = color_from_rgb(l.color_rgb);
                                    let active = conv.label_id == Some(l.id)
                                        || conv_meta.label_ids.contains(&l.id);
                                    let (_, r) = ui
                                        .row()
                                        .px(8)
                                        .py(3)
                                        .rounded_full()
                                        .bg(if active { c } else { colors.surface })
                                        .children_with_response(|ui| {
                                            ui.text(&l.name).text_size(11.5).text_color(if active {
                                                Color::hex(0xFFFFFF)
                                            } else {
                                                c
                                            });
                                        });
                                    if r.clicked() {
                                        label_toggle = Some(l.id);
                                    }
                                }
                            });
                        });

                        ui.separator();

                        if conv.is_group {
                            if let Some(g) = self
                                .engine
                                .groups
                                .iter()
                                .find(|g| g.group_id == conv.id)
                                .cloned()
                            {
                                ui.row().w_fill().justify_between().items_center().children(|ui| {
                                    ui.text(format_args!(
                                        "{} ({})",
                                        bi(lang, "Thành viên nhóm", "Group Members"),
                                        g.member_count.max(g.members.len())
                                    ))
                                    .font_semibold()
                                    .text_sm();
                                    ui.row().gap(2).children(|ui| {
                                        if ui
                                            .button(bi(lang, "Đổi tên", "Rename"))
                                            .icon(IconName::Edit)
                                            .icon_only()
                                            .small()
                                            .ghost()
                                            .tooltip(bi(lang, "Đổi tên nhóm", "Rename group"))
                                            .clicked()
                                        {
                                            self.show_group_rename = !self.show_group_rename;
                                            self.group_rename_input = g.name.clone();
                                        }
                                        if ui
                                            .button(bi(lang, "Thêm TV", "Add member"))
                                            .icon(IconName::UserPlus)
                                            .icon_only()
                                            .small()
                                            .ghost()
                                            .tooltip(bi(lang, "Thêm thành viên", "Add member"))
                                            .clicked()
                                        {
                                            self.show_group_add_member = !self.show_group_add_member;
                                        }
                                    });
                                });

                                if self.show_group_rename {
                                    ui.row().w_fill().gap(4).items_center().children(|ui| {
                                        ui.text_input(&mut self.group_rename_input)
                                            .placeholder(bi(lang, "Tên nhóm mới...", "New group name..."))
                                            .small()
                                            .w_fill();
                                        if ui
                                            .button(self.engine.i18n.t(lang, "SAVE"))
                                            .small()
                                            .primary()
                                            .disabled(self.group_rename_input.trim().is_empty())
                                            .clicked()
                                        {
                                            rename_group_req =
                                                Some(self.group_rename_input.trim().to_string());
                                        }
                                    });
                                }

                                if self.show_group_add_member {
                                    let non_members: Vec<Friend> = self
                                        .engine
                                        .friends
                                        .iter()
                                        .filter(|f| !g.members.iter().any(|m| m.user_id == f.user_id))
                                        .cloned()
                                        .collect();
                                    ui.card().w_fill().p(6).gap(4).children(|ui| {
                                        if non_members.is_empty() {
                                            ui.text(bi(
                                                lang,
                                                "Tất cả bạn bè đã ở trong nhóm",
                                                "All friends are already in this group",
                                            ))
                                            .text_size(11.5)
                                            .muted();
                                        } else {
                                            for nf in non_members.into_iter().take(6) {
                                                if ui
                                                    .button(format!("+ {}", nf.effective_name()))
                                                    .small()
                                                    .outline()
                                                    .w_fill()
                                                    .clicked()
                                                {
                                                    add_member_req = Some(nf.user_id);
                                                }
                                            }
                                        }
                                    });
                                }

                                for mem in &g.members {
                                    ui.key(&mem.user_id, |ui| {
                                        ui.row().w_fill().gap(4).items_center().children(|ui| {
                                            status_dot(
                                                ui,
                                                if mem.is_online {
                                                    colors.online
                                                } else {
                                                    colors.text_secondary
                                                },
                                                8.0,
                                            );
                                            ui.text(&mem.display_name).text_sm().truncate().w_fill();
                                            if mem.is_creator {
                                                ui.text(bi(lang, "Trưởng", "Owner"))
                                                    .text_size(10.5)
                                                    .text_color(colors.star);
                                            } else {
                                                if mem.is_admin {
                                                    ui.text(bi(lang, "Phó", "Admin"))
                                                        .text_size(10.5)
                                                        .text_color(colors.primary);
                                                }
                                                let act_r = ui
                                                    .button("⋯")
                                                    .small()
                                                    .ghost()
                                                    .tooltip(bi(lang, "Quản lý thành viên", "Member actions"))
                                                    .response();
                                                ui.dropdown_menu(&act_r).children(|ui| {
                                                    if ui
                                                        .menu_item(if mem.is_admin {
                                                            bi(lang, "Gỡ quyền phó nhóm", "Demote admin")
                                                        } else {
                                                            bi(lang, "Bổ nhiệm phó nhóm", "Promote to admin")
                                                        })
                                                        .icon(IconName::Shield)
                                                        .clicked()
                                                    {
                                                        toggle_admin_req = Some(mem.user_id.clone());
                                                    }
                                                    if ui
                                                        .menu_item(bi(lang, "Xóa khỏi nhóm", "Remove from group"))
                                                        .icon(IconName::UserMinus)
                                                        .danger()
                                                        .clicked()
                                                    {
                                                        remove_member_req = Some(mem.user_id.clone());
                                                    }
                                                });
                                            }
                                        });
                                    });
                                }

                                ui.row().w_fill().gap(4).items_center().children(|ui| {
                                    if let Some(link) = &g.invite_link {
                                        if ui
                                            .button(truncate_str(link, 22))
                                            .icon(IconName::Link)
                                            .small()
                                            .outline()
                                            .w_fill()
                                            .clicked()
                                        {
                                            ui.copy_text(link);
                                            ui.toast(bi(
                                                lang,
                                                "Đã sao chép link tham gia nhóm!",
                                                "Copied group invite link!",
                                            ))
                                            .success();
                                        }
                                    }
                                    if ui
                                        .button(bi(lang, "Tạo link mới", "New link"))
                                        .icon(IconName::Refresh)
                                        .icon_only()
                                        .small()
                                        .outline()
                                        .tooltip(bi(lang, "Tạo lại link mời nhóm", "Regenerate invite link"))
                                        .clicked()
                                    {
                                        regen_invite_req = true;
                                    }
                                });

                                if ui
                                    .button(bi(lang, "Rời khỏi nhóm", "Leave Group"))
                                    .icon(IconName::LogOut)
                                    .small()
                                    .danger()
                                    .outline()
                                    .w_fill()
                                    .clicked()
                                {
                                    leave_group_req = true;
                                }
                                ui.separator();
                            }
                        }

                        if !conv_polls.is_empty() {
                            ui.text(format!(
                                "{} ({})",
                                bi(lang, "Bình chọn", "Polls"),
                                conv_polls.len()
                            ))
                            .font_semibold()
                            .text_sm();
                            for p in &conv_polls {
                                ui.key(&p.id, |ui| {
                                    ui.card().w_fill().p(6).gap(2).children(|ui| {
                                        ui.text(&p.question).text_sm().font_semibold().truncate();
                                        let votes: usize =
                                            p.options.iter().map(|o| o.voter_ids.len()).sum();
                                        ui.text(format_args!(
                                            "{votes} {} • {}",
                                            bi(lang, "lượt chọn", "votes"),
                                            if p.closed {
                                                bi(lang, "Đã đóng", "Closed")
                                            } else {
                                                bi(lang, "Đang mở", "Active")
                                            }
                                        ))
                                        .text_size(11.0)
                                        .muted();
                                    });
                                });
                            }
                            ui.separator();
                        }

                        if conv.is_group {
                            ui.text(self.engine.i18n.t(lang, "BOARD_SECTION"))
                                .font_semibold()
                                .text_sm();
                            for topic in self
                                .engine
                                .board_topics
                                .iter()
                                .filter(|t| t.conv_id == conv.id)
                                .cloned()
                                .collect::<Vec<_>>()
                            {
                                ui.key(&topic.id, |ui| {
                                    ui.card().w_fill().p(8).gap(3).children(|ui| {
                                        ui.row().w_fill().gap(5).items_center().children(|ui| {
                                            ui.icon(if topic.is_reminder {
                                                IconName::AlarmClock
                                            } else {
                                                IconName::FileText
                                            })
                                            .size(13)
                                            .text_color(colors.primary);
                                            ui.text(&topic.title).font_semibold().text_sm().w_fill().truncate();
                                            if ui
                                                .button(self.engine.i18n.t(lang, "DELETE"))
                                                .icon(IconName::Trash)
                                                .icon_only()
                                                .small()
                                                .ghost()
                                                .clicked()
                                            {
                                                del_board_req = Some(topic.id.clone());
                                            }
                                        });
                                        if !topic.body.is_empty() {
                                            ui.text(&topic.body).text_size(12.0).muted();
                                        }
                                        if let Some(rms) = topic.reminder_ms {
                                            ui.text(format!("⏰ {}", format_due_date(rms, lang)))
                                                .text_size(11.0)
                                                .text_color(colors.primary);
                                        }
                                    });
                                });
                            }

                            ui.collapsible(bi(
                                lang,
                                "Thêm ghi chú / nhắc hẹn",
                                "Add Note / Reminder",
                            ))
                            .children(|ui| {
                                ui.column().w_fill().gap(6).children(|ui| {
                                    ui.text_input(&mut self.new_board_title)
                                        .placeholder(bi(lang, "Tiêu đề", "Title"))
                                        .small();
                                    ui.text_input(&mut self.new_board_body)
                                        .placeholder(bi(lang, "Nội dung", "Details"))
                                        .small();
                                    ui.checkbox(
                                        &mut self.new_board_is_reminder,
                                        bi(lang, "Đặt làm Nhắc hẹn", "Create as Reminder"),
                                    );
                                    if self.new_board_is_reminder {
                                        ui.row().gap(4).children(|ui| {
                                            for (h, lbl) in [(1u64, "+1h"), (24, "+24h"), (168, "+7d")] {
                                                let b = ui.button(lbl).small();
                                                let hit = if self.new_board_due_hours == h {
                                                    b.primary().clicked()
                                                } else {
                                                    b.outline().clicked()
                                                };
                                                if hit {
                                                    self.new_board_due_hours = h;
                                                }
                                            }
                                        });
                                    }
                                    if ui
                                        .button(self.engine.i18n.t(lang, "SAVE"))
                                        .small()
                                        .primary()
                                        .disabled(self.new_board_title.trim().is_empty())
                                        .clicked()
                                    {
                                        add_board_req = true;
                                    }
                                });
                            });

                            ui.separator();
                        }

                        ui.tabs(
                            &mut self.info_media_tab,
                            &[
                                (InfoMediaTab::Media, bi(lang, "Ảnh/Video", "Media")),
                                (InfoMediaTab::Files, bi(lang, "Tệp", "Files")),
                                (InfoMediaTab::Links, bi(lang, "Link", "Links")),
                            ],
                        );

                        match self.info_media_tab {
                            InfoMediaTab::Media => {
                                if conv_mfl.media.is_empty() {
                                    ui.text(bi(lang, "Chưa có ảnh hoặc video", "No shared photos/videos"))
                                        .text_sm()
                                        .muted();
                                } else {
                                    ui.flow().w_fill().gap(4).children(|ui| {
                                        for img in &conv_mfl.media {
                                            ui.key(&img.media_id, |ui| {
                                                if let Some(bmp) = media_bmps.get(&img.media_id) {
                                                    let (bw, bh) = bmp.size();
                                                    let scale = (72.0 / (bw.max(1) as f32))
                                                        .min(72.0 / (bh.max(1) as f32));
                                                    let tw = (bw as f32 * scale).max(1.0);
                                                    let th = (bh as f32 * scale).max(1.0);
                                                    let (_, r) = ui
                                                        .row()
                                                        .size(72, 72)
                                                        .center()
                                                        .bg(colors.surface)
                                                        .rounded_sm()
                                                        .overflow_hidden()
                                                        .children_with_response(|ui| {
                                                            ui.image(bmp).size(tw, th);
                                                        });
                                                    if r.clicked() {
                                                        if let Some(ref lp) = img.local_path {
                                                            open_photo = Some((
                                                                PathBuf::from(lp),
                                                                photo_display_title(
                                                                    Some(lp),
                                                                    &img.media_id,
                                                                ),
                                                            ));
                                                        } else if !img.url.is_empty() {
                                                            let fname = format!("{}.jpg", img.media_id);
                                                            download_req = Some((
                                                                img.url.clone(),
                                                                fname.clone(),
                                                                DownloadOpenMode::PhotoViewer {
                                                                    title: fname,
                                                                },
                                                                Some(img.media_id.clone()),
                                                            ));
                                                        }
                                                    }
                                                } else if ui
                                                    .button(truncate_str(&img.media_id, 10))
                                                    .icon(IconName::Image)
                                                    .small()
                                                    .outline()
                                                    .clicked()
                                                {
                                                    if let Some(ref lp) = img.local_path {
                                                        open_photo = Some((
                                                            PathBuf::from(lp),
                                                            photo_display_title(
                                                                Some(lp),
                                                                &img.media_id,
                                                            ),
                                                        ));
                                                    } else if !img.url.is_empty() {
                                                        let fname = format!("{}.jpg", img.media_id);
                                                        download_req = Some((
                                                            img.url.clone(),
                                                            fname.clone(),
                                                            DownloadOpenMode::PhotoViewer {
                                                                title: fname,
                                                            },
                                                            Some(img.media_id.clone()),
                                                        ));
                                                    }
                                                }
                                            });
                                        }
                                    });
                                }
                            }
                            InfoMediaTab::Files => {
                                if conv_mfl.files.is_empty() {
                                    ui.text(bi(lang, "Chưa có tệp đính kèm", "No shared files"))
                                        .text_sm()
                                        .muted();
                                } else {
                                    for f in &conv_mfl.files {
                                        ui.key(&f.media_id, |ui| {
                                            if ui
                                                .button(format!(
                                                    "{} ({})",
                                                    truncate_str(&f.name, 18),
                                                    zalo_native::zfile::format_bytes(f.size_bytes)
                                                ))
                                                .icon(IconName::FileText)
                                                .small()
                                                .ghost()
                                                .w_fill()
                                                .clicked()
                                            {
                                                if let Some(ref lp) = f.local_path {
                                                    let _ = zalo_native::zfile::open_with_system(lp);
                                                } else if let Some(ref url) = f.url {
                                                    download_req = Some((
                                                        url.clone(),
                                                        f.name.clone(),
                                                        DownloadOpenMode::System,
                                                        Some(f.media_id.clone()),
                                                    ));
                                                }
                                            }
                                        });
                                    }
                                }
                            }
                            InfoMediaTab::Links => {
                                if conv_mfl.links.is_empty() {
                                    ui.text(bi(lang, "Chưa có liên kết nào", "No shared links"))
                                        .text_sm()
                                        .muted();
                                } else {
                                    for (li, l) in conv_mfl.links.iter().enumerate() {
                                        ui.key(("lnk", li), |ui| {
                                            let lbl = if !l.title.is_empty() {
                                                truncate_str(&l.title, 26)
                                            } else {
                                                truncate_str(&l.url, 26)
                                            };
                                            if ui
                                                .button(lbl)
                                                .icon(IconName::Link)
                                                .small()
                                                .ghost()
                                                .w_fill()
                                                .clicked()
                                            {
                                                let _ = zalo_native::zfile::open_with_system(&l.url);
                                            }
                                        });
                                    }
                                }
                            }
                        }

                        ui.separator();

                        ui.text(bi(lang, "Tin nhắn tự xóa (TTL)", "Auto-delete Messages"))
                            .font_semibold()
                            .text_sm();
                        ui.row().w_fill().gap(4).flex_wrap().children(|ui| {
                            for (secs, lbl) in [
                                (0i64, bi(lang, "Tắt", "Off")),
                                (86_400, bi(lang, "1 ngày", "1d")),
                                (7 * 86_400, bi(lang, "7 ngày", "7d")),
                                (30 * 86_400, bi(lang, "30 ngày", "30d")),
                            ] {
                                let b = ui.button(lbl).small();
                                let hit = if conv.auto_delete_ttl_secs == secs {
                                    b.primary().clicked()
                                } else {
                                    b.outline().clicked()
                                };
                                if hit {
                                    ttl_change_req = Some(secs);
                                }
                            }
                        });

                        if !conv.is_cloud {
                            if ui
                                .button(self.engine.i18n.t(lang, "HIDE_CHAT"))
                                .icon(IconName::EyeOff)
                                .small()
                                .outline()
                                .w_fill()
                                .clicked()
                            {
                                hide_conv_req = true;
                            }
                            if !conv.is_group
                                && ui
                                    .button(if is_blocked_peer {
                                        bi(lang, "Bỏ chặn người dùng", "Unblock User")
                                    } else {
                                        bi(lang, "Chặn người dùng", "Block User")
                                    })
                                    .icon(IconName::Ban)
                                    .small()
                                    .outline()
                                    .w_fill()
                                    .clicked()
                            {
                                block_toggle_req = true;
                            }
                            if ui
                                .button(bi(lang, "Xóa lịch sử trò chuyện", "Delete Chat History"))
                                .icon(IconName::Trash)
                                .small()
                                .danger()
                                .outline()
                                .w_fill()
                                .clicked()
                            {
                                delete_conv_req = true;
                            }
                        }
                    });
                });
            });

        if mute_clicked {
            self.toggle_conv_mute_and_sync(&conv.id);
        }
        if pin_clicked {
            self.toggle_conv_pin_and_sync(&conv.id);
        }
        if clear_labels {
            self.engine.set_conv_label(&conv.id, None);
            self.sync_conv_labels_live();
        }
        if let Some(lid) = label_toggle {
            let _ = self.engine.toggle_conv_label(&conv.id, lid);
            self.sync_conv_labels_live();
        }
        if let Some(new_name) = rename_group_req {
            if self.engine.rename_group(&conv.id, &new_name).is_ok() {
                self.show_group_rename = false;
                ui.toast(bi(lang, "Đã đổi tên nhóm!", "Group renamed!")).success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let gid = conv.id.clone();
                    self.rt.spawn(async move {
                        let _ = api.update_group_info(&gid, &new_name).await;
                    });
                }
            }
        }
        if let Some(uid) = add_member_req {
            if self.engine.add_group_member(&conv.id, &uid).is_ok() {
                ui.toast(bi(lang, "Đã thêm thành viên vào nhóm!", "Added member to group!"))
                    .success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let gid = conv.id.clone();
                    self.rt.spawn(async move {
                        let _ = api.invite_group_members(&gid, &[uid], lang).await;
                    });
                }
            }
        }
        if let Some(uid) = remove_member_req {
            if self.engine.remove_group_member(&conv.id, &uid).is_ok() {
                ui.toast(bi(lang, "Đã xóa thành viên khỏi nhóm!", "Removed member from group!"))
                    .success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let gid = conv.id.clone();
                    self.rt.spawn(async move {
                        let _ = api.kick_group_members(&gid, &[uid]).await;
                    });
                }
            }
        }
        if let Some(uid) = toggle_admin_req {
            if let Ok(is_admin) = self.engine.toggle_group_admin(&conv.id, &uid) {
                ui.toast(if is_admin {
                    bi(lang, "Đã bổ nhiệm phó nhóm!", "Promoted to admin!")
                } else {
                    bi(lang, "Đã gỡ quyền phó nhóm!", "Demoted from admin!")
                })
                .success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let gid = conv.id.clone();
                    self.rt.spawn(async move {
                        if is_admin {
                            let _ = api.add_group_admins(&gid, &[uid]).await;
                        } else {
                            let _ = api.remove_group_admins(&gid, &[uid]).await;
                        }
                    });
                }
            }
        }
        if regen_invite_req {
            if self.is_live_session() {
                let api = self.engine.api.clone();
                let gid = conv.id.clone();
                let tx = self.async_tx.clone();
                let w = ui.waker();
                self.rt.spawn(async move {
                    if let Ok(v) = api.new_group_link(&gid).await {
                        if let Some(link) = v["data"]["link"].as_str() {
                            let _ = tx.send(AsyncEvent::GroupInviteLinkLoaded {
                                group_id: gid,
                                link: link.to_string(),
                            });
                            w.wake();
                        }
                    }
                });
            } else if let Ok(link) = self.engine.regenerate_group_invite_link(&conv.id) {
                ui.copy_text(&link);
                ui.toast(bi(
                    lang,
                    "Đã tạo & sao chép link mời nhóm mới!",
                    "Generated & copied new invite link!",
                ))
                .success();
            }
        }
        if leave_group_req {
            if self.engine.leave_group(&conv.id).is_ok() {
                ui.toast(bi(lang, "Đã rời khỏi nhóm", "Left group")).success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let gid = conv.id.clone();
                    self.rt.spawn(async move {
                        let _ = api.leave_group(&gid, false, lang).await;
                    });
                }
            }
        }
        if add_board_req {
            let rem_ms = if self.new_board_is_reminder {
                Some(Utc::now().timestamp_millis() + (self.new_board_due_hours as i64) * 3_600_000)
            } else {
                None
            };
            if let Ok(topic) = self.engine.add_board_topic(
                &conv.id,
                &self.new_board_title,
                &self.new_board_body,
                self.new_board_is_reminder,
                rem_ms,
            ) {
                self.new_board_title.clear();
                self.new_board_body.clear();
                ui.toast(bi(lang, "Đã lưu ghi chú bảng tin!", "Board topic saved!")).success();
                if self.is_live_session() && conv.is_group {
                    let api = self.engine.api.clone();
                    let gid = conv.id.clone();
                    let btype = if topic.is_reminder { 3 } else { 1 };
                    self.rt.spawn(async move {
                        let _ = api
                            .create_board_topic(
                                &gid,
                                btype,
                                json!({ "title": topic.title, "body": topic.body }),
                                0,
                            )
                            .await;
                    });
                }
            }
        }
        if let Some(tid) = del_board_req {
            let _ = self.engine.delete_board_topic(&tid);
        }
        if let Some(secs) = ttl_change_req {
            if self.engine.set_conv_auto_delete_ttl(&conv.id, secs).is_ok() {
                ui.toast(bi(
                    lang,
                    "Đã cập nhật thời gian tự xóa tin nhắn",
                    "Updated auto-delete TTL",
                ))
                .success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let cid = conv.id.clone();
                    let is_grp = conv.is_group;
                    self.rt.spawn(async move {
                        let _ = api.update_auto_delete(&cid, is_grp, secs, lang).await;
                    });
                }
            }
        }
        if hide_conv_req {
            self.modals
                .open_hidden_pin(ui, HiddenPinMode::HideConv(conv.id.clone()));
        }
        if block_toggle_req {
            if let Ok(now_blocked) = self.engine.toggle_block_friend(&conv.id) {
                ui.toast(if now_blocked {
                    bi(lang, "Đã chặn người dùng", "User blocked")
                } else {
                    bi(lang, "Đã bỏ chặn người dùng", "User unblocked")
                })
                .success();
                if self.is_live_session() {
                    let api = self.engine.api.clone();
                    let uid = conv.id.clone();
                    self.rt.spawn(async move {
                        if now_blocked {
                            let _ = api.block_user(&uid).await;
                        } else {
                            let _ = api.unblock_user(&uid).await;
                        }
                    });
                }
            }
        }
        if delete_conv_req {
            self.delete_conv_and_sync(&conv.id);
        }
        if let Some((p, title)) = open_photo {
            let carousel = build_photo_carousel(self.engine.active_messages());
            self.photo_viewer
                .open_file_with_carousel(ui, &p, title, carousel, lang);
        }
        if let Some((url, name, open_mode, mid)) = download_req {
            self.download_remote_attachment(
                url,
                name,
                open_mode,
                Some(conv.id.clone()),
                mid,
                ui,
            );
        }
    }
}

fn is_inline_photo_type(mt: i32) -> bool {
    matches!(
        mt,
        msg_type::PHOTO
            | msg_type::PHOTO_2
            | msg_type::PHOTO_GROUP
            | msg_type::DOODLE
            | msg_type::GIF
    )
}

fn is_sticker_msg_type(mt: i32) -> bool {
    matches!(
        mt,
        msg_type::STICKER
            | msg_type::STICKER_2
            | msg_type::AI_STICKER
            | msg_type::FSS_STICKER
            | msg_type::NATIVE_STICKER
            | msg_type::PHOTO_STICKER
    )
}

pub(crate) enum TimelineEntry<'a> {
    Single(&'a Message),
    PhotoGroup(Vec<&'a Message>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AlbumTile {
    pub index: usize,
    pub width: f32,
    pub height: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AlbumRow {
    pub tiles: Vec<AlbumTile>,
    pub height: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AlbumLayout {
    pub rows: Vec<AlbumRow>,
    pub total_width: f32,
    pub total_height: f32,
    pub spacing: f32,
}

pub(crate) fn is_photo_placeholder_text(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("[Photo]")
        || trimmed == "[Hình ảnh]"
        || trimmed == "[hình ảnh]"
}

fn is_groupable_photo(m: &Message) -> bool {
    !m.is_recalled
        && m.poll.is_none()
        && is_inline_photo_type(m.msg_type)
        && m.attachment.is_some()
}

fn is_legacy_fallback_photo(m: &Message) -> bool {
    is_groupable_photo(m)
        && matches!(
            m.msg_type,
            msg_type::PHOTO | msg_type::PHOTO_2 | msg_type::PHOTO_GROUP
        )
        && m.quote.is_none()
        && m.attachment
            .as_ref()
            .and_then(|a| a.group_layout_id.as_deref())
            .filter(|s| !s.is_empty())
            .is_none()
        && is_photo_placeholder_text(&m.content)
}

pub(crate) fn group_timeline_messages<'a>(msgs: &'a [Message]) -> Vec<TimelineEntry<'a>> {
    const LEGACY_GROUP_WINDOW_MS: i64 = 2000;
    let mut out = Vec::with_capacity(msgs.len());
    let mut i = 0usize;
    while i < msgs.len() {
        let first = &msgs[i];
        if !is_groupable_photo(first) {
            out.push(TimelineEntry::Single(first));
            i += 1;
            continue;
        }

        let explicit_gid = first
            .attachment
            .as_ref()
            .and_then(|a| a.group_layout_id.as_deref())
            .filter(|s| !s.is_empty());

        if let Some(gid) = explicit_gid {
            let mut group = vec![first];
            let mut j = i + 1;
            while j < msgs.len() {
                let cand = &msgs[j];
                let cand_gid = cand
                    .attachment
                    .as_ref()
                    .and_then(|a| a.group_layout_id.as_deref())
                    .filter(|s| !s.is_empty());
                if is_groupable_photo(cand)
                    && cand.is_outgoing == first.is_outgoing
                    && cand.from_uid == first.from_uid
                    && cand_gid == Some(gid)
                {
                    group.push(cand);
                    j += 1;
                } else {
                    break;
                }
            }
            if group.len() >= 2 {
                group.sort_by(|a, b| {
                    let a_idx = a.attachment.as_ref().and_then(|att| att.id_in_group);
                    let b_idx = b.attachment.as_ref().and_then(|att| att.id_in_group);
                    let a_cli = a.cli_msg_id.parse::<i64>().ok();
                    let b_cli = b.cli_msg_id.parse::<i64>().ok();
                    (a_idx.is_none(), a_idx.unwrap_or(u32::MAX))
                        .cmp(&(b_idx.is_none(), b_idx.unwrap_or(u32::MAX)))
                        .then_with(|| {
                            (a_cli.is_none(), a_cli.unwrap_or(i64::MAX))
                                .cmp(&(b_cli.is_none(), b_cli.unwrap_or(i64::MAX)))
                        })
                        .then_with(|| a.timestamp_ms.cmp(&b.timestamp_ms))
                        .then_with(|| a.msg_id.cmp(&b.msg_id))
                });
                out.push(TimelineEntry::PhotoGroup(group));
            } else {
                out.push(TimelineEntry::Single(first));
            }
            i = j;
            continue;
        }

        if is_legacy_fallback_photo(first) {
            let mut group = vec![first];
            let first_day = local_day_key(first.timestamp_ms);
            let mut prev_ts = first.timestamp_ms;
            let mut j = i + 1;
            while j < msgs.len() {
                let cand = &msgs[j];
                if is_legacy_fallback_photo(cand)
                    && cand.is_outgoing == first.is_outgoing
                    && cand.from_uid == first.from_uid
                    && local_day_key(cand.timestamp_ms) == first_day
                    && (cand.timestamp_ms - prev_ts).abs() <= LEGACY_GROUP_WINDOW_MS
                {
                    prev_ts = cand.timestamp_ms;
                    group.push(cand);
                    j += 1;
                } else {
                    break;
                }
            }
            if group.len() >= 2 {
                group.sort_by(|a, b| {
                    let a_cli = a.cli_msg_id.parse::<i64>().ok();
                    let b_cli = b.cli_msg_id.parse::<i64>().ok();
                    a.timestamp_ms
                        .cmp(&b.timestamp_ms)
                        .then_with(|| {
                            (a_cli.is_none(), a_cli.unwrap_or(i64::MAX))
                                .cmp(&(b_cli.is_none(), b_cli.unwrap_or(i64::MAX)))
                        })
                        .then_with(|| a.msg_id.cmp(&b.msg_id))
                });
                out.push(TimelineEntry::PhotoGroup(group));
            } else {
                out.push(TimelineEntry::Single(first));
            }
            i = j;
            continue;
        }

        out.push(TimelineEntry::Single(first));
        i += 1;
    }
    out
}

pub(crate) fn cover_fit_rect(
    img_w: u32,
    img_h: u32,
    tile_w: f32,
    tile_h: f32,
) -> (f32, f32, f32, f32) {
    let iw = img_w.max(1) as f32;
    let ih = img_h.max(1) as f32;
    let scale = (tile_w / iw).max(tile_h / ih);
    let draw_w = (iw * scale).max(tile_w);
    let draw_h = (ih * scale).max(tile_h);
    let offset_x = -((draw_w - tile_w) * 0.5).max(0.0);
    let offset_y = -((draw_h - tile_h) * 0.5).max(0.0);
    (draw_w, draw_h, offset_x, offset_y)
}

fn build_justified_album_row(
    indices: &[usize],
    raw_ratios: &[f32],
    container_w: f32,
    spacing: f32,
    min_h: f32,
    max_h: f32,
) -> AlbumRow {
    let k = indices.len();
    let avail_w = (container_w - spacing * (k.saturating_sub(1) as f32)).max(60.0);
    if k == 1 {
        let idx = indices[0];
        let r = raw_ratios[idx].clamp(0.45, 7.5);
        let h = (avail_w / r).clamp(min_h, max_h);
        return AlbumRow {
            tiles: vec![AlbumTile {
                index: idx,
                width: avail_w,
                height: h,
            }],
            height: h,
        };
    }

    let ratios: Vec<f32> = indices
        .iter()
        .map(|&idx| raw_ratios[idx].clamp(0.55, 2.2))
        .collect();
    let sum_r: f32 = ratios.iter().sum::<f32>().max(0.1);
    let h = (avail_w / sum_r).clamp(min_h, max_h);
    let min_tile_w = 60.0_f32.min(avail_w / k as f32);

    let mut widths: Vec<f32> = ratios.iter().map(|&r| avail_w * (r / sum_r)).collect();
    let mut fixed = vec![false; k];
    loop {
        let mut changed = false;
        let mut fixed_sum = 0.0f32;
        let mut flex_sum = 0.0f32;
        for j in 0..k {
            if fixed[j] {
                fixed_sum += widths[j];
            } else if widths[j] < min_tile_w {
                widths[j] = min_tile_w;
                fixed[j] = true;
                fixed_sum += min_tile_w;
                changed = true;
            } else {
                flex_sum += widths[j];
            }
        }
        if !changed {
            break;
        }
        let rem = (avail_w - fixed_sum).max(0.0);
        if flex_sum > 0.0 {
            let scale = rem / flex_sum;
            for j in 0..k {
                if !fixed[j] {
                    widths[j] *= scale;
                }
            }
        } else {
            break;
        }
    }

    let tiles = indices
        .iter()
        .enumerate()
        .map(|(j, &idx)| AlbumTile {
            index: idx,
            width: widths[j],
            height: h,
        })
        .collect();
    AlbumRow { tiles, height: h }
}

pub(crate) fn compute_photo_group_layout(
    dims: &[(Option<u32>, Option<u32>)],
    container_w: f32,
    compact: bool,
) -> AlbumLayout {
    const SPACING: f32 = 2.0;
    let n = dims.len();
    if n == 0 {
        return AlbumLayout {
            rows: vec![],
            total_width: 0.0,
            total_height: 0.0,
            spacing: SPACING,
        };
    }

    let container_w = container_w.max(180.0);
    let raw_ratios: Vec<f32> = dims
        .iter()
        .map(|&(w, h)| match (w, h) {
            (Some(w), Some(h)) if w > 0 && h > 0 => w as f32 / h as f32,
            _ => 1.0,
        })
        .collect();

    let rows: Vec<AlbumRow> = match n {
        1 => vec![build_justified_album_row(
            &[0],
            &raw_ratios,
            container_w,
            SPACING,
            64.0,
            260.0,
        )],
        2 => {
            if raw_ratios[0] >= 2.2 && raw_ratios[1] >= 2.2 {
                vec![
                    build_justified_album_row(&[0], &raw_ratios, container_w, SPACING, 64.0, 180.0),
                    build_justified_album_row(&[1], &raw_ratios, container_w, SPACING, 64.0, 180.0),
                ]
            } else {
                vec![build_justified_album_row(
                    &[0, 1],
                    &raw_ratios,
                    container_w,
                    SPACING,
                    110.0,
                    220.0,
                )]
            }
        }
        3 => {
            if raw_ratios[0] >= 1.25 || raw_ratios.iter().any(|&r| r >= 2.0) || container_w < 240.0
            {
                vec![
                    build_justified_album_row(
                        &[0],
                        &raw_ratios,
                        container_w,
                        SPACING,
                        110.0,
                        200.0,
                    ),
                    build_justified_album_row(
                        &[1, 2],
                        &raw_ratios,
                        container_w,
                        SPACING,
                        90.0,
                        165.0,
                    ),
                ]
            } else {
                vec![build_justified_album_row(
                    &[0, 1, 2],
                    &raw_ratios,
                    container_w,
                    SPACING,
                    95.0,
                    185.0,
                )]
            }
        }
        4 => vec![
            build_justified_album_row(&[0, 1], &raw_ratios, container_w, SPACING, 95.0, 170.0),
            build_justified_album_row(&[2, 3], &raw_ratios, container_w, SPACING, 95.0, 170.0),
        ],
        5 => vec![
            build_justified_album_row(&[0, 1], &raw_ratios, container_w, SPACING, 95.0, 165.0),
            build_justified_album_row(
                &[2, 3, 4],
                &raw_ratios,
                container_w,
                SPACING,
                85.0,
                135.0,
            ),
        ],
        6 => vec![
            build_justified_album_row(
                &[0, 1, 2],
                &raw_ratios,
                container_w,
                SPACING,
                90.0,
                145.0,
            ),
            build_justified_album_row(
                &[3, 4, 5],
                &raw_ratios,
                container_w,
                SPACING,
                90.0,
                145.0,
            ),
        ],
        7 => vec![
            build_justified_album_row(&[0, 1], &raw_ratios, container_w, SPACING, 85.0, 135.0),
            build_justified_album_row(&[2, 3], &raw_ratios, container_w, SPACING, 85.0, 135.0),
            build_justified_album_row(
                &[4, 5, 6],
                &raw_ratios,
                container_w,
                SPACING,
                85.0,
                135.0,
            ),
        ],
        8 => vec![
            build_justified_album_row(&[0, 1], &raw_ratios, container_w, SPACING, 85.0, 135.0),
            build_justified_album_row(
                &[2, 3, 4],
                &raw_ratios,
                container_w,
                SPACING,
                85.0,
                135.0,
            ),
            build_justified_album_row(
                &[5, 6, 7],
                &raw_ratios,
                container_w,
                SPACING,
                85.0,
                135.0,
            ),
        ],
        9 => vec![
            build_justified_album_row(
                &[0, 1, 2],
                &raw_ratios,
                container_w,
                SPACING,
                85.0,
                135.0,
            ),
            build_justified_album_row(
                &[3, 4, 5],
                &raw_ratios,
                container_w,
                SPACING,
                85.0,
                135.0,
            ),
            build_justified_album_row(
                &[6, 7, 8],
                &raw_ratios,
                container_w,
                SPACING,
                85.0,
                135.0,
            ),
        ],
        _ => {
            let cols: usize = if compact { 3 } else { 4 };
            let tile_side =
                ((container_w - SPACING * (cols - 1) as f32) / cols as f32).max(60.0);
            (0..n)
                .collect::<Vec<_>>()
                .chunks(cols)
                .map(|chunk| AlbumRow {
                    tiles: chunk
                        .iter()
                        .map(|&idx| AlbumTile {
                            index: idx,
                            width: tile_side,
                            height: tile_side,
                        })
                        .collect(),
                    height: tile_side,
                })
                .collect()
        }
    };

    let total_height = rows.iter().map(|r| r.height).sum::<f32>()
        + SPACING * rows.len().saturating_sub(1) as f32;
    let total_width = rows
        .iter()
        .map(|r| {
            r.tiles.iter().map(|t| t.width).sum::<f32>()
                + SPACING * r.tiles.len().saturating_sub(1) as f32
        })
        .fold(0.0f32, f32::max);

    AlbumLayout {
        rows,
        total_width,
        total_height,
        spacing: SPACING,
    }
}

pub(crate) fn build_photo_carousel(
    msgs: &[Message],
) -> Vec<crate::photo_viewer::PhotoCarouselEntry> {
    let mut out = Vec::new();
    let entries = group_timeline_messages(msgs);
    let mut push_photo = |m: &Message| {
        if !m.is_recalled && is_inline_photo_type(m.msg_type) {
            if let Some(att) = &m.attachment {
                let local_path = att
                    .local_path
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
                let remote_url = att
                    .url
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| att.thumb_url.as_deref().filter(|s| !s.is_empty()))
                    .map(str::to_string);
                if local_path.is_some() || remote_url.is_some() {
                    let fallback = if att.name.trim().is_empty() {
                        m.msg_id.as_str()
                    } else {
                        att.name.as_str()
                    };
                    out.push(crate::photo_viewer::PhotoCarouselEntry {
                        msg_id: m.msg_id.clone(),
                        local_path,
                        remote_url,
                        title: photo_display_title(att.local_path.as_deref(), fallback),
                    });
                }
            }
        }
    };
    for entry in entries {
        match entry {
            TimelineEntry::Single(m) => push_photo(m),
            TimelineEntry::PhotoGroup(group) => {
                for m in group {
                    push_photo(m);
                }
            }
        }
    }
    out
}

fn matches_cloud_filter(m: &Message, filter: CloudCategoryFilter) -> bool {
    match filter {
        CloudCategoryFilter::All => true,
        CloudCategoryFilter::Photos => matches!(
            m.msg_type,
            msg_type::PHOTO
                | msg_type::PHOTO_2
                | msg_type::PHOTO_GROUP
                | msg_type::DOODLE
                | msg_type::VIDEO
                | msg_type::GIF
        ),
        CloudCategoryFilter::Files => matches!(m.msg_type, msg_type::FILE | msg_type::FOLDER),
        CloudCategoryFilter::Links => {
            m.msg_type == msg_type::LINK_CLIENT || extract_first_url(&m.content).is_some()
        }
        CloudCategoryFilter::Notes => {
            m.msg_type == msg_type::TEXT && extract_first_url(&m.content).is_none()
        }
    }
}

fn active_at_mention_query(text: &str) -> Option<(usize, &str)> {
    let at_pos = text.rfind('@')?;
    if at_pos > 0 {
        let prev = text[..at_pos].chars().next_back()?;
        if !prev.is_whitespace() {
            return None;
        }
    }
    let after = &text[at_pos + 1..];
    if after.contains('\n') || after.chars().count() > 24 {
        return None;
    }
    Some((at_pos, after))
}

pub(crate) fn inline_photo_display_size(bw: u32, bh: u32, max_w: f32, max_h: f32) -> (f32, f32) {
    let w = bw.max(1) as f32;
    let h = bh.max(1) as f32;
    let scale = (max_w / w).min(max_h / h).min(1.0);
    ((w * scale).max(1.0), (h * scale).max(1.0))
}

pub(crate) fn build_delete_message_payload(
    conv_id: &str,
    is_group: bool,
    my_uid: &str,
    msg_id: &str,
    cli_msg_id: &str,
    owner_id: &str,
) -> serde_json::Value {
    let dest_id = if is_group {
        conv_id.trim_start_matches(limits::GROUPID_PREFIX)
    } else if owner_id == my_uid {
        conv_id
    } else {
        my_uid
    };
    json!([{
        "cliMsgId": cli_msg_id,
        "globalMsgId": msg_id,
        "ownerId": owner_id,
        "destId": dest_id,
    }])
}

pub(crate) fn photo_display_title(local_path: Option<&str>, fallback_id: &str) -> String {
    local_path
        .and_then(|lp| Path::new(lp).file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| fallback_id.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_composer_enter_action(
    composer_text: &mut String,
    pre_input_text: &str,
    is_multiline: bool,
    focused: bool,
    submitted: bool,
    enter_pressed: bool,
    shift_held: bool,
    ctrl_held: bool,
    enter_to_send: bool,
) -> bool {
    let should_send_key = (enter_to_send && !shift_held) || (!enter_to_send && ctrl_held);
    if is_multiline {
        if focused && enter_pressed && should_send_key {
            *composer_text = pre_input_text.to_string();
            if composer_text.trim().is_empty() {
                composer_text.clear();
                false
            } else {
                true
            }
        } else {
            false
        }
    } else if submitted {
        if should_send_key {
            if composer_text.trim().is_empty() {
                composer_text.clear();
                false
            } else {
                true
            }
        } else {
            composer_text.push('\n');
            false
        }
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_message(mt: i32) -> Message {
        Message {
            msg_id: "m_1".into(),
            cli_msg_id: "1700000000000".into(),
            conv_id: "cloud".into(),
            from_uid: "u_me".into(),
            sender_name: "Me".into(),
            msg_type: mt,
            content: String::new(),
            timestamp_ms: 1_700_000_000_000,
            status: msg_type::STATUS_SENT,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: None,
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        }
    }

    #[test]
    fn test_repro_inline_photo_display_size_clamps_both_width_and_height() {
        let (w_wide, h_wide) = inline_photo_display_size(1200, 600, 300.0, 360.0);
        assert!((w_wide - 300.0).abs() < 0.01 && (h_wide - 150.0).abs() < 0.01);

        let (w_tall, h_tall) = inline_photo_display_size(300, 1200, 300.0, 360.0);
        assert!(
            h_tall <= 360.01 && (h_tall - 360.0).abs() < 0.01,
            "tall portrait height must clamp to 360.0, got ({w_tall}, {h_tall})"
        );
        assert!(
            (w_tall - 90.0).abs() < 0.01,
            "tall portrait width must preserve 1:4 aspect ratio at 90.0, got {w_tall}"
        );

        let (w_small, h_small) = inline_photo_display_size(120, 80, 300.0, 360.0);
        assert!((w_small - 120.0).abs() < 0.01 && (h_small - 80.0).abs() < 0.01);
    }

    #[test]
    fn test_repro_build_delete_message_payload_matches_zalo_schema() {
        let out_1_1 = build_delete_message_payload(
            "u_peer",
            false,
            "u_me",
            "999001",
            "1700000000123",
            "u_me",
        );
        assert_eq!(out_1_1[0]["cliMsgId"], "1700000000123");
        assert_eq!(out_1_1[0]["globalMsgId"], "999001");
        assert_eq!(out_1_1[0]["ownerId"], "u_me");
        assert_eq!(out_1_1[0]["destId"], "u_peer");

        let in_1_1 = build_delete_message_payload(
            "u_peer",
            false,
            "u_me",
            "999002",
            "1700000000124",
            "u_peer",
        );
        assert_eq!(in_1_1[0]["ownerId"], "u_peer");
        assert_eq!(in_1_1[0]["destId"], "u_me");

        let grp = build_delete_message_payload(
            "g123456",
            true,
            "u_me",
            "999003",
            "1700000000125",
            "u_other",
        );
        assert_eq!(grp[0]["cliMsgId"], "1700000000125");
        assert_eq!(grp[0]["globalMsgId"], "999003");
        assert_eq!(grp[0]["ownerId"], "u_other");
        assert_eq!(grp[0]["destId"], "123456");
    }

    #[test]
    fn test_repro_matches_cloud_filter_photo2_photo_group_and_folder() {
        assert!(matches_cloud_filter(
            &sample_message(msg_type::PHOTO_2),
            CloudCategoryFilter::Photos
        ));
        assert!(
            matches_cloud_filter(
                &sample_message(msg_type::PHOTO_GROUP),
                CloudCategoryFilter::Photos
            ),
            "PHOTO_GROUP must match Cloud Photos filter"
        );
        assert!(
            matches_cloud_filter(
                &sample_message(msg_type::FOLDER),
                CloudCategoryFilter::Files
            ),
            "FOLDER must match Cloud Files filter"
        );
    }

    #[test]
    fn test_repro_photo_display_title_extracts_filename_from_local_path() {
        assert_eq!(
            photo_display_title(Some("/tmp/media/vacation_photo.png"), "m_42"),
            "vacation_photo.png"
        );
        assert_eq!(photo_display_title(None, "m_42"), "m_42");
    }

    #[test]
    fn test_repro_multiline_enter_restores_pre_enter_text_without_stray_newline() {
        let mut buf = "Dong 1\n\nDong 2".to_string();
        let should_send = resolve_composer_enter_action(
            &mut buf,
            "Dong 1\nDong 2",
            true,
            true,
            false,
            true,
            false,
            false,
            true,
        );
        assert!(should_send);
        assert_eq!(buf, "Dong 1\nDong 2");

        let mut blank = "  \n  \n".to_string();
        let should_send_blank = resolve_composer_enter_action(
            &mut blank,
            "  \n  ",
            true,
            true,
            false,
            true,
            false,
            false,
            true,
        );
        assert!(!should_send_blank);
        assert!(blank.is_empty());
    }

    #[test]
    fn test_repro_ctrl_enter_sends_when_enter_to_send_is_disabled() {
        let mut single = "Hello".to_string();
        let send_single = resolve_composer_enter_action(
            &mut single,
            "Hello",
            false,
            true,
            true,
            true,
            false,
            true,
            false,
        );
        assert!(send_single);
        assert_eq!(single, "Hello");

        let mut multi = "A\nB\n".to_string();
        let send_multi = resolve_composer_enter_action(
            &mut multi,
            "A\nB",
            true,
            true,
            false,
            true,
            false,
            true,
            false,
        );
        assert!(send_multi);
        assert_eq!(multi, "A\nB");
    }

    #[allow(clippy::too_many_arguments)]
    fn sample_photo(
        msg_id: &str,
        cli_msg_id: &str,
        from_uid: &str,
        is_outgoing: bool,
        ts: i64,
        content: &str,
        local_path: Option<&str>,
        url: Option<&str>,
        group_layout_id: Option<&str>,
        id_in_group: Option<u32>,
        total_item_in_group: Option<u32>,
    ) -> Message {
        let mut m = sample_message(msg_type::PHOTO);
        m.msg_id = msg_id.into();
        m.cli_msg_id = cli_msg_id.into();
        m.from_uid = from_uid.into();
        m.is_outgoing = is_outgoing;
        m.timestamp_ms = ts;
        m.content = content.into();
        m.attachment = Some(Attachment {
            id: msg_id.into(),
            name: format!("{msg_id}.jpg"),
            mime_type: "image/jpeg".into(),
            size_bytes: 1024,
            url: url.map(str::to_string),
            thumb_url: url.map(str::to_string),
            local_path: local_path.map(str::to_string),
            width: Some(1200),
            height: Some(900),
            duration_secs: None,
            ocr_text: None,
            transfer_progress: Some(1.0),
            group_layout_id: group_layout_id.map(str::to_string),
            id_in_group,
            total_item_in_group,
        });
        m
    }

    #[test]
    fn test_is_photo_placeholder_text_distinguishes_placeholders_from_captions() {
        assert!(is_photo_placeholder_text(""));
        assert!(is_photo_placeholder_text("   "));
        assert!(is_photo_placeholder_text("[Hình ảnh]"));
        assert!(is_photo_placeholder_text("[Photo]"));
        assert!(!is_photo_placeholder_text("Ảnh buổi họp"));
        assert!(!is_photo_placeholder_text("Check this [Photo] out"));
    }

    #[test]
    fn test_group_timeline_messages_explicit_group_interleaved_and_legacy_fallback() {
        let p2 = sample_photo("m2", "1002", "u_a", false, 5000, "[Hình ảnh]", None, Some("https://cdn/2.jpg"), Some("grp_1"), Some(2), Some(3));
        let p0 = sample_photo("m0", "1000", "u_a", false, 5000, "[Hình ảnh]", None, Some("https://cdn/0.jpg"), Some("grp_1"), Some(0), Some(3));
        let p1 = sample_photo("m1", "1001", "u_a", false, 5000, "[Hình ảnh]", None, Some("https://cdn/1.jpg"), Some("grp_1"), Some(1), Some(3));
        let mut txt = sample_message(msg_type::TEXT);
        txt.msg_id = "m_txt".into();
        txt.content = "Interleaved".into();
        txt.timestamp_ms = 5100;
        let p_after = sample_photo("m3", "1003", "u_a", false, 5200, "[Hình ảnh]", None, Some("https://cdn/3.jpg"), Some("grp_1"), Some(3), Some(4));
        let p_other_sender = sample_photo("m4", "1004", "u_b", false, 5250, "[Hình ảnh]", None, Some("https://cdn/4.jpg"), Some("grp_1"), Some(4), Some(4));

        let explicit_msgs = [p2, p0, p1, txt, p_after, p_other_sender];
        let entries = group_timeline_messages(&explicit_msgs);
        assert_eq!(entries.len(), 4, "expected [PhotoGroup(3), Single(txt), Single(m3), Single(m4)]");
        match &entries[0] {
            TimelineEntry::PhotoGroup(g) => {
                let ids: Vec<&str> = g.iter().map(|m| m.msg_id.as_str()).collect();
                assert_eq!(ids, vec!["m0", "m1", "m2"], "PhotoGroup must sort by id_in_group");
            }
            TimelineEntry::Single(_) => panic!("expected PhotoGroup for matching group_layout_id"),
        }
        assert!(matches!(entries[1], TimelineEntry::Single(m) if m.msg_id == "m_txt"));
        assert!(matches!(entries[2], TimelineEntry::Single(m) if m.msg_id == "m3"));
        assert!(matches!(entries[3], TimelineEntry::Single(m) if m.msg_id == "m4"));

        let leg1 = sample_photo("l1", "2001", "u_a", false, 10_000, "[Hình ảnh]", None, Some("https://cdn/l1.jpg"), None, None, None);
        let leg2 = sample_photo("l2", "2002", "u_a", false, 11_500, "[Hình ảnh]", None, Some("https://cdn/l2.jpg"), None, None, None);
        let spaced = sample_photo("l3", "2003", "u_a", false, 15_000, "[Hình ảnh]", None, Some("https://cdn/l3.jpg"), None, None, None);
        let captioned = sample_photo("l4", "2004", "u_a", false, 15_500, "Ảnh buổi họp", None, Some("https://cdn/l4.jpg"), None, None, None);

        let legacy_msgs = [leg1, leg2, spaced, captioned];
        let leg_entries = group_timeline_messages(&legacy_msgs);
        assert_eq!(leg_entries.len(), 3, "expected [PhotoGroup(l1,l2), Single(l3), Single(l4)]");
        match &leg_entries[0] {
            TimelineEntry::PhotoGroup(g) => {
                let ids: Vec<&str> = g.iter().map(|m| m.msg_id.as_str()).collect();
                assert_eq!(ids, vec!["l1", "l2"]);
            }
            TimelineEntry::Single(_) => panic!("expected legacy fallback PhotoGroup"),
        }
        assert!(matches!(leg_entries[1], TimelineEntry::Single(m) if m.msg_id == "l3"));
        assert!(matches!(leg_entries[2], TimelineEntry::Single(m) if m.msg_id == "l4"));
    }

    #[test]
    fn test_compute_photo_group_layout_invariants_across_counts_and_banners() {
        let container_w = 384.0;
        let compact_w = 290.0;

        let check_layout = |layout: &AlbumLayout, expected_n: usize, max_w: f32, label: &str| {
            let mut seen = Vec::new();
            for row in &layout.rows {
                assert!(!row.tiles.is_empty(), "{label}: empty row");
                let row_w: f32 = row.tiles.iter().map(|t| t.width).sum::<f32>()
                    + layout.spacing * (row.tiles.len().saturating_sub(1) as f32);
                assert!(
                    row_w <= max_w + 1.0,
                    "{label}: row width {row_w} exceeds container_w {max_w}"
                );
                for t in &row.tiles {
                    assert!(
                        t.width >= 60.0 && t.height >= 60.0,
                        "{label}: tile {} too small ({}x{})",
                        t.index,
                        t.width,
                        t.height
                    );
                    seen.push(t.index);
                }
            }
            seen.sort_unstable();
            assert_eq!(seen, (0..expected_n).collect::<Vec<_>>(), "{label}: missing or duplicate tiles");
        };

        let l2 = compute_photo_group_layout(&[(Some(1200), Some(900)), (Some(900), Some(1200))], container_w, false);
        check_layout(&l2, 2, container_w, "2-normal");
        assert_eq!(l2.rows.len(), 1, "2 normal photos should share 1 row");

        let l2_banner = compute_photo_group_layout(&[(Some(1408), Some(203)), (Some(1408), Some(203))], container_w, false);
        check_layout(&l2_banner, 2, container_w, "2-banners");
        assert_eq!(l2_banner.rows.len(), 2, "2 ultra-wide banners must stack into 2 rows");

        for n in [3usize, 4, 5, 6, 9] {
            let dims: Vec<(Option<u32>, Option<u32>)> = (0..n)
                .map(|i| if i % 2 == 0 { (Some(1536), Some(2048)) } else { (Some(1600), Some(1000)) })
                .collect();
            let l = compute_photo_group_layout(&dims, container_w, false);
            check_layout(&l, n, container_w, &format!("{n}-photos"));
            if n == 6 {
                assert!(
                    l.total_height <= 520.0,
                    "6 photos must have compact total height <= 520px, got {}",
                    l.total_height
                );
            }
        }

        let dims19: Vec<(Option<u32>, Option<u32>)> = (0..19).map(|_| (Some(1200), Some(800))).collect();
        let l19_desk = compute_photo_group_layout(&dims19, container_w, false);
        check_layout(&l19_desk, 19, container_w, "19-desktop");
        assert_eq!(l19_desk.rows[0].tiles.len(), 4, "19 photos desktop must use 4 columns");
        assert!(
            (l19_desk.rows[0].tiles[0].width - l19_desk.rows[0].tiles[0].height).abs() < 1.0,
            "19 photos desktop tiles must be square"
        );

        let l19_compact = compute_photo_group_layout(&dims19, compact_w, true);
        check_layout(&l19_compact, 19, compact_w, "19-compact");
        assert_eq!(l19_compact.rows[0].tiles.len(), 3, "19 photos compact must use 3 columns");
        assert!(
            (l19_compact.rows[0].tiles[0].width - l19_compact.rows[0].tiles[0].height).abs() < 1.0,
            "19 photos compact tiles must be square"
        );
    }

    #[test]
    fn test_build_photo_carousel_includes_local_and_remote_only_entries() {
        let mut msgs = vec![sample_photo(
            "m_local",
            "3000",
            "u_me",
            true,
            10_000,
            "[Hình ảnh]",
            Some("/tmp/local_photo.jpg"),
            Some("https://cdn.zalo.me/0.jpg"),
            Some("grp_c"),
            Some(0),
            Some(6),
        )];
        for i in 1..=5u32 {
            msgs.push(sample_photo(
                &format!("m_remote_{i}"),
                &format!("{}", 3000 + i),
                "u_me",
                true,
                10_000 + i as i64,
                "[Hình ảnh]",
                None,
                Some(&format!("https://cdn.zalo.me/{i}.jpg")),
                Some("grp_c"),
                Some(i),
                Some(6),
            ));
        }
        let carousel = build_photo_carousel(&msgs);
        assert_eq!(
            carousel.len(),
            6,
            "carousel must include 1 local + 5 remote-only photos (6 total), got {}",
            carousel.len()
        );
        assert_eq!(carousel[0].msg_id, "m_local");
        assert!(carousel[0].local_path.is_some());
        for (i, entry) in carousel.iter().enumerate().skip(1) {
            assert_eq!(entry.msg_id, format!("m_remote_{i}"));
            assert!(entry.local_path.is_none());
            assert_eq!(
                entry.remote_url.as_deref(),
                Some(format!("https://cdn.zalo.me/{i}.jpg").as_str())
            );
        }
    }

    #[test]
    fn test_cpui_offscreen_cover_fit_centers_and_clips_without_stretch() {
        use cpui::{App, Bitmap, Context, Offscreen, Theme};

        let (w, h) = (100u32, 200u32);
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            let px: [u8; 4] = if y < 50 {
                [255, 0, 0, 255]
            } else if y < 150 {
                [0, 255, 0, 255]
            } else {
                [0, 0, 255, 255]
            };
            for _ in 0..w {
                rgba.extend_from_slice(&px);
            }
        }
        let bmp = Bitmap::from_rgba(w, h, rgba).unwrap();
        let (draw_w, draw_h, ox, oy) = cover_fit_rect(w, h, 100.0, 100.0);
        assert!((draw_w - 100.0).abs() < 0.01);
        assert!((draw_h - 200.0).abs() < 0.01);
        assert!((ox - 0.0).abs() < 0.01);
        assert!((oy - (-50.0)).abs() < 0.01);

        struct CoverApp {
            bmp: Bitmap,
            draw_w: f32,
            draw_h: f32,
            ox: f32,
            oy: f32,
        }
        impl App for CoverApp {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.column().fill().p(20).children(|ui| {
                    ui.stack()
                        .size(100, 100)
                        .rounded_sm()
                        .overflow_hidden()
                        .children(|ui| {
                            ui.image(&self.bmp)
                                .size(self.draw_w, self.draw_h)
                                .offset(self.ox, self.oy);
                        });
                });
            }
        }

        let mut target = Offscreen::new(140.0, 140.0, 1.0).unwrap();
        let mut ctx = Context::new(Theme::light());
        let mut app = CoverApp {
            bmp,
            draw_w,
            draw_h,
            ox,
            oy,
        };
        ctx.frame(&mut target, &mut app);
        let snap = target.snapshot();
        let pixel_rgb = |x: u32, y: u32| -> (u8, u8, u8) {
            let p = snap.pixels[(y * snap.width + x) as usize];
            (((p >> 16) & 0xff) as u8, ((p >> 8) & 0xff) as u8, (p & 0xff) as u8)
        };

        for (px, py) in [(70, 26), (70, 70), (70, 114)] {
            let (r, g, b) = pixel_rgb(px, py);
            assert!(
                g > 220 && r < 30 && b < 30,
                "expected centered GREEN crop at ({px},{py}), got rgb=({r},{g},{b})"
            );
        }
        for (px, py) in [(70, 5), (70, 134)] {
            let (r, g, b) = pixel_rgb(px, py);
            assert!(
                r > 240 && g > 240 && b > 240,
                "expected clipped white background outside tile at ({px},{py}), got rgb=({r},{g},{b})"
            );
        }
    }
}
