//! Core reactive Zalo application engine coordinating storage, crypto, E2EE, HTTP API,
//! realtime WebSocket, Linux native addons, and UI state snapshots.

use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;

use zalo_e2ee::E2eeEngine;
use zalo_native::os_linux;
use zalo_native::zaudio::{AudioPlayer, VoiceRecorder};
use zalo_native::zcall::CallEngine;
use zalo_native::zlang::I18nCatalog;
use zalo_net::{spawn_socket_engine_on, SocketConfig, SocketHandle, ZaloApiClient};
use zalo_protocol::constants::{limits, msg_type};
use zalo_protocol::crypto::{decrypt_socket_payload, encrypt_socket_payload, ParamsEncryptor};
use zalo_protocol::models::*;
use zalo_storage::ZaloStorage;

use crate::demo::seed_demo_workspace;
use crate::e2ee_bridge::{E2eeConvState, PreparedE2eeWire, PreparedOutgoingMessage};
use crate::emoji::{default_sticker_categories, expand_zalo_shortcodes};
use crate::features::extract_first_url;

/// Process-wide strictly monotonic millisecond ID generator so rapid multi-photo
/// or burst sends within the same millisecond never collide on `cli_msg_id` or
/// `Attachment.id` (which backs SQLite `image.mediaId PRIMARY KEY`).
pub fn next_unique_msg_ms_id() -> i64 {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST_MS_ID: AtomicI64 = AtomicI64::new(0);
    let now = Utc::now().timestamp_millis();
    let mut prev = LAST_MS_ID.load(Ordering::Relaxed);
    loop {
        let next = now.max(prev.saturating_add(1));
        match LAST_MS_ID.compare_exchange_weak(prev, next, Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BenchmarkReport {
    pub sqlite_89_tables_verified: usize,
    pub batch_insert_5000_msgs_ms: f64,
    pub insert_msgs_per_sec: f64,
    pub vietnamese_fts5_search_us: f64,
    pub params_encryptor_1000_ops_ms: f64,
    pub ws_aes_gcm_zlib_1000_ops_ms: f64,
    pub signal_e2ee_500_msgs_ms: f64,
    pub process_rss_mb: f64,
}

pub struct ZaloEngine {
    pub data_dir: PathBuf,
    pub(crate) root_data_dir: PathBuf,
    pub storage: Arc<ZaloStorage>,
    pub api: ZaloApiClient,
    pub e2ee: E2eeEngine,
    pub i18n: I18nCatalog,
    pub call_engine: CallEngine,
    pub voice_recorder: VoiceRecorder,
    pub audio_player: AudioPlayer,
    pub settings: AppSettings,
    pub server_config: ServerConfig,
    pub session: Option<LoginSession>,
    pub session_meta: SessionMeta,
    pub auth_expired: bool,
    pub qr_session: Option<QrSession>,
    pub socket_handle: Option<SocketHandle>,
    pub ws_rx: Option<mpsc::UnboundedReceiver<RealtimeEvent>>,

    // Reactive in-memory view state (fast O(1) UI reads)
    pub conversations: Vec<Conversation>,
    pub conv_meta: HashMap<String, ConversationMeta>,
    pub active_conv_id: Option<String>,
    pub messages_by_conv: HashMap<String, Vec<Message>>,
    pub friends: Vec<Friend>,
    pub friend_meta: HashMap<String, FriendMeta>,
    pub blocked_friends: Vec<Friend>,
    pub friend_requests: Vec<FriendRequest>,
    pub groups: Vec<Group>,
    pub labels: Vec<ConvLabel>,
    pub todos: Vec<TodoItem>,
    pub quick_messages: Vec<QuickMessage>,
    pub board_topics: Vec<BoardTopic>,
    pub sticker_categories: Vec<StickerCategory>,
    pub recent_sticker_ids: Vec<String>,
    pub recent_emojis: Vec<String>,
    pub search_results: Vec<SearchResult>,
    pub typing_expiries: HashMap<(String, String), Instant>,
    pub e2ee_conv_states: HashMap<String, E2eeConvState>,
    pub e2ee_bundle_submitted: bool,
    pub last_prepared_e2ee: Option<(String, PreparedE2eeWire)>,
    pub hidden_convs_unlocked: bool,
    pub perf: PerfMetrics,
    pub status_banner: Option<String>,
    pub started_at: Instant,

    pub last_notification: Option<(String, String)>,
    pub notification_count: usize,
    pub chime_count: usize,
    pub suppress_os_side_effects: bool,

    pub(crate) pending_request_phones: HashMap<String, String>,
}

impl ZaloEngine {
    pub fn initialize(data_dir: PathBuf, domain_override: Option<String>) -> Result<Self> {
        let started_at = Instant::now();
        std::fs::create_dir_all(&data_dir)?;
        let db_path = data_dir.join("zalo_v26.db");
        let imei = os_linux::generate_linux_imei();
        let hostname = os_linux::get_hostname();

        let storage = Arc::new(ZaloStorage::open(&db_path, &imei)?);
        let mut settings = storage.load_settings()?;
        if let Some(d) = domain_override {
            settings.domain = d;
        }
        if settings.download_dir.is_empty() {
            settings.download_dir = dirs::download_dir()
                .unwrap_or_else(|| data_dir.join("downloads"))
                .to_string_lossy()
                .to_string();
        }

        let proxy_opt = if settings.proxy_url.trim().is_empty() {
            None
        } else {
            Some(settings.proxy_url.as_str())
        };
        let api = ZaloApiClient::new_with_proxy(&settings.domain, imei.clone(), hostname.clone(), proxy_opt)
            .or_else(|_| ZaloApiClient::new(&settings.domain, imei, hostname))?;
        let i18n = I18nCatalog::new();
        let db_tables_count = storage.count_tables().unwrap_or(0);
        let e2ee = E2eeEngine::new("local");

        let mut engine = Self {
            root_data_dir: data_dir.clone(),
            data_dir,
            storage,
            api,
            e2ee,
            i18n,
            call_engine: CallEngine::new(),
            voice_recorder: VoiceRecorder::new(),
            audio_player: AudioPlayer::new(),
            settings,
            server_config: ServerConfig::default(),
            session: None,
            session_meta: SessionMeta::default(),
            auth_expired: false,
            qr_session: None,
            socket_handle: None,
            ws_rx: None,
            conversations: vec![],
            conv_meta: HashMap::new(),
            active_conv_id: None,
            messages_by_conv: HashMap::new(),
            friends: vec![],
            friend_meta: HashMap::new(),
            blocked_friends: vec![],
            friend_requests: vec![],
            groups: vec![],
            labels: vec![],
            todos: vec![],
            quick_messages: vec![],
            board_topics: vec![],
            sticker_categories: default_sticker_categories(),
            recent_sticker_ids: vec![],
            recent_emojis: vec![],
            search_results: vec![],
            typing_expiries: HashMap::new(),
            e2ee_conv_states: HashMap::new(),
            e2ee_bundle_submitted: false,
            last_prepared_e2ee: None,
            hidden_convs_unlocked: false,
            perf: PerfMetrics {
                startup_ms: started_at.elapsed().as_secs_f64() * 1000.0,
                rss_mb: os_linux::get_process_rss_mb(),
                db_tables_count,
                ..Default::default()
            },
            status_banner: None,
            started_at,
            last_notification: None,
            notification_count: 0,
            chime_count: 0,
            suppress_os_side_effects: false,
            pending_request_phones: HashMap::new(),
        };

        if let Ok(Some(saved)) = engine.storage.load_session() {
            if let Some(ref dkey) = saved.dkey {
                if !dkey.trim().is_empty() {
                    engine.storage.rekey_cipher(dkey);
                }
            }
            if !saved.is_demo {
                let _ = engine.api.set_session_credentials(
                    saved.uid.clone(),
                    saved.zpw_sek.clone(),
                    saved.zpw_enk.clone(),
                    Some(saved.endpoints.clone()),
                    Some(saved.cookies.clone()),
                );
            }
            engine.session_meta.send2me_id = engine
                .storage
                .get_meta("session_send2me_id")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty());
            engine
                .api
                .set_send2me_id(engine.session_meta.send2me_id.clone());
            engine.restore_or_init_e2ee_identity(&saved.uid)?;
            engine.session = Some(saved);
            engine.ensure_cloud_conversation()?;
            engine.hydrate_from_storage()?;
        }

        engine.perf.startup_ms = started_at.elapsed().as_secs_f64() * 1000.0;
        Ok(engine)
    }

    pub fn is_logged_in(&self) -> bool {
        self.session.is_some()
    }

    pub fn hydrate_from_storage(&mut self) -> Result<()> {
        self.conversations = self.storage.list_conversations()?;
        self.friends = self.storage.list_friends()?;
        self.blocked_friends = self.storage.list_blocked_friends()?;
        self.friend_requests = self.storage.list_friend_requests()?;
        self.groups = self.storage.list_groups()?;
        self.labels = self.storage.list_labels()?;
        self.todos = self.storage.list_todos()?;
        self.quick_messages = self.storage.list_quick_messages()?;
        self.board_topics = self.storage.list_board_topics(None)?;

        self.conv_meta.clear();
        for c in &self.conversations {
            if let Ok(meta) = self.storage.get_conversation_meta(&c.id) {
                self.conv_meta.insert(c.id.clone(), meta);
            }
        }
        self.friend_meta.clear();
        for f in &self.friends {
            if let Ok(meta) = self.storage.get_friend_meta(&f.user_id) {
                self.friend_meta.insert(f.user_id.clone(), meta);
            }
        }

        let stored_packs = self.storage.list_sticker_packs().unwrap_or_default();
        if stored_packs.is_empty() {
            self.sticker_categories = default_sticker_categories();
            for pack in &self.sticker_categories {
                let _ = self.storage.upsert_sticker_pack(pack);
            }
        } else {
            self.sticker_categories = stored_packs;
        }
        self.recent_sticker_ids = self.storage.list_recent_sticker_ids(24).unwrap_or_default();
        self.recent_emojis = self
            .storage
            .get_meta("recent_emojis_v1")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        if let Some(uid) = self
            .session
            .as_ref()
            .map(|s| s.uid.clone())
            .filter(|u| !u.is_empty())
        {
            if self.e2ee.local_uid != uid {
                self.restore_or_init_e2ee_identity(&uid)?;
            } else {
                self.restore_e2ee_sessions_and_groups()?;
            }
        } else {
            self.restore_e2ee_sessions_and_groups()?;
        }

        self.self_heal_stub_conversation_timestamps();
        self.sort_conversations();
        self.sort_contacts_and_groups();

        let keep_active = self
            .active_conv_id
            .as_deref()
            .filter(|id| self.conversations.iter().any(|c| c.id == *id))
            .map(|s| s.to_string());
        if let Some(active) = keep_active {
            let (msgs, query_us) = self.storage.get_messages(&active, 200, None)?;
            self.perf.db_query_us = query_us;
            self.messages_by_conv.insert(active, msgs);
        } else if let Some(first) = self.conversations.first().map(|c| c.id.clone()) {
            self.select_conversation(&first)?;
        }

        self.refresh_perf_metrics();
        Ok(())
    }

    /// Update authenticated user profile from `/api/social/profile/me` response.
    pub fn apply_profile_me(&mut self, me_json: &serde_json::Value) {
        let Some(data) = me_json.get("data") else {
            return;
        };
        let Some(sess) = &mut self.session else {
            return;
        };
        if let Some(name) =
            crate::sync_events::first_non_empty_str(data, &["displayName", "zaloName"])
        {
            sess.profile.display_name = name.to_string();
        }
        if let Some(zn) = crate::sync_events::first_non_empty_str(data, &["zaloName"]) {
            sess.profile.zalo_name = zn.to_string();
        }
        if let Some(ava) = crate::sync_events::first_non_empty_str(data, &["avatar", "avt"]) {
            sess.profile.avatar_url = ava.to_string();
        }
        if let Some(ph) = crate::sync_events::first_non_empty_str(data, &["phoneNumber"]) {
            sess.profile.phone = ph.to_string();
        }
        if let Some(st) = data["status"].as_str() {
            sess.profile.status_text = st.to_string();
        }
        if let Some(uid) = data["userId"].as_str().filter(|s| !s.is_empty()) {
            if sess.uid.is_empty() {
                sess.uid = uid.to_string();
                sess.profile.uid = uid.to_string();
            }
        }
        let _ = self.storage.save_session(sess);
        self.register_current_account();
    }

    /// Enter the full offline/interactive Demo Workspace (seeds SQLite + persistent Signal E2EE + Polls + Todos + OCR sample).
    pub fn enter_demo_workspace(&mut self) -> Result<()> {
        self.restore_or_init_e2ee_identity("me_linux_01")?;
        let seeded = seed_demo_workspace(&self.storage, &mut self.e2ee, &self.data_dir)?;
        let session = LoginSession {
            uid: seeded.profile.uid.clone(),
            imei: self.api.imei(),
            zpw_sek: String::new(),
            zpw_enk: String::new(),
            dkey: None,
            domain: self.settings.domain.clone(),
            cookies: HashMap::new(),
            endpoints: self.api.endpoints(),
            is_demo: true,
            profile: seeded.profile,
        };
        self.storage.save_session(&session)?;
        self.session = Some(session);
        self.auth_expired = false;
        self.e2ee_bundle_submitted = false;
        self.hydrate_from_storage()?;
        self.register_current_account();
        // Select Rust Linux Core Team by default so the user sees rich messages, quotes, photo, file, and poll!
        let _ = self.select_conversation("g_rust_linux");
        self.status_banner = Some(self.bi_status(
            "Đang chạy Demo Workspace — Đầy đủ tính năng Zalo Rust Linux",
            "Running Demo Workspace — Full Zalo Rust Linux feature set",
        ));
        Ok(())
    }

    pub fn sync_endpoints_from_api(&mut self) {
        let fresh = self.api.endpoints();
        if let Some(sess) = &mut self.session {
            if !sess.is_demo {
                sess.endpoints = fresh;
                let _ = self.storage.save_session(sess);
            }
        }
    }

    pub fn start_realtime_socket(&mut self, rt: &tokio::runtime::Handle) {
        if let Some(old) = self.socket_handle.take() {
            old.shutdown();
        }
        let Some(sess) = &self.session else { return };
        if sess.is_demo {
            return;
        }
        let ws_urls = {
            let live = self.api.current_ws_urls();
            if !live.is_empty() {
                live
            } else {
                sess.endpoints.ws_urls.clone()
            }
        };
        if ws_urls.is_empty() {
            return;
        }
        let mut launch = SocketConfig {
            ws_urls,
            cookie_header: self.api.cookie_header_for_ws(),
            domain: sess.domain.clone(),
            ping_interval_secs: self.server_config.socket_ping_interval_secs,
            max_retries: None,
        }
        .with_uid(sess.uid.clone())
        .with_establish_timeout_ms(self.server_config.establish_timeout_ms)
        .with_authen_timeout_ms(self.server_config.authen_timeout_ms);

        if let Some(s2m) = self
            .session_meta
            .send2me_id
            .clone()
            .or_else(|| self.api.send2me_id())
        {
            launch = launch.with_send2me_id(s2m);
        }

        let (handle, rx) = spawn_socket_engine_on(rt, launch);
        self.socket_handle = Some(handle);
        self.ws_rx = Some(rx);
    }

    pub fn select_conversation(&mut self, conv_id: &str) -> Result<()> {
        let resolved_id = if conv_id == "cloud_of_me"
            && !self.conversations.iter().any(|c| c.id == "cloud_of_me")
        {
            self.cloud_conversation_id()
        } else {
            conv_id.to_string()
        };

        self.active_conv_id = Some(resolved_id.clone());
        let (msgs, query_us) = self.storage.get_messages(&resolved_id, 200, None)?;
        self.perf.db_query_us = query_us;
        self.messages_by_conv.insert(resolved_id.clone(), msgs);
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == resolved_id) {
            if c.unread_count > 0 {
                c.unread_count = 0;
                let _ = self.storage.upsert_conversation(c);
            }
        }
        if let Some(meta) = self.conv_meta.get_mut(&resolved_id) {
            if meta.unread_marked {
                meta.unread_marked = false;
                let _ = self.storage.save_conversation_meta(&resolved_id, meta);
            }
        }
        Ok(())
    }

    pub fn active_conversation(&self) -> Option<&Conversation> {
        let id = self.active_conv_id.as_deref()?;
        self.conversations.iter().find(|c| c.id == id)
    }

    pub fn active_messages(&self) -> &[Message] {
        self.active_conv_id
            .as_deref()
            .and_then(|id| self.messages_by_conv.get(id))
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Prepare and locally persist an outgoing text message:
    /// - Expands `/shortcut` quick messages and all 1,636 authentic Zalo PC emoji shortcodes
    /// - Enforces `limits::LIMIT_MESSAGE_CHARS` (`2500`)
    /// - Encrypts via real Signal E2EE (1:1 Double Ratchet or Group SenderKey) when enabled,
    ///   returning authentic wire Base64 (`0x01`/`0x03`/`0x04`) and NEVER leaking plaintext!
    /// - Detects `http://` / `https://` URLs cleanly while preserving full text content
    pub fn prepare_text_message(
        &mut self,
        conv_id: &str,
        raw_text: &str,
        quote: Option<QuoteRef>,
    ) -> Result<PreparedOutgoingMessage> {
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("empty message"));
        }

        // Expand `/shortcut` quick messages
        let expanded_qm = self
            .quick_messages
            .iter()
            .find(|q| q.shortcut == trimmed)
            .map(|q| q.content.clone())
            .unwrap_or_else(|| trimmed.to_string());
        let content = expand_zalo_shortcodes(&expanded_qm);

        let char_len = content.chars().count();
        if char_len > limits::LIMIT_MESSAGE_CHARS {
            bail!(
                "Tin nhắn vượt quá giới hạn {} ký tự (hiện tại {} ký tự)",
                limits::LIMIT_MESSAGE_CHARS,
                char_len
            );
        }

        let prepared_wire = self.encrypt_outgoing_for_wire(conv_id, &content)?;
        let e2ee_status = if prepared_wire.is_some() {
            msg_type::E2EE
        } else {
            0
        };

        let now = next_unique_msg_ms_id();
        let my_uid = self.current_uid();
        let my_name = self.current_display_name();

        let detected_url = extract_first_url(&content);
        let (mtype, link_att) = if let Some(url) = detected_url {
            let host = url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or(&url)
                .to_string();
            (
                msg_type::LINK_CLIENT,
                Some(Attachment {
                    id: format!("link_{now}"),
                    name: host,
                    mime_type: "text/uri-list".into(),
                    size_bytes: 0,
                    url: Some(url),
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
            )
        } else {
            (msg_type::TEXT, None)
        };

        let ttl_secs = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| c.auto_delete_ttl_secs)
            .unwrap_or(0);

        let msg = Message {
            msg_id: format!("msg_{now}_{}", rand::random::<u16>()),
            cli_msg_id: now.to_string(),
            conv_id: conv_id.to_string(),
            from_uid: my_uid,
            sender_name: my_name,
            msg_type: mtype,
            content: content.clone(),
            timestamp_ms: now,
            status: msg_type::STATUS_SENT,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status,
            quote,
            mentions: vec![],
            reactions: vec![],
            attachment: link_att,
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
            c.last_message_preview = content;
            c.last_message_sender = "Bạn".into();
            c.last_message_time_ms = now;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
        self.refresh_perf_metrics();

        let (e2ee_wire_b64, per_device_wire, is_group_e2ee, target_devices) = match prepared_wire {
            Some(wire) => {
                self.last_prepared_e2ee = Some((msg.msg_id.clone(), wire.clone()));
                (
                    Some(wire.wire_b64),
                    wire.per_device_wire,
                    wire.is_group_e2ee,
                    wire.target_devices,
                )
            }
            None => (None, vec![], false, vec![]),
        };

        Ok(PreparedOutgoingMessage {
            message: msg,
            e2ee_wire_b64,
            per_device_wire,
            is_group_e2ee,
            target_devices,
        })
    }

    /// Send a text message (backward-compatible wrapper over `prepare_text_message`; any prepared
    /// E2EE wire ciphertext is retained in `last_prepared_e2ee` / `take_prepared_e2ee`).
    pub fn send_text_message(
        &mut self,
        conv_id: &str,
        raw_text: &str,
        quote: Option<QuoteRef>,
    ) -> Result<Message> {
        Ok(self.prepare_text_message(conv_id, raw_text, quote)?.message)
    }

    pub fn send_sticker_message(&mut self, conv_id: &str, sticker: &StickerItem) -> Result<Message> {
        let now = Utc::now().timestamp_millis();
        let ttl_secs = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| c.auto_delete_ttl_secs)
            .unwrap_or(0);
        let msg = Message {
            msg_id: format!("stk_{now}_{}", rand::random::<u16>()),
            cli_msg_id: now.to_string(),
            conv_id: conv_id.to_string(),
            from_uid: self.current_uid(),
            sender_name: self.current_display_name(),
            msg_type: msg_type::STICKER,
            content: format!("{} {}", sticker.emoji_fallback, sticker.label),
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
            attachment: None,
            poll: None,
            sticker_id: Some(sticker.id.clone()),
            ttl_secs,
        };
        self.storage.upsert_message(&msg)?;
        let _ = self.storage.record_sticker_usage(&sticker.id);
        self.recent_sticker_ids.retain(|id| id != &sticker.id);
        self.recent_sticker_ids.insert(0, sticker.id.clone());
        self.recent_sticker_ids.truncate(24);

        self.messages_by_conv
            .entry(conv_id.to_string())
            .or_default()
            .push(msg.clone());
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.last_message_preview = format!("[Sticker] {}", sticker.label);
            c.last_message_sender = "Bạn".into();
            c.last_message_time_ms = now;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
        Ok(msg)
    }

    pub fn send_attachment_message(
        &mut self,
        conv_id: &str,
        file_path: &Path,
        is_doodle: bool,
    ) -> Result<Message> {
        self.send_attachment_message_with_bundle(conv_id, file_path, is_doodle, None)
    }

    pub fn send_attachment_message_with_bundle(
        &mut self,
        conv_id: &str,
        file_path: &Path,
        is_doodle: bool,
        photo_bundle: Option<&PhotoBundleMeta>,
    ) -> Result<Message> {
        if zalo_native::zfile::is_blocked_extension(file_path) {
            return Err(anyhow!(
                "Định dạng tệp không được hỗ trợ vì lý do bảo mật"
            ));
        }
        let meta = std::fs::metadata(file_path)?;
        let head = std::fs::read(file_path)
            .map(|b| b.into_iter().take(16).collect::<Vec<_>>())
            .unwrap_or_default();
        let mime = zalo_native::zfile::detect_mime(file_path, &head).to_string();
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_img = mime.starts_with("image/");
        let is_vid = mime.starts_with("video/")
            || matches!(ext.as_str(), "mp4" | "mkv" | "mov" | "webm" | "avi");
        let name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();

        let now = next_unique_msg_ms_id();
        let mut width: Option<u32> = None;
        let mut height: Option<u32> = None;
        let mut duration_secs: Option<u32> = None;
        let mut thumb_url: Option<String> = None;

        if is_img {
            if let Ok(im) = zalo_native::zimage::inspect_image_file(file_path) {
                width = Some(im.width);
                height = Some(im.height);
            }
        } else if is_vid {
            if let Ok(vm) = zalo_native::mp4thumb::probe_video(file_path) {
                if vm.width > 0 {
                    width = Some(vm.width);
                }
                if vm.height > 0 {
                    height = Some(vm.height);
                }
                if vm.duration_secs > 0.0 {
                    duration_secs = Some(vm.duration_secs.round().max(1.0) as u32);
                }
            }
            let thumbs_dir = self.data_dir.join("thumbs");
            if std::fs::create_dir_all(&thumbs_dir).is_ok() {
                let thumb_path = thumbs_dir.join(format!("vthumb_{now}_{}.png", rand::random::<u16>()));
                if zalo_native::mp4thumb::extract_video_thumbnail_bounded(
                    file_path,
                    &thumb_path,
                    320,
                    320,
                    1.0,
                )
                .is_ok()
                {
                    thumb_url = Some(thumb_path.to_string_lossy().to_string());
                }
            }
        }

        let mtype = if is_doodle {
            msg_type::DOODLE
        } else if is_img {
            msg_type::PHOTO
        } else if is_vid {
            msg_type::VIDEO
        } else {
            msg_type::FILE
        };

        let ttl_secs = self
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| c.auto_delete_ttl_secs)
            .unwrap_or(0);

        let active_bundle = if is_img && !is_doodle {
            photo_bundle.filter(|b| b.total_item_in_group > 1 && !b.group_layout_id.is_empty())
        } else {
            None
        };

        let msg = Message {
            msg_id: format!("att_{now}_{}", rand::random::<u16>()),
            cli_msg_id: now.to_string(),
            conv_id: conv_id.to_string(),
            from_uid: self.current_uid(),
            sender_name: self.current_display_name(),
            msg_type: mtype,
            content: if is_doodle {
                "[Hình vẽ Doodle]".into()
            } else {
                name.clone()
            },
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
                id: format!("f_{now}"),
                name: name.clone(),
                mime_type: mime,
                size_bytes: meta.len(),
                url: None,
                thumb_url,
                local_path: Some(file_path.to_string_lossy().to_string()),
                width,
                height,
                duration_secs,
                ocr_text: None,
                transfer_progress: Some(1.0),
                group_layout_id: active_bundle.map(|b| b.group_layout_id.clone()),
                id_in_group: active_bundle.map(|b| b.id_in_group),
                total_item_in_group: active_bundle.map(|b| b.total_item_in_group),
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
            c.last_message_preview = if is_doodle {
                "[Hình vẽ Doodle]".into()
            } else if is_img {
                format!("[Hình ảnh] {name}")
            } else if is_vid {
                format!("[Video] {name}")
            } else {
                format!("[Tệp] {name}")
            };
            c.last_message_sender = "Bạn".into();
            c.last_message_time_ms = now;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
        self.refresh_perf_metrics();
        Ok(msg)
    }

    pub fn send_poll_message(
        &mut self,
        conv_id: &str,
        question: &str,
        options: Vec<String>,
        allow_multi: bool,
        anonymous: bool,
    ) -> Result<Message> {
        let now = next_unique_msg_ms_id();
        let my_uid = self.current_uid();
        let my_name = self.current_display_name();
        let poll = Poll {
            id: format!("poll_{now}"),
            conv_id: conv_id.to_string(),
            question: question.to_string(),
            creator_id: my_uid.clone(),
            creator_name: my_name.clone(),
            options: options
                .into_iter()
                .enumerate()
                .filter(|(_, t)| !t.trim().is_empty())
                .map(|(i, text)| PollOption {
                    id: format!("opt_{i}"),
                    text,
                    voter_ids: vec![],
                })
                .collect(),
            allow_multi_choice: allow_multi,
            anonymous,
            closed: false,
            created_ms: now,
            expire_ms: None,
        };
        let msg = Message {
            msg_id: format!("pollmsg_{now}"),
            cli_msg_id: now.to_string(),
            conv_id: conv_id.to_string(),
            from_uid: my_uid,
            sender_name: my_name,
            msg_type: msg_type::POLL,
            content: format!("Bình chọn: {question}"),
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
            attachment: None,
            poll: Some(poll),
            sticker_id: None,
            ttl_secs: 0,
        };
        self.storage.upsert_message(&msg)?;
        self.messages_by_conv
            .entry(conv_id.to_string())
            .or_default()
            .push(msg.clone());
        if let Some(c) = self.conversations.iter_mut().find(|c| c.id == conv_id) {
            c.last_message_preview = msg.content.clone();
            c.last_message_sender = "Bạn".into();
            c.last_message_time_ms = now;
            let _ = self.storage.upsert_conversation(c);
        }
        self.sort_conversations();
        Ok(msg)
    }

    pub fn vote_poll(&mut self, conv_id: &str, msg_id: &str, option_id: &str) {
        let my_uid = self.current_uid();
        if let Some(list) = self.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                if let Some(p) = &mut m.poll {
                    if !p.closed {
                        if !p.allow_multi_choice {
                            for o in &mut p.options {
                                o.voter_ids.retain(|v| v != &my_uid);
                            }
                        }
                        if let Some(opt) = p.options.iter_mut().find(|o| o.id == option_id) {
                            if opt.voter_ids.contains(&my_uid) {
                                opt.voter_ids.retain(|v| v != &my_uid);
                            } else {
                                opt.voter_ids.push(my_uid);
                            }
                        }
                        let _ = self.storage.upsert_poll(p);
                    }
                }
                let _ = self.storage.upsert_message(m);
            }
        }
    }

    pub fn save_settings(&self) -> Result<()> {
        self.storage.save_settings(&self.settings)
    }

    pub fn total_unread(&self) -> u32 {
        self.conversations.iter().map(|c| c.unread_count).sum()
    }

    fn conversation_has_activity(c: &Conversation) -> bool {
        c.is_cloud
            || c.last_message_time_ms > 0
            || !c.last_message_preview.is_empty()
            || !c.draft_text.trim().is_empty()
            || c.unread_count > 0
    }

    pub fn sort_conversations(&mut self) {
        self.conversations.sort_by_cached_key(|c| {
            (
                !c.pinned,
                !Self::conversation_has_activity(c),
                std::cmp::Reverse(c.last_message_time_ms),
                zalo_storage::vietnamese_sort_key(&c.title),
                c.id.clone(),
            )
        });
    }

    pub fn sort_contacts_and_groups(&mut self) {
        self.friends.sort_by_cached_key(|f| {
            (
                zalo_storage::vietnamese_sort_key(f.effective_name()),
                f.user_id.clone(),
            )
        });
        self.groups.sort_by_cached_key(|g| {
            (
                zalo_storage::vietnamese_sort_key(&g.name),
                g.group_id.clone(),
            )
        });
        self.blocked_friends.sort_by_cached_key(|f| {
            (
                zalo_storage::vietnamese_sort_key(f.effective_name()),
                f.user_id.clone(),
            )
        });
    }

    pub fn refresh_perf_metrics(&mut self) {
        self.perf.rss_mb = os_linux::get_process_rss_mb();
        self.perf.cached_conversations = self.conversations.len();
        self.perf.cached_messages = self.storage.count_messages().unwrap_or(0);
        self.perf.e2ee_sessions = self.e2ee.session_count();
    }

    /// Run a thorough self-contained high-performance benchmark across SQLite, Vietnamese FTS5,
    /// Zalo wire crypto (ParamsEncryptor + AES-GCM-16B-IV+zlib), and Signal Protocol E2EE.
    pub fn run_benchmark_suite() -> Result<BenchmarkReport> {
        let db = ZaloStorage::open_in_memory("bench-seed")?;
        let tables = db.count_tables()?;
        let mut msgs = Vec::with_capacity(5000);
        for i in 0..5000 {
            msgs.push(Message {
                msg_id: format!("bench_{i}"),
                cli_msg_id: format!("c_{i}"),
                conv_id: "bench_conv".into(),
                from_uid: "u1".into(),
                sender_name: "Nguyễn Văn A".into(),
                msg_type: 1,
                content: if i == 4242 {
                    "Hiệu suất Zalo viết lại bằng Rust chạy siêu nhanh trên Linux!".into()
                } else {
                    format!("Tin nhắn kiểm thử hiệu suất số {i} trong hệ thống")
                },
                timestamp_ms: 1700000000000 + i as i64 * 100,
                status: 3,
                is_outgoing: i % 2 == 0,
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
            });
        }
        let t_ins = Instant::now();
        db.upsert_messages_batch(&msgs)?;
        let insert_ms = t_ins.elapsed().as_secs_f64() * 1000.0;
        let insert_per_sec = 5000.0 / (insert_ms / 1000.0);

        let (hits, fts_us) = db.search_messages("hieu suat zalo viet lai", None, 20)?;
        if hits.is_empty() {
            return Err(anyhow!(
                "FTS5 benchmark failed to match Vietnamese folded text"
            ));
        }

        let enc = ParamsEncryptor::with_ext(30, "bench-imei", 1700000000000, "deadbeef")?;
        let sample_json = r#"{"imei":"bench-imei","language":"vi","message":"Xin chào Zalo Rust"}"#;
        let t_p = Instant::now();
        for _ in 0..1000 {
            let c = enc.encrypt_json(sample_json)?;
            let p = enc.decrypt_response(&c)?;
            debug_assert_eq!(p.len(), sample_json.len());
        }
        let params_ms = t_p.elapsed().as_secs_f64() * 1000.0;

        let key_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x99u8; 32]);
        let t_ws = Instant::now();
        for _ in 0..1000 {
            let wire = encrypt_socket_payload(sample_json, 2, Some(&key_b64))?;
            let dec = decrypt_socket_payload(&wire, 2, Some(&key_b64))?;
            debug_assert_eq!(dec.len(), sample_json.len());
        }
        let ws_ms = t_ws.elapsed().as_secs_f64() * 1000.0;

        let mut alice = E2eeEngine::new("alice");
        let mut bob = E2eeEngine::new("bob");
        alice.establish_session("bob", &bob.public_bundle(Some(1)))?;
        let first = alice.encrypt_for("bob", b"init")?;
        let _ = bob.decrypt_from("alice", &first)?;
        let ack = bob.encrypt_for("alice", b"ack")?;
        let _ = alice.decrypt_from("bob", &ack)?;

        let t_e2ee = Instant::now();
        for i in 0..500 {
            let msg = format!("E2EE benchmark payload #{i}");
            let env = alice.encrypt_for("bob", msg.as_bytes())?;
            let pt = bob.decrypt_from("alice", &env)?;
            debug_assert_eq!(pt, msg.as_bytes());
        }
        let e2ee_ms = t_e2ee.elapsed().as_secs_f64() * 1000.0;

        Ok(BenchmarkReport {
            sqlite_89_tables_verified: tables,
            batch_insert_5000_msgs_ms: insert_ms,
            insert_msgs_per_sec: insert_per_sec,
            vietnamese_fts5_search_us: fts_us,
            params_encryptor_1000_ops_ms: params_ms,
            ws_aes_gcm_zlib_1000_ops_ms: ws_ms,
            signal_e2ee_500_msgs_ms: e2ee_ms,
            process_rss_mb: os_linux::get_process_rss_mb(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use serde_json::json;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use zalo_e2ee::{
        encode_djb_public_key, EncryptedEnvelope, WIRE_TYPE_PREKEY, WIRE_TYPE_SENDER_KEY,
        WIRE_TYPE_SIGNAL,
    };
    use zalo_protocol::constants::signal_cmd;
    use zalo_protocol::endpoints::ServiceEndpoints;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "zalo_core_parity_{}_{}_{}",
                label,
                std::process::id(),
                n
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> PathBuf {
            self.0.clone()
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_live_session(uid: &str, name: &str, dkey: Option<&str>) -> LoginSession {
        LoginSession {
            uid: uid.into(),
            imei: format!("imei-{uid}"),
            zpw_sek: "sek_test_token".into(),
            zpw_enk: B64.encode([0x42u8; 32]),
            dkey: dkey.map(str::to_string),
            domain: "zalo.me".into(),
            cookies: HashMap::from([("zpw_sek".into(), "sek_test_token".into())]),
            endpoints: ServiceEndpoints::for_domain("zalo.me"),
            is_demo: false,
            profile: UserProfile {
                uid: uid.into(),
                display_name: name.into(),
                zalo_name: name.into(),
                ..Default::default()
            },
        }
    }

    #[test]
    fn test_demo_workspace_e2ee_search_and_benchmark() {
        let dir = TempDirGuard::new("demo_bench");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();
        assert!(eng.is_logged_in());
        assert_eq!(eng.conversations.len(), 6);
        assert_eq!(eng.storage.count_messages().unwrap(), 11);
        assert_eq!(eng.todos.len(), 3);
        assert_eq!(eng.quick_messages.len(), 3);

        // Send message with quick-message shortcut expansion
        let m = eng.send_text_message("g_rust_linux", "/ok", None).unwrap();
        assert!(m.content.contains("xử lý ngay"));

        // Send E2EE message on Minh Anh chat
        let em = eng
            .send_text_message("u_minh_anh", "Tin mật E2EE Rust!", None)
            .unwrap();
        assert_eq!(em.e2ee_status, msg_type::E2EE);
        let prepared = eng.take_prepared_e2ee(&em.msg_id).unwrap();
        assert!(!prepared.is_group_e2ee);
        let raw_wire = B64.decode(&prepared.wire_b64).unwrap();
        assert!(matches!(raw_wire[0], WIRE_TYPE_SIGNAL | WIRE_TYPE_PREKEY));

        // Search Vietnamese without diacritics
        let hits = eng.global_search("tin mat e2ee");
        assert!(hits.iter().any(|h| h.id == em.msg_id));

        // Poll vote
        eng.vote_poll("g_rust_linux", "demo_grp_5", "opt2");

        // Benchmark suite
        let bench = ZaloEngine::run_benchmark_suite().unwrap();
        assert_eq!(bench.sqlite_89_tables_verified, 89);
        assert!(bench.insert_msgs_per_sec > 500.0);
    }

    #[test]
    fn test_i18n_embedded_and_authentic_emoji_shortcodes_suggestions_and_recents() {
        let dir = TempDirGuard::new("emoji_i18n");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;

        let (vi_n, en_n) = eng.i18n.entry_count();
        assert!(vi_n >= 6475 && en_n >= 6475);
        assert_eq!(eng.i18n.t(Language::Vietnamese, "STR_CALL"), "Gọi điện");

        let expanded =
            crate::emoji::expand_zalo_shortcodes("Chào /-heart!\nHẹn 10:30 nhé :) :copyright: https://zalo.me");
        assert!(expanded.contains("❤️!"), "expanded={expanded}");
        assert!(expanded.contains("\n"), "expanded={expanded}");
        assert!(expanded.contains("🙂"), "expanded={expanded}");
        assert!(expanded.contains("©"), "expanded={expanded}");
        assert!(expanded.contains("10:30"), "expanded={expanded}");
        assert!(expanded.contains("https://zalo.me"), "expanded={expanded}");

        assert!(crate::emoji::suggest_emojis("ngọt").iter().any(|e| e == "😋"));
        assert!(crate::emoji::suggest_emojis("sweet").iter().any(|e| e == "😋"));
        assert!(!crate::emoji::quick_reactions().is_empty());

        let cats = crate::emoji::all_picker_emojis();
        let total_emojis: usize = cats.iter().map(|c| c.emojis.len()).sum();
        assert!(total_emojis > 150, "expected >150 emojis, got {total_emojis}");

        eng.enter_demo_workspace().unwrap();
        eng.record_recent_emoji("🦀");
        eng.record_recent_emoji("🐧");
        let cats_with_recents = eng.picker_emoji_categories();
        assert_eq!(cats_with_recents[0].id, "recent");
        assert_eq!(cats_with_recents[0].emojis[0], "🐧");
        assert_eq!(cats_with_recents[0].emojis[1], "🦀");

        let stk = eng.sticker_categories[0].stickers[0].clone();
        eng.send_sticker_message("g_rust_linux", &stk).unwrap();
        assert_eq!(eng.recent_sticker_ids.first().map(|s| s.as_str()), Some(stk.id.as_str()));

        drop(eng);
        let restored = ZaloEngine::initialize(dir.path(), None).unwrap();
        assert_eq!(restored.recent_emojis, vec!["🐧", "🦀"]);
        assert_eq!(
            restored.recent_sticker_ids.first().map(|s| s.as_str()),
            Some(stk.id.as_str())
        );
        assert!(restored.sticker_categories.len() >= 2);
    }

    #[test]
    fn test_e2ee_identity_and_sessions_survive_full_restart_with_identical_safety_number() {
        let dir = TempDirGuard::new("e2ee_restart");
        let (reg_id, id_pub, safety_num, group_dist) = {
            let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
            eng.suppress_os_side_effects = true;
            eng.enter_demo_workspace().unwrap();

            let sn = eng.safety_number_for_conv("u_minh_anh").unwrap();
            assert_eq!(sn.split_whitespace().count(), 12);
            let dist = eng.create_group_session("g_rust_linux").unwrap();
            assert!(!dist.is_empty());

            assert!(eng.friend_meta.get("oa_zalopay").is_some_and(|m| m.is_oa));
            assert_eq!(eng.friend_requests.len(), 1);
            assert_eq!(eng.board_topics.len(), 2);

            (
                eng.e2ee.identity.registration_id,
                eng.e2ee.identity.dh_identity.public,
                sn,
                dist,
            )
        };

        let mut restored = ZaloEngine::initialize(dir.path(), None).unwrap();
        assert!(restored.is_logged_in());
        assert_eq!(restored.e2ee.identity.registration_id, reg_id);
        assert_eq!(restored.e2ee.identity.dh_identity.public, id_pub);
        assert_eq!(
            restored.safety_number_for_conv("u_minh_anh").as_deref(),
            Some(safety_num.as_str())
        );
        assert!(restored.e2ee.group_records.contains_key("g_rust_linux"));
        assert_eq!(restored.friend_requests.len(), 1);
        assert_eq!(restored.board_topics.len(), 2);
        assert!(restored.friend_meta.get("oa_zalopay").is_some_and(|m| m.is_oa));

        let mut peer_rec = zalo_e2ee::GroupSenderKeyRecord::new();
        peer_rec.add_from_distribution(&group_dist).unwrap();
        let wire = restored
            .e2ee
            .encrypt_group_wire_b64("g_rust_linux", b"after cold restart")
            .unwrap();
        let env = EncryptedEnvelope::from_zalo_wire_b64(&wire).unwrap();
        assert_eq!(peer_rec.decrypt(&env.bytes).unwrap(), b"after cold restart");
    }

    #[test]
    fn test_e2ee_live_wire_1_1_and_group_zero_plaintext_leak_and_frames_551_552_541_580_581() {
        let dir_a = TempDirGuard::new("e2ee_alice");
        let dir_b = TempDirGuard::new("e2ee_bob");
        let mut alice = ZaloEngine::initialize(dir_a.path(), None).unwrap();
        let mut bob = ZaloEngine::initialize(dir_b.path(), None).unwrap();
        alice.suppress_os_side_effects = true;
        bob.suppress_os_side_effects = true;

        alice
            .activate_live_session(
                make_live_session("u_alice", "Alice", Some("alice_dkey_secret")),
                Some("s2m_alice".into()),
            )
            .unwrap();
        bob.activate_live_session(
            make_live_session("u_bob", "Bob", Some("bob_dkey_secret")),
            Some("s2m_bob".into()),
        )
        .unwrap();

        alice
            .ingest_live_sync_data(
                Some(&json!({ "data": [{ "userId": "u_bob", "displayName": "Bob" }] })),
                None,
            )
            .unwrap();

        alice.toggle_conv_e2ee("u_bob");
        assert_eq!(alice.e2ee_state_for("u_bob"), E2eeConvState::PendingHandshake);
        assert!(!alice.has_e2ee_session_for("u_bob"));
        let err = alice.prepare_text_message("u_bob", "Must NOT send plaintext!", None);
        assert!(err.is_err(), "live E2EE without session must reject send");

        let opk_id = *bob.e2ee.pre_keys.keys().next().unwrap();
        let bob_bundle = bob.e2ee.public_bundle(Some(opk_id));
        alice.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: signal_cmd::E2EE_GET_BUNDLE as u16,
            sub_cmd: 1,
            data: json!({
                "uid": "u_bob",
                "deviceId": 0,
                "registrationId": bob_bundle.registration_id,
                "identityKey": B64.encode(encode_djb_public_key(&bob_bundle.identity_key)),
                "signedPreKeyId": bob_bundle.signed_pre_key_id,
                "signedPreKey": B64.encode(encode_djb_public_key(&bob_bundle.signed_pre_key)),
                "signedPreKeySignature": B64.encode(&bob_bundle.signed_pre_key_signature),
                "preKeyId": opk_id,
                "preKey": B64.encode(encode_djb_public_key(&bob_bundle.pre_key.unwrap())),
            }),
        });
        assert_eq!(alice.e2ee_state_for("u_bob"), E2eeConvState::Established);

        let prep1 = alice
            .prepare_text_message("u_bob", "Tin mật 1:1 qua Signal 551!", None)
            .unwrap();
        let wire1 = prep1.e2ee_wire_b64.clone().unwrap();
        assert_eq!(B64.decode(&wire1).unwrap()[0], WIRE_TYPE_PREKEY);
        assert!(!prep1.is_group_e2ee);

        bob.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: signal_cmd::E2EE_RECEIVE_ONEONE as u16,
            sub_cmd: 1,
            data: json!({
                "msgs": [{
                    "msgId": "srv_e2ee_1",
                    "uidFrom": "u_alice",
                    "fromDeviceId": 0,
                    "dName": "Alice",
                    "content": wire1,
                    "ts": Utc::now().timestamp_millis(),
                }]
            }),
        });
        assert_eq!(
            bob.storage.load_e2ee_deciphered("srv_e2ee_1").unwrap().as_deref(),
            Some("Tin mật 1:1 qua Signal 551!")
        );
        assert!(!bob.e2ee.pre_keys.contains_key(&opk_id));
        assert!(
            !bob.storage
                .load_e2ee_prekeys("u_bob")
                .unwrap()
                .iter()
                .any(|p| p.prekey_id == opk_id)
        );
        assert_eq!(
            alice.safety_number_for_conv("u_bob"),
            bob.safety_number_for_conv("u_alice")
        );

        let before_count = bob.messages_by_conv["u_alice"].len();
        bob.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: signal_cmd::E2EE_RECEIVE_ONEONE as u16,
            sub_cmd: 1,
            data: json!({
                "msgs": [{
                    "msgId": "srv_e2ee_1",
                    "uidFrom": "u_alice",
                    "fromDeviceId": 0,
                    "dName": "Alice",
                    "content": wire1,
                    "ts": Utc::now().timestamp_millis(),
                }]
            }),
        });
        assert_eq!(bob.messages_by_conv["u_alice"].len(), before_count);

        let bob_prep = bob
            .prepare_text_message("u_alice", "Phản hồi Double Ratchet OK!", None)
            .unwrap();
        let bob_wire = bob_prep.e2ee_wire_b64.unwrap();
        assert_eq!(B64.decode(&bob_wire).unwrap()[0], WIRE_TYPE_SIGNAL);
        let dec_reply = alice
            .decrypt_incoming_e2ee_1_1("u_bob", 0, &bob_wire)
            .unwrap();
        assert_eq!(dec_reply.content, "Phản hồi Double Ratchet OK!");

        alice.settings.e2ee_default_new_chats = true;
        let gid = alice.create_group_local("Nhóm Mật E2EE", vec!["u_bob".into()]).unwrap();
        assert!(
            alice.conversations.iter().find(|c| c.id == gid).unwrap().e2ee_enabled,
            "settings.e2ee_default_new_chats must enable E2EE on new groups"
        );
        let dist = alice.create_group_session(&gid).unwrap();
        bob.ingest_group_sender_key_distribution(&gid, "u_alice", &dist)
            .unwrap();
        let grp_prep = alice
            .prepare_text_message(&gid, "Tin mật nhóm 0x04!", None)
            .unwrap();
        assert!(grp_prep.is_group_e2ee);
        let grp_wire = grp_prep.e2ee_wire_b64.unwrap();
        assert_eq!(B64.decode(&grp_wire).unwrap()[0], WIRE_TYPE_SENDER_KEY);

        bob.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: signal_cmd::E2EE_RECEIVE_GROUP as u16,
            sub_cmd: 1,
            data: json!({
                "groupMsgs": [{
                    "msgId": "srv_ge2ee_1",
                    "grid": gid,
                    "uidFrom": "u_alice",
                    "dName": "Alice",
                    "content": grp_wire,
                    "ts": Utc::now().timestamp_millis(),
                }]
            }),
        });
        assert_eq!(
            bob.storage.load_e2ee_deciphered("srv_ge2ee_1").unwrap().as_deref(),
            Some("Tin mật nhóm 0x04!")
        );

        alice.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: signal_cmd::E2EE_DISABLE as u16,
            sub_cmd: 1,
            data: json!({ "uid": "u_bob" }),
        });
        assert!(!alice.conversations.iter().find(|c| c.id == "u_bob").unwrap().e2ee_enabled);
        alice.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: signal_cmd::E2EE_ENABLE as u16,
            sub_cmd: 1,
            data: json!({ "uid": "u_bob" }),
        });
        assert!(alice.conversations.iter().find(|c| c.id == "u_bob").unwrap().e2ee_enabled);
    }

    #[test]
    fn test_live_sync_zero_clobbering_group_details_and_cloud_of_me() {
        let dir = TempDirGuard::new("live_sync");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;

        eng.activate_live_session(
            make_live_session("u_me", "Tôi", Some("live_dkey_123")),
            Some("s2m_cloud_777".into()),
        )
        .unwrap();

        assert!(eng.conversations.iter().any(|c| c.id == "s2m_cloud_777" && c.is_cloud));
        eng.select_conversation("cloud_of_me").unwrap();
        assert_eq!(eng.active_conv_id.as_deref(), Some("s2m_cloud_777"));

        let c_ing = eng
            .ingest_cloud_messages(&json!({
                "data": {
                    "msgs": [{
                        "msgId": "cm_1",
                        "content": "Ghi chú Cloud cá nhân",
                        "msgType": "webchat",
                        "ts": 1_700_000_000_000i64
                    }]
                }
            }))
            .unwrap();
        assert_eq!(c_ing, 1);
        assert!(eng.messages_by_conv["s2m_cloud_777"]
            .iter()
            .any(|m| m.content == "Ghi chú Cloud cá nhân"));

        let friends_payload = json!({
            "data": [{
                "userId": "u_lan",
                "displayName": "Lê Ngọc Lan",
                "phoneNumber": "0911222333",
                "avatar": "https://cdn.zalo.me/lan.jpg",
                "isOnline": 1,
                "lastActionTime": 1_700_000_100_000i64
            }]
        });
        let groups_payload = json!({
            "data": {
                "gridVerMap": { "9001": 7 }
            }
        });
        assert_eq!(
            eng.ingest_live_sync_data(Some(&friends_payload), Some(&groups_payload))
                .unwrap(),
            (1, 1)
        );

        let hydrated = eng
            .ingest_group_details(&json!({
                "data": {
                    "gridInfoMap": {
                        "9001": {
                            "name": "Nhóm Kỹ Thuật Rust",
                            "fullAvt": "https://cdn.zalo.me/g9001.jpg",
                            "desc": "Thảo luận kỹ thuật",
                            "creatorId": "u_me",
                            "adminIds": ["u_me", "u_lan"],
                            "totalMember": 2,
                            "memVerList": ["u_me_1", "u_lan_2"],
                            "link": "https://zalo.me/g/rustvn",
                            "e2ee": 1,
                            "version": 8
                        }
                    }
                }
            }))
            .unwrap();
        assert_eq!(hydrated, 1);
        let g = eng.groups.iter().find(|g| g.group_id == "g9001").unwrap();
        assert_eq!(g.name, "Nhóm Kỹ Thuật Rust");
        assert_eq!(g.members.len(), 2);
        assert!(g.is_e2ee);
        assert_eq!(g.invite_link.as_deref(), Some("https://zalo.me/g/rustvn"));

        let lbl = eng.create_label("VIP", [255, 0, 0]).unwrap();
        eng.toggle_conv_pin("u_lan");
        eng.toggle_conv_mute("u_lan");
        eng.toggle_archive_conv("u_lan");
        eng.toggle_conv_e2ee("u_lan");
        eng.toggle_conv_label("u_lan", lbl.id).unwrap();
        eng.set_conversation_draft("u_lan", "Nháp chưa gửi").unwrap();
        eng.set_conv_auto_delete_ttl("u_lan", 86_400).unwrap();
        eng.set_friend_alias("u_lan", Some("Chị Lan".into())).unwrap();

        eng.ingest_live_sync_data(Some(&friends_payload), Some(&groups_payload))
            .unwrap();
        let lan_c = eng.conversations.iter().find(|c| c.id == "u_lan").unwrap();
        assert!(lan_c.pinned);
        assert!(lan_c.muted);
        assert!(lan_c.archived);
        assert!(lan_c.e2ee_enabled);
        assert_eq!(lan_c.label_id, Some(lbl.id));
        assert_eq!(lan_c.draft_text, "Nháp chưa gửi");
        assert_eq!(lan_c.auto_delete_ttl_secs, 86_400);
        assert_eq!(lan_c.title, "Chị Lan");

        let grp_c = eng.conversations.iter().find(|c| c.id == "g9001").unwrap();
        assert_eq!(grp_c.title, "Nhóm Kỹ Thuật Rust");
        assert!(grp_c.e2ee_enabled);
    }

    #[test]
    fn test_reactions_toggle_aggregation_and_unopened_conv_realtime_events() {
        let dir = TempDirGuard::new("reactions_rt");
        {
            let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
            eng.suppress_os_side_effects = true;
            eng.enter_demo_workspace().unwrap();

            eng.toggle_reaction("g_rust_linux", "demo_grp_1", "❤️");
            let m = eng
                .active_messages()
                .iter()
                .find(|m| m.msg_id == "demo_grp_1")
                .unwrap();
            let agg = eng.aggregated_reactions(m);
            assert!(agg.iter().any(|(ico, cnt, mine)| ico == "❤️" && *cnt == 4 && *mine));
            assert!(agg.iter().any(|(ico, cnt, mine)| ico == "👍" && *cnt == 2 && !*mine));

            eng.toggle_reaction("g_rust_linux", "demo_grp_1", "❤️");
            let m2 = eng
                .active_messages()
                .iter()
                .find(|m| m.msg_id == "demo_grp_1")
                .unwrap();
            let agg2 = eng.aggregated_reactions(m2);
            assert!(agg2.iter().any(|(ico, cnt, mine)| ico == "❤️" && *cnt == 3 && !*mine));

            assert!(!eng.messages_by_conv.contains_key("u_quoc_bao"));
            eng.handle_realtime_event(RealtimeEvent::MessageStatusUpdate {
                conv_id: "u_quoc_bao".into(),
                msg_id: "demo_bao_1".into(),
                status: msg_type::STATUS_READ,
            });
            eng.handle_realtime_event(RealtimeEvent::ReactionUpdate {
                conv_id: "u_quoc_bao".into(),
                reaction: Reaction {
                    msg_id: "demo_bao_1".into(),
                    user_id: "u_quoc_bao".into(),
                    icon: "🔥".into(),
                    count: 1,
                },
            });
            eng.handle_realtime_event(RealtimeEvent::MessageRecalled {
                conv_id: "u_quoc_bao".into(),
                msg_id: "demo_bao_1".into(),
            });
            assert_eq!(
                eng.conversations
                    .iter()
                    .find(|c| c.id == "u_quoc_bao")
                    .unwrap()
                    .last_message_preview,
                crate::features::RECALLED_PREVIEW_TEXT
            );
        }

        let mut restored = ZaloEngine::initialize(dir.path(), None).unwrap();
        restored.select_conversation("g_rust_linux").unwrap();
        let m = restored
            .active_messages()
            .iter()
            .find(|m| m.msg_id == "demo_grp_1")
            .unwrap();
        assert!(!m.reactions.iter().any(|r| r.user_id == "me_linux_01" && r.icon == "❤️"));

        restored.select_conversation("u_quoc_bao").unwrap();
        let bao_m = restored
            .active_messages()
            .iter()
            .find(|m| m.msg_id == "demo_bao_1")
            .unwrap();
        assert_eq!(bao_m.status, msg_type::STATUS_READ);
        assert!(bao_m.is_recalled);
        assert!(bao_m.reactions.iter().any(|r| r.icon == "🔥"));
    }

    #[test]
    fn test_messaging_ops_limits_url_delete_recall_forward_pagination_multipin_starred_ttl_media() {
        let dir = TempDirGuard::new("msg_ops");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();

        let too_long = "a".repeat(limits::LIMIT_MESSAGE_CHARS + 1);
        assert!(eng.send_text_message("g_rust_linux", &too_long, None).is_err());

        let link_msg = eng
            .send_text_message("g_rust_linux", "Xem tài liệu https://rust-lang.org nhé!", None)
            .unwrap();
        assert_eq!(link_msg.msg_type, msg_type::LINK_CLIENT);
        assert_eq!(
            link_msg.attachment.as_ref().and_then(|a| a.url.as_deref()),
            Some("https://rust-lang.org")
        );

        eng.mark_message_send_failed("g_rust_linux", &link_msg.msg_id);
        assert_eq!(
            eng.storage
                .get_message_by_id(&link_msg.msg_id)
                .unwrap()
                .unwrap()
                .status,
            msg_type::STATUS_FAIL
        );
        assert!(eng
            .update_sent_message_server_id("g_rust_linux", &link_msg.msg_id, "srv_link_999")
            .unwrap());
        assert_eq!(
            eng.storage
                .get_message_by_id("srv_link_999")
                .unwrap()
                .unwrap()
                .status,
            msg_type::STATUS_SENT
        );

        eng.try_recall_message("g_rust_linux", "srv_link_999").unwrap();
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "g_rust_linux")
                .unwrap()
                .last_message_preview,
            crate::features::RECALLED_PREVIEW_TEXT
        );
        assert!(eng.try_recall_message("g_rust_linux", "demo_grp_2").is_err());

        let del_msg = eng
            .send_text_message("g_rust_linux", "Tin sẽ xóa cục bộ", None)
            .unwrap();
        eng.delete_message_for_me("g_rust_linux", &del_msg.msg_id)
            .unwrap();
        assert!(eng.storage.get_message_by_id(&del_msg.msg_id).unwrap().is_none());

        let pdf_src = eng
            .active_messages()
            .iter()
            .find(|m| m.msg_id == "demo_grp_4")
            .unwrap()
            .clone();
        let fwds = eng
            .forward_message_to(&pdf_src, &["u_quoc_bao".into(), "cloud_of_me".into()])
            .unwrap();
        assert_eq!(fwds.len(), 2);
        assert_eq!(fwds[0].msg_type, msg_type::FILE);
        assert_eq!(
            fwds[0].attachment.as_ref().map(|a| a.name.as_str()),
            Some("Zalo-26.11.12-Rust-Architecture.pdf")
        );

        eng.toggle_pin_message("g_rust_linux", "demo_grp_2");
        let meta = &eng.conv_meta["g_rust_linux"];
        assert!(meta.pinned_msg_ids.contains(&"demo_grp_1".to_string()));
        assert!(meta.pinned_msg_ids.contains(&"demo_grp_2".to_string()));
        assert_eq!(eng.list_pinned_messages("g_rust_linux").len(), 2);
        eng.unpin_message("g_rust_linux", "demo_grp_2");
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "g_rust_linux")
                .unwrap()
                .pinned_msg_id
                .as_deref(),
            Some("demo_grp_1")
        );

        eng.toggle_star_message("g_rust_linux", "demo_grp_3");
        assert!(eng
            .list_starred_messages()
            .iter()
            .any(|m| m.msg_id == "demo_grp_3"));

        let same_ts = 1_600_000_000_000i64;
        let mut batch = Vec::new();
        for i in 0..10 {
            batch.push(Message {
                msg_id: format!("pg_{i:02}"),
                cli_msg_id: format!("c_pg_{i:02}"),
                conv_id: "u_thao_vy".into(),
                from_uid: "u_thao_vy".into(),
                sender_name: "Phạm Thảo Vy".into(),
                msg_type: msg_type::TEXT,
                content: format!("Phân trang đồng thời #{i}"),
                timestamp_ms: same_ts,
                status: msg_type::STATUS_SEEN,
                is_outgoing: false,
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
            });
        }
        eng.storage.upsert_messages_batch(&batch).unwrap();
        let (first_page, _) = eng.storage.get_messages("u_thao_vy", 4, None).unwrap();
        eng.messages_by_conv.insert("u_thao_vy".into(), first_page);
        let added1 = eng.load_older_messages("u_thao_vy", 4).unwrap();
        let added2 = eng.load_older_messages("u_thao_vy", 4).unwrap();
        assert_eq!(added1, 4);
        assert_eq!(added2, 2);
        assert_eq!(eng.messages_by_conv["u_thao_vy"].len(), 10);

        assert_eq!(eng.search_in_conversation("u_thao_vy", "phan trang").len(), 10);

        let card = eng
            .send_contact_card_message("u_quoc_bao", "u_minh_anh", "Nguyễn Minh Anh", "0912345678")
            .unwrap();
        assert_eq!(card.msg_type, msg_type::CONTACT);

        let loc = eng
            .send_location_message("u_quoc_bao", 10.7769, 106.7009, "Quận 1, TP.HCM")
            .unwrap();
        assert_eq!(loc.msg_type, msg_type::LOCATION);

        let wav_path = dir.path().join("sample_voice.wav");
        zalo_native::zaudio::write_notification_chime_wav(&wav_path).unwrap();
        let voice = eng.send_voice_message("u_quoc_bao", &wav_path, 5).unwrap();
        assert_eq!(voice.msg_type, msg_type::VOICE);
        assert_eq!(voice.attachment.unwrap().duration_secs, Some(5));

        if zalo_native::mp4thumb::has_ffmpeg() {
            let mp4_path = dir.path().join("clip.mp4");
            let st = Command::new("ffmpeg")
                .args([
                    "-y",
                    "-loglevel",
                    "error",
                    "-f",
                    "lavfi",
                    "-i",
                    "testsrc=duration=0.4:size=320x180:rate=25",
                    "-c:v",
                    "libx264",
                    "-pix_fmt",
                    "yuv420p",
                ])
                .arg(&mp4_path)
                .status()
                .unwrap();
            if st.success() {
                let vid = eng
                    .send_attachment_message("u_quoc_bao", &mp4_path, false)
                    .unwrap();
                assert_eq!(vid.msg_type, msg_type::VIDEO);
                let att = vid.attachment.unwrap();
                assert!(att.duration_secs.unwrap_or(0) >= 1);
                let thumb = att.thumb_url.expect("video thumbnail should be extracted");
                assert!(Path::new(&thumb).exists());
            }
        }

        eng.set_conv_auto_delete_ttl("u_quoc_bao", 10).unwrap();
        let ttl_msg = eng
            .send_text_message("u_quoc_bao", "Tin tự hủy sau 10s", None)
            .unwrap();
        assert_eq!(ttl_msg.ttl_secs, 10);
        let purged = eng.purge_expired_messages_at(ttl_msg.timestamp_ms + 15_000);
        assert_eq!(purged, 1);
        assert!(eng.storage.get_message_by_id(&ttl_msg.msg_id).unwrap().is_none());
    }

    #[test]
    fn test_conv_mgmt_labels_polls_board_quick_msgs_contacts_groups_and_todo() {
        let dir = TempDirGuard::new("features_full");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();

        eng.set_conversation_draft("u_quoc_bao", "Đang soạn dở").unwrap();
        eng.toggle_archive_conv("u_quoc_bao");
        eng.toggle_mark_unread("u_quoc_bao");
        eng.toggle_other_tab("u_quoc_bao");
        eng.hide_conv_with_pin("u_quoc_bao", "2468").unwrap();
        assert!(eng.conv_meta["u_quoc_bao"].hidden);
        assert!(!eng.unlock_hidden_convs("0000"));
        assert!(eng.unlock_hidden_convs("2468"));
        assert!(eng.hidden_convs_unlocked);

        let l_new = eng.create_label("Khẩn cấp", [220, 38, 38]).unwrap();
        eng.update_label(l_new.id, "Rất khẩn cấp", [200, 20, 20]).unwrap();
        eng.toggle_conv_label("u_thao_vy", l_new.id).unwrap();
        assert!(eng.conv_meta["u_thao_vy"].label_ids.contains(&l_new.id));
        eng.delete_label(l_new.id).unwrap();
        assert!(!eng.conv_meta["u_thao_vy"].label_ids.contains(&l_new.id));

        eng.add_poll_option("g_rust_linux", "demo_grp_5", "Tối ưu Wayland HiDPI")
            .unwrap();
        let poll = eng
            .active_messages()
            .iter()
            .find(|m| m.msg_id == "demo_grp_5")
            .unwrap()
            .poll
            .clone()
            .unwrap();
        assert_eq!(poll.options.len(), 4);
        let voters = eng.poll_voters_display(&poll);
        assert!(voters[0].1.iter().any(|n| n.contains("Minh Anh")));
        eng.close_poll("g_rust_linux", "demo_grp_5").unwrap();
        assert!(eng
            .add_poll_option("g_rust_linux", "demo_grp_5", "Không thể thêm")
            .is_err());

        let rem = eng
            .add_board_topic(
                "g_rust_linux",
                "Họp Sprint",
                "Review Wave 3",
                true,
                Some(Utc::now().timestamp_millis() + 3_600_000),
            )
            .unwrap();
        assert!(rem.is_reminder);
        assert!(eng
            .storage
            .list_board_topics(Some("g_rust_linux"))
            .unwrap()
            .iter()
            .any(|t| t.id == rem.id));
        eng.delete_board_topic(&rem.id).unwrap();
        assert!(!eng.board_topics.iter().any(|t| t.id == rem.id));

        eng.update_quick_message("qm_1", "/chao_moi", "Chào buổi sáng!")
            .unwrap();
        let matched = eng.matching_quick_messages("/ch");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].shortcut, "/chao_moi");

        let req = eng
            .add_friend_local_or_request("u_new_99", "Vũ Minh Khôi", "0944555666", "Kết bạn nhé", true)
            .unwrap();
        assert_eq!(req.user_id, "u_new_99");
        eng.accept_friend_request("u_new_99").unwrap();
        assert!(eng.friends.iter().any(|f| f.user_id == "u_new_99"));
        assert!(eng.conversations.iter().any(|c| c.id == "u_new_99"));

        assert!(eng.toggle_block_friend("u_new_99").unwrap());
        assert!(eng.blocked_friends.iter().any(|f| f.user_id == "u_new_99"));
        eng.set_friend_alias("u_new_99", Some("Khôi Dev".into())).unwrap();
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "u_new_99")
                .unwrap()
                .title,
            "Khôi Dev"
        );
        eng.remove_friend("u_new_99").unwrap();
        assert!(!eng.friends.iter().any(|f| f.user_id == "u_new_99"));

        let gid = eng.create_group_local("Nhóm Test", vec!["u_minh_anh".into()]).unwrap();
        eng.add_group_member(&gid, "u_quoc_bao").unwrap();
        assert!(eng.toggle_group_admin(&gid, "u_quoc_bao").unwrap());
        eng.rename_group(&gid, "Nhóm Đã Đổi Tên").unwrap();
        assert_eq!(
            eng.conversations.iter().find(|c| c.id == gid).unwrap().title,
            "Nhóm Đã Đổi Tên"
        );
        let new_link = eng.regenerate_group_invite_link(&gid).unwrap();
        assert!(new_link.starts_with("https://zalo.me/g/"));
        eng.remove_group_member(&gid, "u_quoc_bao").unwrap();
        assert!(!eng
            .groups
            .iter()
            .find(|g| g.group_id == gid)
            .unwrap()
            .members
            .iter()
            .any(|m| m.user_id == "u_quoc_bao"));
        eng.leave_group(&gid).unwrap();
        assert!(!eng.groups.iter().any(|g| g.group_id == gid));
        assert!(!eng.conversations.iter().any(|c| c.id == gid));

        let td = eng
            .create_todo_full(
                "Tối ưu bộ nhớ",
                "Giữ RSS < 50MB",
                vec!["me_linux_01".into(), "u_quoc_bao".into()],
                Some(1_900_000_000_000),
                2,
                Some("g_rust_linux".into()),
            )
            .unwrap();
        eng.update_todo(
            &td.id,
            "Tối ưu bộ nhớ v2",
            "Giữ RSS < 45MB",
            vec!["u_quoc_bao".into()],
            Some(1_950_000_000_000),
            1,
        )
        .unwrap();
        let saved_td = eng.storage.list_todos().unwrap().into_iter().find(|t| t.id == td.id).unwrap();
        assert_eq!(saved_td.title, "Tối ưu bộ nhớ v2");
        assert_eq!(saved_td.priority, 1);
    }

    #[test]
    fn test_realtime_typing_expiry_muted_notif_presence_call_controls_auth_settings_and_logout() {
        let dir = TempDirGuard::new("rt_events");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();

        eng.handle_realtime_event(RealtimeEvent::TypingIndicator {
            conv_id: "u_quoc_bao".into(),
            user_id: "u_quoc_bao".into(),
            is_typing: true,
        });
        assert!(eng
            .conversations
            .iter()
            .find(|c| c.id == "u_quoc_bao")
            .unwrap()
            .typing_users
            .contains(&"u_quoc_bao".to_string()));
        let pruned = eng.prune_expired_typing_at(
            Instant::now() + Duration::from_secs(limits::TYPING_TTL_SECS + 1),
        );
        assert_eq!(pruned, 1);
        assert!(eng
            .conversations
            .iter()
            .find(|c| c.id == "u_quoc_bao")
            .unwrap()
            .typing_users
            .is_empty());

        eng.handle_realtime_event(RealtimeEvent::IncomingMessage(Message {
            msg_id: "muted_in_1".into(),
            cli_msg_id: "c_muted_1".into(),
            conv_id: "u_thao_vy".into(),
            from_uid: "u_thao_vy".into(),
            sender_name: "Phạm Thảo Vy".into(),
            msg_type: msg_type::TEXT,
            content: "Tin trong hội thoại tắt thông báo".into(),
            timestamp_ms: Utc::now().timestamp_millis(),
            status: msg_type::STATUS_DELIVERED,
            is_outgoing: false,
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
        }));
        assert_eq!(eng.notification_count, 0);
        assert_eq!(eng.chime_count, 0);

        eng.handle_realtime_event(RealtimeEvent::IncomingMessage(Message {
            msg_id: "unmuted_in_1".into(),
            cli_msg_id: "c_unmuted_1".into(),
            conv_id: "u_quoc_bao".into(),
            from_uid: "u_quoc_bao".into(),
            sender_name: "Bảo Backend".into(),
            msg_type: msg_type::TEXT,
            content: "Ping mới!".into(),
            timestamp_ms: Utc::now().timestamp_millis(),
            status: msg_type::STATUS_DELIVERED,
            is_outgoing: false,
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
        }));
        assert_eq!(eng.notification_count, 1);
        assert_eq!(eng.chime_count, 1);

        eng.handle_realtime_event(RealtimeEvent::FriendPresence {
            user_id: "u_thao_vy".into(),
            is_online: true,
            last_seen_ms: 1_750_000_000_000,
        });
        assert!(eng
            .storage
            .get_friend("u_thao_vy")
            .unwrap()
            .unwrap()
            .is_online);

        eng.handle_realtime_event(RealtimeEvent::CallSignal {
            call_id: "call_77".into(),
            from_uid: "u_minh_anh".into(),
            action: "offer".into(),
            payload: json!({ "is_video": true }),
        });
        assert_eq!(
            eng.call_engine.active.as_ref().unwrap().state,
            CallState::IncomingRinging
        );
        assert!(eng.status_banner.as_deref().unwrap().contains("Minh Anh"));
        eng.handle_realtime_event(RealtimeEvent::CallSignal {
            call_id: "call_77".into(),
            from_uid: "u_minh_anh".into(),
            action: "hangup".into(),
            payload: json!({}),
        });
        assert!(eng.call_engine.active.is_none());

        eng.handle_realtime_event(RealtimeEvent::ControlEvent {
            control_id: "ctrl_1".into(),
            act_type: "mark_unread".into(),
            act: "mark".into(),
            data: json!({ "convId": "u_quoc_bao", "unread": true }),
        });
        assert!(eng.conv_meta["u_quoc_bao"].unread_marked);
        eng.handle_realtime_event(RealtimeEvent::ClearUnreads {
            conv_id: "u_quoc_bao".into(),
            is_group: false,
        });
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "u_quoc_bao")
                .unwrap()
                .unread_count,
            0
        );
        assert!(!eng.conv_meta["u_quoc_bao"].unread_marked);

        eng.perf.ws_connected = true;
        eng.handle_realtime_event(RealtimeEvent::AuthExpired);
        assert!(!eng.perf.ws_connected);
        assert!(eng.auth_expired);
        assert!(eng.socket_handle.is_none());

        eng.update_domain("zaloapp.com").unwrap();
        assert_eq!(eng.api.endpoints().base_domain, "zaloapp.com");
        let cfg_dir = dir.path().join("xdg_cfg");
        let desktop_p = eng.set_launch_on_startup_in(&cfg_dir, true).unwrap();
        assert!(desktop_p.exists());
        eng.set_launch_on_startup_in(&cfg_dir, false).unwrap();
        assert!(!desktop_p.exists());

        let cache_dir = eng.data_dir.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(cache_dir.join("stale_junk.tmp"), b"1234567890").unwrap();
        let (deleted, freed) = eng.clean_cache_with_zwalker().unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(freed, 10);

        eng.settings.theme = AppTheme::Dark;
        eng.settings.language = Language::English;
        eng.save_settings().unwrap();
        eng.logout().unwrap();
        assert!(!eng.is_logged_in());
        assert!(eng.conversations.is_empty());
        assert!(eng.friends.is_empty());
        assert!(eng.friend_requests.is_empty());
        assert!(eng.groups.is_empty());
        assert!(eng.todos.is_empty());
        assert!(eng.board_topics.is_empty());
        assert!(eng.conv_meta.is_empty());
        assert!(eng.friend_meta.is_empty());
        assert_eq!(eng.storage.count_messages().unwrap(), 0);
        let kept_settings = eng.storage.load_settings().unwrap();
        assert_eq!(kept_settings.theme, AppTheme::Dark);
        assert_eq!(kept_settings.language, Language::English);
    }

    #[test]
    fn test_global_search_ranked_alias_displayname_group_members_files_links_and_nfd() {
        let dir = TempDirGuard::new("global_search");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();

        let ma_hoa_hits = eng.global_search("ma hoa");
        assert_eq!(ma_hoa_hits.len(), 3);
        assert_eq!(ma_hoa_hits[1].conv_id, "u_minh_anh");

        let by_alias = eng.global_search("Bao Backend");
        assert!(by_alias
            .iter()
            .any(|h| h.kind == SearchResultKind::Friend && h.id == "u_quoc_bao"));
        let by_orig = eng.global_search("Tran Quoc Bao");
        assert!(by_orig
            .iter()
            .any(|h| h.kind == SearchResultKind::Friend && h.id == "u_quoc_bao"));

        let by_member = eng.global_search("Pham Thao Vy");
        let friend_pos = by_member
            .iter()
            .position(|h| h.kind == SearchResultKind::Friend && h.id == "u_thao_vy")
            .expect("direct friend match");
        let group_pos = by_member
            .iter()
            .position(|h| h.kind == SearchResultKind::Group && h.id == "g_rust_linux")
            .expect("member-in-group match");
        assert!(
            friend_pos < group_pos,
            "direct friend match ({friend_pos}) must outrank member-in-group match ({group_pos})"
        );

        let file_hits = eng.global_search("Rust Architecture pdf");
        assert!(file_hits.iter().any(|h| h.kind == SearchResultKind::File));

        let link_hits = eng.global_search("chat.zalo.me");
        assert!(link_hits.iter().any(|h| h.kind == SearchResultKind::Link));

        let nfd_msg = eng
            .send_text_message(
                "g_rust_linux",
                "Đoạn mở đầu dài để kiểm tra cắt đoạn cho từ khóa Vie\u{0323}\u{0302}t Nam tuyệt vời",
                None,
            )
            .unwrap();
        let nfd_hits = eng.global_search("viet nam");
        assert!(nfd_hits.iter().any(|h| h.id == nfd_msg.msg_id));
    }

    #[test]
    fn test_multi_account_list_and_switch_isolation() {
        let dir = TempDirGuard::new("multi_acct");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;

        eng.activate_live_session(make_live_session("u_acct_1", "Tài khoản 1", None), None)
            .unwrap();
        eng.settings.theme = AppTheme::Dark;
        eng.save_settings().unwrap();
        eng.send_text_message(&eng.cloud_conversation_id(), "Tin riêng của Account 1", None)
            .unwrap();

        eng.switch_account("u_acct_2").unwrap();
        assert_eq!(eng.settings.theme, AppTheme::Dark);
        assert_eq!(eng.storage.count_messages().unwrap(), 0);
        eng.activate_live_session(make_live_session("u_acct_2", "Tài khoản 2", None), None)
            .unwrap();

        let accts = eng.list_accounts();
        assert!(accts.iter().any(|a| a.uid == "u_acct_1"));
        assert!(accts.iter().any(|a| a.uid == "u_acct_2"));

        eng.switch_account("u_acct_1").unwrap();
        assert_eq!(eng.session.as_ref().unwrap().uid, "u_acct_1");
        assert!(eng
            .storage
            .search_messages("Account 1", None, 10)
            .unwrap()
            .0
            .len()
            >= 1);
    }

    #[test]
    fn test_live_e2ee_ws_561_group_dist_proxy_setting_and_bilingual_status_banners() {
        let dir = TempDirGuard::new("ws561_proxy_bi");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(make_live_session("u_me", "Me", None), None)
            .unwrap();

        eng.update_proxy("http://127.0.0.1:8080").unwrap();
        assert_eq!(eng.api.proxy_url(), "http://127.0.0.1:8080");
        assert_eq!(eng.settings.proxy_url, "http://127.0.0.1:8080");
        assert!(eng.update_proxy("://bad-proxy").is_err());
        eng.update_proxy("").unwrap();
        assert_eq!(eng.api.proxy_url(), "");

        eng.settings.language = Language::English;
        eng.handle_realtime_event(RealtimeEvent::Connected {
            endpoint: "wss://ws.zalo.me".into(),
        });
        assert_eq!(
            eng.status_banner.as_deref(),
            Some("WebSocket connected: wss://ws.zalo.me")
        );
        eng.handle_realtime_event(RealtimeEvent::Disconnected {
            reason: "eof".into(),
        });
        assert!(eng
            .status_banner
            .as_deref()
            .unwrap()
            .contains("Realtime connection lost"));
        eng.handle_realtime_event(RealtimeEvent::CallSignal {
            call_id: "c_en".into(),
            from_uid: "u_peer".into(),
            action: "incoming".into(),
            payload: serde_json::json!({"isVideo": false}),
        });
        assert!(eng
            .status_banner
            .as_deref()
            .unwrap()
            .starts_with("Incoming call from"));

        let mut remote_sender = zalo_e2ee::GroupSenderKey::generate();
        let dist_b64 = B64.encode(remote_sender.distribution_bytes());
        eng.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: zalo_protocol::constants::signal_cmd::E2EE_INIT_SESSION_GROUP as u16,
            sub_cmd: 1,
            data: serde_json::json!({
                "grid": "999001",
                "senderUid": "u_remote_grp",
                "senderKeyDistribution": dist_b64,
            }),
        });
        let ct_bytes = remote_sender
            .encrypt("Xin chào từ WS 561 + 552!".as_bytes())
            .unwrap();
        let ct_b64 = zalo_e2ee::EncryptedEnvelope {
            kind: zalo_e2ee::CiphertextKind::SenderKeyMessage,
            bytes: ct_bytes,
        }
        .to_zalo_wire_b64();
        eng.handle_realtime_event(RealtimeEvent::E2eeFrame {
            cmd: zalo_protocol::constants::signal_cmd::E2EE_RECEIVE_GROUP as u16,
            sub_cmd: 1,
            data: serde_json::json!({
                "grid": "999001",
                "uidFrom": "u_remote_grp",
                "msgId": "m_grp_552",
                "content": ct_b64,
            }),
        });
        let (msgs, _) = eng.storage.get_messages("g999001", 10, None).unwrap();
        assert!(msgs
            .iter()
            .any(|m| m.msg_id == "m_grp_552" && m.content == "Xin chào từ WS 561 + 552!"));
    }

    #[test]
    fn test_repro_live_dkey_session_survives_cold_restart_and_propagates_send2me() {
        let dir = TempDirGuard::new("dkey_restart");
        {
            let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
            eng.suppress_os_side_effects = true;
            eng.activate_live_session(
                make_live_session("u_dkey_1", "Account One", Some("dkey_secret_one")),
                Some("s2m_acct_1".into()),
            )
            .unwrap();
            eng.send_text_message("s2m_acct_1", "Ghi chú mã hóa dkey 1", None)
                .unwrap();
        }

        let mut restored = ZaloEngine::initialize(dir.path(), None).unwrap();
        restored.suppress_os_side_effects = true;
        assert!(
            restored.is_logged_in(),
            "ZaloEngine::initialize must stay logged in after cold restart with dkey session"
        );
        assert_eq!(restored.session.as_ref().unwrap().uid, "u_dkey_1");
        assert_eq!(
            restored.api.send2me_id().as_deref(),
            Some("s2m_acct_1"),
            "ZaloEngine::initialize must propagate send2me_id to api client"
        );
        let (cloud_msgs, _) = restored.storage.get_messages("s2m_acct_1", 10, None).unwrap();
        assert!(cloud_msgs.iter().any(|m| m.content == "Ghi chú mã hóa dkey 1"));

        restored.update_domain("zaloapp.com").unwrap();
        assert_eq!(
            restored.api.send2me_id().as_deref(),
            Some("s2m_acct_1"),
            "update_domain must preserve send2me_id on recreated api client"
        );
        restored.update_proxy("http://127.0.0.1:8080").unwrap();
        assert_eq!(
            restored.api.send2me_id().as_deref(),
            Some("s2m_acct_1"),
            "update_proxy must preserve send2me_id on recreated api client"
        );
        restored.update_proxy("").unwrap();
    }

    #[test]
    fn test_repro_switch_account_restores_dkey_cloud_and_send2me() {
        let dir = TempDirGuard::new("dkey_switch");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;

        eng.activate_live_session(
            make_live_session("u_dkey_1", "Account One", Some("dkey_secret_one")),
            Some("s2m_acct_1".into()),
        )
        .unwrap();
        eng.switch_account("u_dkey_2").unwrap();
        eng.activate_live_session(
            make_live_session("u_dkey_2", "Account Two", Some("dkey_secret_two")),
            Some("s2m_acct_2".into()),
        )
        .unwrap();

        eng.switch_account("u_dkey_1").unwrap();
        assert!(
            eng.is_logged_in(),
            "switch_account must restore dkey-encrypted session"
        );
        assert_eq!(eng.session.as_ref().unwrap().uid, "u_dkey_1");
        assert_eq!(
            eng.api.send2me_id().as_deref(),
            Some("s2m_acct_1"),
            "switch_account must propagate send2me_id to api client"
        );
        assert!(
            eng.conversations
                .iter()
                .any(|c| c.is_cloud && c.id == "s2m_acct_1"),
            "switch_account must ensure cloud conversation exists"
        );
    }

    #[test]
    fn test_repro_ensure_cloud_conversation_migrates_stale_cloud_of_me() {
        let dir = TempDirGuard::new("cloud_migr");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;

        let stale_cloud = Conversation {
            id: "cloud_of_me".into(),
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
            last_message_preview: "Ghi chú cũ".into(),
            last_message_sender: "Bạn".into(),
            last_message_time_ms: 1_700_000_000_000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        };
        eng.storage.upsert_conversation(&stale_cloud).unwrap();
        eng.storage
            .upsert_message(&Message {
                msg_id: "stale_cloud_msg_1".into(),
                cli_msg_id: "1700000000000".into(),
                conv_id: "cloud_of_me".into(),
                from_uid: "u_live".into(),
                sender_name: "Bạn".into(),
                msg_type: msg_type::TEXT,
                content: "Ghi chú cũ cần chuyển sang send2me_id".into(),
                timestamp_ms: 1_700_000_000_000,
                status: msg_type::STATUS_SEEN,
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
            })
            .unwrap();

        eng.activate_live_session(
            make_live_session("u_live", "Live User", Some("dkey_cloud_1")),
            Some("s2m_live_42".into()),
        )
        .unwrap();

        assert_eq!(eng.cloud_conversation_id(), "s2m_live_42");
        assert!(
            !eng.conversations.iter().any(|c| c.id == "cloud_of_me"),
            "stale cloud_of_me must be migrated out of memory"
        );
        assert!(
            !eng.storage
                .list_conversations()
                .unwrap()
                .iter()
                .any(|c| c.id == "cloud_of_me"),
            "stale cloud_of_me must be migrated out of SQLite"
        );
        let (migrated_msgs, _) = eng.storage.get_messages("s2m_live_42", 20, None).unwrap();
        assert!(
            migrated_msgs.iter().any(|m| m.msg_id == "stale_cloud_msg_1"),
            "messages under stale cloud_of_me must move to send2me_id"
        );
    }

    #[test]
    fn test_repro_ingest_cloud_messages_parses_stringified_group_msgs() {
        let dir = TempDirGuard::new("cloud_ingest_live");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_live", "Live User", None),
            Some("s2m_live_42".into()),
        )
        .unwrap();

        let payload_inner = json!({
            "groupMsgs": [
                {
                    "msgId": "cm_text_1",
                    "cliMsgId": "1733600001001",
                    "msgType": "webchat",
                    "content": "Ghi chú văn bản live",
                    "ts": 1_733_600_001_000i64
                },
                {
                    "msgId": "cm_photo_1",
                    "cliMsgId": "1733600001002",
                    "msgType": "chat.photo",
                    "content": {
                        "title": "",
                        "href": "",
                        "thumb": "https://cdn.zalo.me/thumb_cloud.jpg",
                        "params": "{\"hd\":\"https://cdn.zalo.me/hd_cloud.jpg\",\"width\":1200,\"height\":800}"
                    },
                    "ts": 1_733_600_002_000i64
                },
                {
                    "msgId": "cm_file_1",
                    "cliMsgId": "1733600001003",
                    "msgType": "share.file",
                    "content": {
                        "title": "plan.pdf",
                        "href": "https://cdn.zalo.me/plan.pdf",
                        "params": "{\"fileSize\":4096,\"fileName\":\"plan.pdf\"}"
                    },
                    "ts": 1_733_600_003_000i64
                },
                {
                    "msgId": "cm_stk_1",
                    "cliMsgId": "1733600001004",
                    "msgType": "chat.sticker",
                    "content": { "id": 8899, "catId": 10 },
                    "ts": 1_733_600_004_000i64
                },
                {
                    "msgId": "cm_quote_1",
                    "cliMsgId": "1733600001005",
                    "msgType": "webchat",
                    "content": "Trả lời ghi chú",
                    "quote": {
                        "globalMsgId": "cm_text_1",
                        "cliMsgId": "1733600001001",
                        "ownerId": "u_live",
                        "fromD": "Live User",
                        "msg": "Ghi chú văn bản live",
                        "cliMsgType": 1,
                        "ts": 1_733_600_001_000i64
                    },
                    "ts": 1_733_600_005_000i64
                }
            ]
        });

        let ingested = eng
            .ingest_cloud_messages(&json!({
                "error_code": 0,
                "data": payload_inner.to_string()
            }))
            .unwrap();
        assert_eq!(
            ingested, 5,
            "stringified data.groupMsgs must ingest all 5 rich cloud items"
        );

        let photo = eng.storage.get_message_by_id("cm_photo_1").unwrap().unwrap();
        assert_eq!(photo.msg_type, msg_type::PHOTO);
        let photo_att = photo.attachment.expect("photo attachment");
        assert_eq!(
            photo_att.url.as_deref(),
            Some("https://cdn.zalo.me/hd_cloud.jpg")
        );
        assert_eq!(
            photo_att.thumb_url.as_deref(),
            Some("https://cdn.zalo.me/thumb_cloud.jpg")
        );
        assert_eq!(photo_att.width, Some(1200));
        assert_eq!(photo_att.height, Some(800));
        assert_eq!(photo_att.mime_type, "image/jpeg");

        let file = eng.storage.get_message_by_id("cm_file_1").unwrap().unwrap();
        let file_att = file.attachment.expect("file attachment");
        assert_eq!(file_att.name, "plan.pdf");
        assert_eq!(file_att.size_bytes, 4096);

        let stk = eng.storage.get_message_by_id("cm_stk_1").unwrap().unwrap();
        assert_eq!(stk.msg_type, msg_type::STICKER);
        assert_eq!(stk.sticker_id.as_deref(), Some("8899"));

        let quoted = eng.storage.get_message_by_id("cm_quote_1").unwrap().unwrap();
        let q = quoted.quote.expect("quote must be preserved");
        assert_eq!(q.msg_id, "cm_text_1");
    }

    #[test]
    fn test_repro_outgoing_numeric_cli_msg_id() {
        let dir = TempDirGuard::new("numeric_cli_id");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();

        let text_msg = eng
            .send_text_message("u_quoc_bao", "Tin nhắn kiểm tra cliMsgId số", None)
            .unwrap();
        assert!(
            text_msg.cli_msg_id.parse::<i64>().is_ok() && !text_msg.cli_msg_id.starts_with("cli_"),
            "outgoing cli_msg_id must be numeric, got: {}",
            text_msg.cli_msg_id
        );

        let stk = eng.sticker_categories[0].stickers[0].clone();
        assert!(eng
            .send_sticker_message("u_quoc_bao", &stk)
            .unwrap()
            .cli_msg_id
            .parse::<i64>()
            .is_ok());
        assert!(eng
            .send_poll_message("g_rust_linux", "Q?", vec!["A".into(), "B".into()], false, false)
            .unwrap()
            .cli_msg_id
            .parse::<i64>()
            .is_ok());
        assert!(eng
            .send_contact_card_message("u_quoc_bao", "u_minh_anh", "Minh Anh", "0901")
            .unwrap()
            .cli_msg_id
            .parse::<i64>()
            .is_ok());
        assert!(eng
            .send_location_message("u_quoc_bao", 10.77, 106.70, "SG")
            .unwrap()
            .cli_msg_id
            .parse::<i64>()
            .is_ok());
        let wav_path = dir.path().join("voice_num.wav");
        zalo_native::zaudio::write_notification_chime_wav(&wav_path).unwrap();
        assert!(eng
            .send_voice_message("u_quoc_bao", &wav_path, 3)
            .unwrap()
            .cli_msg_id
            .parse::<i64>()
            .is_ok());
        assert!(eng
            .forward_message_to(&text_msg, &["u_thao_vy".into()])
            .unwrap()[0]
            .cli_msg_id
            .parse::<i64>()
            .is_ok());
    }

    #[test]
    fn test_repro_ws_echo_deduplicates_and_preserves_local_path() {
        let dir = TempDirGuard::new("ws_echo_dedup");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();

        let png_path = dir.path().join("echo_photo.png");
        let rgba = vec![255u8; 4 * 4 * 4];
        let png_bytes = zalo_native::zimage::encode_rgba_to_png(4, 4, &rgba).unwrap();
        std::fs::write(&png_path, png_bytes).unwrap();

        eng.select_conversation("u_quoc_bao").unwrap();
        let before_len = eng.messages_by_conv["u_quoc_bao"].len();
        let local_photo = eng
            .send_attachment_message("u_quoc_bao", &png_path, false)
            .unwrap();
        let expected_local_path = local_photo
            .attachment
            .as_ref()
            .and_then(|a| a.local_path.clone())
            .expect("local_path set on sent photo");

        let notif_before = eng.notification_count;
        eng.ingest_incoming_message(Message {
            msg_id: "srv_echo_9001".into(),
            cli_msg_id: local_photo.cli_msg_id.clone(),
            conv_id: "u_quoc_bao".into(),
            from_uid: eng.current_uid(),
            sender_name: "Bạn".into(),
            msg_type: msg_type::PHOTO,
            content: "[Hình ảnh]".into(),
            timestamp_ms: local_photo.timestamp_ms + 5,
            status: msg_type::STATUS_DELIVERED,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: "srv_echo_9001".into(),
                name: "echo_photo.png".into(),
                mime_type: "image/jpeg".into(),
                size_bytes: 0,
                url: Some("https://cdn.zalo.me/echo_photo.jpg".into()),
                thumb_url: Some("https://cdn.zalo.me/echo_thumb.jpg".into()),
                local_path: None,
                width: None,
                height: None,
                duration_secs: None,
                ocr_text: None,
                transfer_progress: None,
                group_layout_id: None,
                id_in_group: None,
                total_item_in_group: None,
            }),
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        })
        .unwrap();

        assert_eq!(
            eng.messages_by_conv["u_quoc_bao"].len(),
            before_len + 1,
            "WS echo matching cli_msg_id must deduplicate in RAM"
        );
        assert!(
            eng.storage
                .get_message_by_id(&local_photo.msg_id)
                .unwrap()
                .is_none(),
            "old local msg_id row must be migrated out of SQLite"
        );
        let db_echo = eng
            .storage
            .get_message_by_id("srv_echo_9001")
            .unwrap()
            .expect("server msg_id row must exist");
        let db_att = db_echo.attachment.expect("merged attachment");
        assert_eq!(
            db_att.local_path.as_deref(),
            Some(expected_local_path.as_str()),
            "WS echo reconciliation must preserve attachment.local_path"
        );
        assert_eq!(db_att.width, Some(4));
        assert_eq!(db_att.height, Some(4));
        assert_eq!(
            db_att.url.as_deref(),
            Some("https://cdn.zalo.me/echo_photo.jpg")
        );
        assert_eq!(
            db_att.thumb_url.as_deref(),
            Some("https://cdn.zalo.me/echo_thumb.jpg")
        );
        assert_eq!(eng.notification_count, notif_before);
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "u_quoc_bao")
                .unwrap()
                .unread_count,
            0
        );

        let _ = eng
            .update_sent_message_server_id("u_quoc_bao", &local_photo.msg_id, "srv_echo_9001")
            .unwrap();
        let ram_matches: Vec<&Message> = eng.messages_by_conv["u_quoc_bao"]
            .iter()
            .filter(|m| m.msg_id == "srv_echo_9001")
            .collect();
        assert_eq!(ram_matches.len(), 1);
        assert_eq!(
            ram_matches[0]
                .attachment
                .as_ref()
                .and_then(|a| a.local_path.as_deref()),
            Some(expected_local_path.as_str())
        );

        let local_photo2 = eng
            .send_attachment_message("u_quoc_bao", &png_path, false)
            .unwrap();
        let expected_lp2 = local_photo2
            .attachment
            .as_ref()
            .and_then(|a| a.local_path.clone())
            .unwrap();
        let my_uid = eng.current_uid();
        eng.messages_by_conv
            .entry("u_quoc_bao".into())
            .or_default()
            .push(Message {
                msg_id: "srv_echo_9002".into(),
                cli_msg_id: String::new(),
                conv_id: "u_quoc_bao".into(),
                from_uid: my_uid,
                sender_name: "Bạn".into(),
                msg_type: msg_type::PHOTO,
                content: "[Hình ảnh]".into(),
                timestamp_ms: local_photo2.timestamp_ms + 5,
                status: msg_type::STATUS_DELIVERED,
                is_outgoing: true,
                is_recalled: false,
                is_starred: false,
                is_pinned: false,
                e2ee_status: 0,
                quote: None,
                mentions: vec![],
                reactions: vec![],
                attachment: Some(Attachment {
                    id: "srv_echo_9002".into(),
                    name: "echo_photo.png".into(),
                    mime_type: "image/jpeg".into(),
                    size_bytes: 0,
                    url: Some("https://cdn.zalo.me/echo2.jpg".into()),
                    thumb_url: None,
                    local_path: None,
                    width: None,
                    height: None,
                    duration_secs: None,
                    ocr_text: None,
                    transfer_progress: None,
                    group_layout_id: None,
                    id_in_group: None,
                    total_item_in_group: None,
                }),
                poll: None,
                sticker_id: None,
                ttl_secs: 0,
            });
        eng.update_sent_message_server_id("u_quoc_bao", &local_photo2.msg_id, "srv_echo_9002")
            .unwrap();
        let ram_matches2: Vec<&Message> = eng.messages_by_conv["u_quoc_bao"]
            .iter()
            .filter(|m| m.msg_id == "srv_echo_9002" || m.msg_id == local_photo2.msg_id)
            .collect();
        assert_eq!(
            ram_matches2.len(),
            1,
            "update_sent_message_server_id must merge and remove old_id when srv already exists in RAM"
        );
        assert_eq!(
            ram_matches2[0]
                .attachment
                .as_ref()
                .and_then(|a| a.local_path.as_deref()),
            Some(expected_lp2.as_str())
        );
        assert_eq!(
            ram_matches2[0]
                .attachment
                .as_ref()
                .and_then(|a| a.url.as_deref()),
            Some("https://cdn.zalo.me/echo2.jpg")
        );
    }

    #[test]
    fn test_repro_demo_cloud_addon_count_matches_tools_panel() {
        let dir = TempDirGuard::new("demo_addons");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();

        let demo_cloud = eng
            .storage
            .get_message_by_id("demo_cloud_1")
            .unwrap()
            .unwrap();
        assert!(
            demo_cloud.content.contains("16 Linux native addons"),
            "demo_cloud_1 must match Tools panel's 16/16 addons, got: {}",
            demo_cloud.content
        );
    }

    #[test]
    fn test_repro_group_placeholder_keeps_version_zero_and_does_not_clobber_existing_version() {
        let dir = TempDirGuard::new("group_ver_bug");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_1".into()),
        )
        .unwrap();

        eng.ingest_live_sync_data(
            None,
            Some(&json!({ "data": { "gridVerMap": { "9001": 42 } } })),
        )
        .unwrap();

        let g_placeholder = eng.groups.iter().find(|g| g.group_id == "g9001").unwrap();
        assert_eq!(
            g_placeholder.version, 0,
            "placeholder group must stay at version 0 so stale diffing triggers getmg-v2"
        );

        eng.ingest_group_details(&json!({
            "data": {
                "gridInfoMap": {
                    "9001": {
                        "name": "Nhóm Real",
                        "version": 42
                    }
                }
            }
        }))
        .unwrap();
        assert_eq!(
            eng.groups.iter().find(|g| g.group_id == "g9001").unwrap().version,
            42
        );

        eng.ingest_live_sync_data(
            None,
            Some(&json!({ "data": { "gridVerMap": { "9001": 99 } } })),
        )
        .unwrap();
        assert_eq!(
            eng.groups.iter().find(|g| g.group_id == "g9001").unwrap().version,
            42,
            "ingest_live_sync_data must not prematurely overwrite local group version before getmg-v2"
        );
    }

    #[test]
    fn test_repro_contacts_filter_invalid_and_detect_oa_and_blocked() {
        let dir = TempDirGuard::new("contacts_oa_blk");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_1".into()),
        )
        .unwrap();

        let friends_json = json!({
            "data": [
                { "userId": "u_good", "displayName": "Bạn Thật", "isFr": 1, "isValid": 1 },
                { "userId": "u_not_fr", "displayName": "Không Phải Bạn", "isFr": 0, "isValid": 1 },
                { "userId": "u_invalid", "displayName": "Tài Khoản Khóa", "isFr": 1, "isValid": 0 },
                { "userId": "u_oa_obj", "displayName": "ZaloPay OA", "oaInfo": { "oaId": "100" } },
                { "userId": "u_oa_flag", "displayName": "Zalo Cloud OA", "isOA": 1 },
                { "userId": "u_blocked", "displayName": "Người Bị Chặn", "isBlocked": 1 }
            ]
        });
        let (fc, _) = eng.ingest_live_sync_data(Some(&friends_json), None).unwrap();
        assert_eq!(fc, 4, "must skip isFr=0 and isValid=0 rows");
        assert!(!eng.friends.iter().any(|f| f.user_id == "u_not_fr"));
        assert!(!eng.friends.iter().any(|f| f.user_id == "u_invalid"));
        assert!(eng.friend_meta.get("u_oa_obj").is_some_and(|m| m.is_oa));
        assert!(eng.friend_meta.get("u_oa_flag").is_some_and(|m| m.is_oa));
        assert!(
            eng.storage.get_friend_meta("u_oa_obj").unwrap().is_oa,
            "OA flag must persist in SQLite"
        );
        assert!(
            eng.friends
                .iter()
                .find(|f| f.user_id == "u_blocked")
                .unwrap()
                .is_blocked
        );
        assert!(eng.blocked_friends.iter().any(|f| f.user_id == "u_blocked"));
    }

    #[test]
    fn test_repro_stub_conversations_zero_timestamp_and_self_heal_existing_db() {
        let dir = TempDirGuard::new("stub_ts_heal");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_1".into()),
        )
        .unwrap();

        eng.ingest_live_sync_data(
            Some(&json!({
                "data": [{
                    "userId": "u_stub_fr",
                    "displayName": "Stub Friend",
                    "lastActionTime": 1_750_000_000_000i64
                }]
            })),
            Some(&json!({
                "data": { "gridVerMap": { "7771": 5 } }
            })),
        )
        .unwrap();
        eng.ingest_group_details(&json!({
            "data": {
                "gridInfoMap": {
                    "7772": { "name": "Direct Group Detail", "version": 3 }
                }
            }
        }))
        .unwrap();

        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "u_stub_fr")
                .unwrap()
                .last_message_time_ms,
            0,
            "new friend stub must start with last_message_time_ms = 0"
        );
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "g7771")
                .unwrap()
                .last_message_time_ms,
            0,
            "new group stub must start with last_message_time_ms = 0"
        );
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "g7772")
                .unwrap()
                .last_message_time_ms,
            0,
            "new group detail stub must start with last_message_time_ms = 0"
        );

        let poisoned = Conversation {
            id: "u_poisoned".into(),
            title: "Poisoned Stub".into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: false,
            is_online: false,
            pinned: false,
            muted: false,
            archived: false,
            e2ee_enabled: false,
            unread_count: 0,
            label_id: None,
            last_message_preview: String::new(),
            last_message_sender: String::new(),
            last_message_time_ms: 1_770_000_000_000,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        };
        eng.storage.upsert_conversation(&poisoned).unwrap();
        eng.hydrate_from_storage().unwrap();

        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "u_poisoned")
                .unwrap()
                .last_message_time_ms,
            0,
            "legacy poisoned empty stub must self-heal to 0 in RAM"
        );
        assert_eq!(
            eng.storage
                .list_conversations()
                .unwrap()
                .into_iter()
                .find(|c| c.id == "u_poisoned")
                .unwrap()
                .last_message_time_ms,
            0,
            "legacy poisoned empty stub must self-heal to 0 in SQLite"
        );
    }

    #[test]
    fn test_repro_deterministic_zalo_pc_vietnamese_sorting_on_hydrate_and_sort() {
        let dir = TempDirGuard::new("vn_sorting");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_1".into()),
        )
        .unwrap();

        let make_conv = |id: &str, title: &str, pinned: bool, ts: i64, preview: &str| Conversation {
            id: id.into(),
            title: title.into(),
            avatar_url: String::new(),
            is_group: false,
            is_cloud: false,
            is_online: false,
            pinned,
            muted: false,
            archived: false,
            e2ee_enabled: false,
            unread_count: 0,
            label_id: None,
            last_message_preview: preview.into(),
            last_message_sender: if preview.is_empty() { String::new() } else { "A".into() },
            last_message_time_ms: ts,
            pinned_msg_id: None,
            typing_users: vec![],
            draft_text: String::new(),
            auto_delete_ttl_secs: 0,
        };

        for c in [
            make_conv("stub_duc", "Đức Anh", false, 0, ""),
            make_conv("stub_anh", "Ánh Tuyết", false, 0, ""),
            make_conv("stub_binh", "Bình Minh", false, 0, ""),
            make_conv("stub_an", "An Nhiên", false, 0, ""),
            make_conv("act_old", "Hoạt Động Cũ", false, 1_700_000_001_000, "old"),
            make_conv("act_new", "Hoạt Động Mới", false, 1_700_000_005_000, "new"),
            make_conv("pin_1", "Ghim 1", true, 1_700_000_000_500, "pinned"),
        ] {
            eng.storage.upsert_conversation(&c).unwrap();
        }

        let make_fr = |uid: &str, name: &str, alias: Option<&str>, online: bool| Friend {
            user_id: uid.into(),
            display_name: name.into(),
            alias: alias.map(str::to_string),
            phone: String::new(),
            avatar_url: String::new(),
            status_text: String::new(),
            is_online: online,
            last_online_ms: 0,
            is_close_friend: false,
            is_blocked: false,
        };
        for f in [
            make_fr("f_duc", "Đức", None, true),
            make_fr("f_binh", "Bình", None, false),
            make_fr("f_anh", "Trần Z", Some("Ánh Alias"), false),
            make_fr("f_an", "An", None, false),
        ] {
            eng.storage.upsert_friend(&f).unwrap();
        }
        for (gid, gname) in [("g_d", "Đội Dev"), ("g_a", "Ánh Sáng"), ("g_b", "Báo Cáo")] {
            eng.storage
                .upsert_group(&Group {
                    group_id: gid.into(),
                    name: gname.into(),
                    avatar_url: String::new(),
                    description: String::new(),
                    creator_id: String::new(),
                    member_count: 1,
                    members: vec![],
                    invite_link: None,
                    is_e2ee: false,
                    version: 1,
                    visibility: 0,
                })
                .unwrap();
        }

        eng.hydrate_from_storage().unwrap();

        let non_cloud_ids: Vec<&str> = eng
            .conversations
            .iter()
            .filter(|c| !c.is_cloud)
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(
            non_cloud_ids,
            vec![
                "pin_1",
                "act_new",
                "act_old",
                "stub_an",
                "stub_anh",
                "stub_binh",
                "stub_duc",
            ],
            "conversations must sort pinned DESC, activity DESC, time DESC, Vietnamese title ASC"
        );

        let friend_ids: Vec<&str> = eng.friends.iter().map(|f| f.user_id.as_str()).collect();
        assert_eq!(
            friend_ids,
            vec!["f_an", "f_anh", "f_binh", "f_duc"],
            "friends must sort by Vietnamese-folded effective_name after hydrate_from_storage"
        );

        let group_ids: Vec<&str> = eng.groups.iter().map(|g| g.group_id.as_str()).collect();
        assert_eq!(
            group_ids,
            vec!["g_a", "g_b", "g_d"],
            "groups must sort by Vietnamese-folded name after hydrate_from_storage"
        );
    }

    #[test]
    fn test_compute_stale_group_ver_batches_and_member_profiles_and_blocked_list() {
        let dir = TempDirGuard::new("stale_batches_profiles");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_1".into()),
        )
        .unwrap();

        eng.ingest_live_sync_data(
            None,
            Some(&json!({
                "data": { "gridVerMap": { "1001": 10, "1002": 20, "1003": 30 } }
            })),
        )
        .unwrap();
        eng.ingest_group_details(&json!({
            "data": {
                "gridInfoMap": {
                    "1001": { "name": "Up To Date", "version": 10, "memVerList": ["u_a_1", "u_b_2"] },
                    "1002": { "name": "Stale Version", "version": 15 }
                }
            }
        }))
        .unwrap();

        let mut server_map: HashMap<String, i64> = HashMap::new();
        server_map.insert("1001".into(), 10);
        server_map.insert("1002".into(), 20);
        server_map.insert("1003".into(), 30);
        server_map.insert("1004".into(), 40);
        for i in 0..110 {
            server_map.insert(format!("2{:03}", i), 5);
        }

        let batches = eng.compute_stale_group_ver_batches(&server_map, 250);
        assert_eq!(batches.len(), 2, "batch size must clamp to <= 100");
        assert_eq!(batches[0].len(), 100);
        assert_eq!(batches[1].len(), 13);
        let merged: HashMap<String, i64> = batches.into_iter().flatten().collect();
        assert!(!merged.contains_key("1001"), "up-to-date non-placeholder group must be skipped");
        assert_eq!(merged.get("1002"), Some(&0), "version-mismatched group must request 0");
        assert_eq!(merged.get("1003"), Some(&0), "placeholder-named group must request 0");
        assert_eq!(merged.get("1004"), Some(&0), "missing local group must request 0");
        assert!(merged.values().all(|&v| v == 0), "every batch request value must be 0");

        let prof_updated = eng
            .ingest_group_members_profiles(
                "1001",
                &json!({
                    "data": {
                        "profiles": {
                            "u_a": { "id": "u_a", "dName": "Nguyễn A", "avatar": "https://cdn.zalo.me/a.jpg" },
                            "u_b": { "id": "u_b", "displayName": "Trần B", "avatar": "https://cdn.zalo.me/b.jpg" }
                        }
                    }
                }),
            )
            .unwrap();
        assert_eq!(prof_updated, 2);
        let g1001 = eng.groups.iter().find(|g| g.group_id == "g1001").unwrap();
        let mem_a = g1001.members.iter().find(|m| m.user_id == "u_a").unwrap();
        assert_eq!(mem_a.display_name, "Nguyễn A");
        assert_eq!(mem_a.avatar_url, "https://cdn.zalo.me/a.jpg");

        let blk_count = eng
            .ingest_blocked_list(&json!({
                "data": {
                    "users": [
                        { "userId": "u_blk_1", "displayName": "Spammer One", "avatar": "https://cdn.zalo.me/s1.jpg" }
                    ]
                }
            }))
            .unwrap();
        assert_eq!(blk_count, 1);
        assert!(eng
            .blocked_friends
            .iter()
            .any(|f| f.user_id == "u_blk_1" && f.display_name == "Spammer One"));
    }

    #[test]
    fn test_preload_last_msgs_group_cloud_messages_and_pin_archive_normalization() {
        let dir = TempDirGuard::new("preload_cloud_pin_arch");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_cloud".into()),
        )
        .unwrap();

        eng.ingest_live_sync_data(
            Some(&json!({
                "data": [{
                    "userId": "u_an",
                    "displayName": "Nguyễn An",
                    "avatar": "https://cdn.zalo.me/an.jpg"
                }]
            })),
            Some(&json!({
                "data": { "gridVerMap": { "9001": 1, "9002": 1 } }
            })),
        )
        .unwrap();
        eng.ingest_group_details(&json!({
            "data": {
                "gridInfoMap": {
                    "9001": { "name": "Nhóm A", "fullAvt": "https://cdn.zalo.me/ga.jpg", "version": 1 },
                    "9002": { "name": "Nhóm B", "fullAvt": "https://cdn.zalo.me/gb.jpg", "version": 1 }
                }
            }
        }))
        .unwrap();

        let preloaded = eng
            .ingest_preload_last_msgs(&json!({
                "data": {
                    "msgs": [{
                        "msgId": "pre_1",
                        "cliMsgId": "1733700001",
                        "uidFrom": "u_an",
                        "idTo": "u_me",
                        "dName": "Nguyễn An",
                        "msgType": "webchat",
                        "content": "Chào buổi sáng!",
                        "ts": 1_733_700_001_000i64
                    }],
                    "groupMsgs": [{
                        "msgId": "pre_g1",
                        "cliMsgId": "1733700002",
                        "uidFrom": "u_an",
                        "idTo": "9001",
                        "dName": "Nguyễn An",
                        "msgType": "webchat",
                        "content": "@Tôi xem báo cáo nhé",
                        "mentions": [{ "uid": "u_me", "pos": 0, "len": 4, "dName": "Tôi" }],
                        "ts": 1_733_700_002_000i64
                    }],
                    "eeMsgs": [{
                        "msgId": "pre_e1",
                        "uidFrom": "u_e2ee_peer",
                        "idTo": "u_me",
                        "dName": "E2EE Peer",
                        "msgType": "webchat",
                        "content": "Secret preload",
                        "ts": 1_733_700_003_000i64
                    }],
                    "clearUnreads": [{
                        "idTo": "9002",
                        "isGroup": 1,
                        "lastMsgId": "m_9002",
                        "ts": 1_733_700_000_500i64
                    }]
                }
            }))
            .unwrap();
        assert_eq!(preloaded, 3);
        let c_an = eng.conversations.iter().find(|c| c.id == "u_an").unwrap();
        assert_eq!(c_an.last_message_preview, "Chào buổi sáng!");
        assert_eq!(c_an.last_message_time_ms, 1_733_700_001_000);
        let c_g1 = eng.conversations.iter().find(|c| c.id == "g9001").unwrap();
        assert_eq!(c_g1.last_message_preview, "@Tôi xem báo cáo nhé");
        assert_eq!(c_g1.last_message_time_ms, 1_733_700_002_000);
        assert_eq!(
            eng.storage.get_message_by_id("pre_g1").unwrap().unwrap().mentions.len(),
            1
        );
        let c_e2ee = eng.conversations.iter().find(|c| c.id == "u_e2ee_peer").unwrap();
        assert!(c_e2ee.e2ee_enabled);
        assert_eq!(c_e2ee.last_message_time_ms, 1_733_700_003_000);
        let c_g2 = eng.conversations.iter().find(|c| c.id == "g9002").unwrap();
        assert_eq!(
            c_g2.last_message_time_ms, 0,
            "clearUnreads must NOT hoist last_message_time_ms on an empty 0-message stub"
        );

        let grp_ingested = eng
            .ingest_group_cloud_messages(
                "g9002",
                &json!({
                    "data": {
                        "groupMsgs": [
                            {
                                "msgId": "gcm_1",
                                "uidFrom": "u_an",
                                "dName": "Nguyễn An",
                                "msgType": "webchat",
                                "content": "Tin từ bạn trong nhóm B",
                                "ts": 1_733_700_004_000i64
                            },
                            {
                                "msgId": "gcm_2",
                                "uidFrom": "u_me",
                                "msgType": "webchat",
                                "content": "Tin của tôi trong nhóm B",
                                "ts": 1_733_700_005_000i64
                            }
                        ]
                    }
                }),
            )
            .unwrap();
        assert_eq!(grp_ingested, 2);
        let gcm1 = eng.storage.get_message_by_id("gcm_1").unwrap().unwrap();
        assert!(!gcm1.is_outgoing);
        let gcm2 = eng.storage.get_message_by_id("gcm_2").unwrap().unwrap();
        assert!(gcm2.is_outgoing);
        let c_g2_after = eng.conversations.iter().find(|c| c.id == "g9002").unwrap();
        assert_eq!(c_g2_after.last_message_preview, "Tin của tôi trong nhóm B");
        assert_eq!(c_g2_after.last_message_sender, "Bạn");
        assert_eq!(c_g2_after.last_message_time_ms, 1_733_700_005_000);

        assert_eq!(crate::normalize_pinned_conv_id("m1"), None);
        assert_eq!(crate::normalize_pinned_conv_id(""), None);
        assert_eq!(crate::normalize_pinned_conv_id("g9001").as_deref(), Some("g9001"));
        assert_eq!(crate::normalize_pinned_conv_id("u123456").as_deref(), Some("123456"));
        assert_eq!(crate::normalize_pinned_conv_id("987654").as_deref(), Some("987654"));

        let arch_items = crate::parse_archived_conv_ids(&json!({
            "data": {
                "items": [
                    { "id": "9001", "type": 1 },
                    { "id": "123456", "type": 0 }
                ]
            }
        }));
        assert_eq!(arch_items, vec!["g9001", "123456"]);

        let arch_fallback = crate::parse_archived_conv_ids(&json!({
            "data": {
                "conversations": ["g9002", "u555666", "m1"]
            }
        }));
        assert_eq!(arch_fallback, vec!["g9002", "555666"]);
    }

    #[test]
    fn test_repro_empty_string_fallback_shadowing_in_sync_events() {
        let dir = TempDirGuard::new("empty_str_shadow");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_1".into()),
        )
        .unwrap();

        eng.ingest_live_sync_data(
            Some(&json!({
                "data": [{
                    "userId": "u_fr_fallback",
                    "displayName": "",
                    "zaloName": "Tên Zalo Bạn",
                    "avatar": "   ",
                    "avt": "https://cdn.zalo.me/fr_avt.jpg"
                }]
            })),
            Some(&json!({
                "data": { "gridVerMap": { "7100": 3 } }
            })),
        )
        .unwrap();

        let fr = eng
            .friends
            .iter()
            .find(|f| f.user_id == "u_fr_fallback")
            .unwrap();
        assert_eq!(fr.display_name, "Tên Zalo Bạn");
        assert_eq!(fr.avatar_url, "https://cdn.zalo.me/fr_avt.jpg");

        eng.ingest_group_details(&json!({
            "data": {
                "gridInfoMap": {
                    "7100": {
                        "name": "",
                        "gname": "Nhóm Fallback Thực",
                        "fullAvt": "",
                        "avt": "  ",
                        "avatar": "https://cdn.zalo.me/g7100.jpg",
                        "currentMems": [{
                            "id": "u_mem_1",
                            "dName": "",
                            "displayName": "   ",
                            "zaloName": "Thành Viên Fallback",
                            "avatar": "",
                            "avt": "https://cdn.zalo.me/m1.jpg"
                        }],
                        "version": 3
                    }
                }
            }
        }))
        .unwrap();

        let g = eng.groups.iter().find(|g| g.group_id == "g7100").unwrap();
        assert_eq!(g.name, "Nhóm Fallback Thực");
        assert_eq!(g.avatar_url, "https://cdn.zalo.me/g7100.jpg");
        let m1 = g.members.iter().find(|m| m.user_id == "u_mem_1").unwrap();
        assert_eq!(m1.display_name, "Thành Viên Fallback");
        assert_eq!(m1.avatar_url, "https://cdn.zalo.me/m1.jpg");

        eng.ingest_group_members_profiles(
            "7100",
            &json!({
                "data": {
                    "profiles": {
                        "u_mem_2": {
                            "id": "u_mem_2",
                            "dName": "",
                            "displayName": " ",
                            "zaloName": "Hồ Sơ Fallback",
                            "avatar": "",
                            "avt": "https://cdn.zalo.me/m2.jpg"
                        }
                    }
                }
            }),
        )
        .unwrap();
        let g_after = eng.groups.iter().find(|g| g.group_id == "g7100").unwrap();
        let m2 = g_after
            .members
            .iter()
            .find(|m| m.user_id == "u_mem_2")
            .unwrap();
        assert_eq!(m2.display_name, "Hồ Sơ Fallback");
        assert_eq!(m2.avatar_url, "https://cdn.zalo.me/m2.jpg");
    }

    #[test]
    fn test_repro_unnamed_group_synthesis_removeds_group_pruning_oa_clearing_and_group_cloud_prefix() {
        let dir = TempDirGuard::new("group_prune_oa_prefix");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_cloud".into()),
        )
        .unwrap();

        eng.ingest_live_sync_data(
            Some(&json!({
                "data": [
                    { "userId": "u_an", "displayName": "Nguyễn Minh An" },
                    { "userId": "u_binh", "displayName": "Trần Quốc Bình" },
                    { "userId": "u_chi", "displayName": "Lê Hoàng Phương Chi" },
                    { "userId": "u_duong", "displayName": "Phạm Thùy Dương" },
                    { "userId": "u_stale_not_fr", "displayName": "Stale NotFr" },
                    { "userId": "u_stale_invalid", "displayName": "Stale Invalid" },
                    { "userId": "u_oa_type", "displayName": "Official Account", "type": 1 }
                ]
            })),
            Some(&json!({
                "data": { "gridVerMap": { "8001": 9, "8002": 2, "8003": 4, "8004": 5, "8005": 6 } }
            })),
        )
        .unwrap();

        assert!(
            eng.friend_meta.get("u_oa_type").is_some_and(|m| m.is_oa),
            "friend with type >= 1 must be detected as OA"
        );
        assert!(eng.storage.get_friend_meta("u_oa_type").unwrap().is_oa);

        eng.storage
            .upsert_friend(&Friend {
                user_id: "u_me".into(),
                display_name: "Self Stale".into(),
                alias: None,
                phone: String::new(),
                avatar_url: String::new(),
                status_text: String::new(),
                is_online: false,
                last_online_ms: 0,
                is_close_friend: false,
                is_blocked: false,
            })
            .unwrap();
        eng.storage
            .upsert_friend(&Friend {
                user_id: "s2m_cloud".into(),
                display_name: "Send2Me Stale".into(),
                alias: None,
                phone: String::new(),
                avatar_url: String::new(),
                status_text: String::new(),
                is_online: false,
                last_online_ms: 0,
                is_close_friend: false,
                is_blocked: false,
            })
            .unwrap();

        eng.ingest_group_details(&json!({
            "data": {
                "gridInfoMap": {
                    "8001": {
                        "name": "",
                        "memVerList": ["u_me_1", "u_an_1", "u_binh_1", "u_chi_1", "u_duong_1"],
                        "totalMember": 5,
                        "version": 9
                    },
                    "8002": {
                        "name": "Group 8002",
                        "version": 2
                    }
                },
                "removedsGroup": ["8003"]
            }
        }))
        .unwrap();

        let g8001 = eng.groups.iter().find(|g| g.group_id == "g8001").unwrap();
        assert!(
            !g8001.name.starts_with("Nhóm Zalo #") && !g8001.name.is_empty(),
            "unnamed group must synthesize member-based name, got: {}",
            g8001.name
        );
        assert!(
            g8001.name.contains("Nguyễn Minh An") && g8001.name.chars().count() <= 50,
            "synthesized unnamed group name must include member names and truncate to <= 50 chars, got: {}",
            g8001.name
        );
        assert_eq!(g8001.version, 9);

        let mut server_ver_map = HashMap::new();
        server_ver_map.insert("8001".to_string(), 9);
        server_ver_map.insert("8002".to_string(), 2);
        let batches = eng.compute_stale_group_ver_batches(&server_ver_map, 50);
        let merged: HashMap<String, i64> = batches.into_iter().flatten().collect();
        assert!(
            !merged.contains_key("8001"),
            "synthesized unnamed group with matching server version must NOT infinitely re-fetch"
        );
        assert!(
            merged.contains_key("8002"),
            "\"Group \" placeholder name must be detected as stale"
        );

        assert!(
            !eng.groups.iter().any(|g| g.group_id == "g8003"),
            "removedsGroup must remove g8003 from self.groups"
        );
        assert!(
            !eng.storage.list_groups().unwrap().iter().any(|g| g.group_id == "g8003"),
            "removedsGroup must remove g8003 from SQLite"
        );
        assert!(
            !eng.conversations.iter().any(|c| c.id == "g8003"),
            "removedsGroup must prune 0-message conversation row for g8003"
        );

        eng.send_text_message("g8004", "Tin giữ lại", None).unwrap();

        eng.ingest_live_sync_data(
            Some(&json!({
                "data": [
                    { "userId": "u_an", "displayName": "Nguyễn Minh An", "isFr": 1, "isValid": 1 },
                    { "userId": "u_stale_not_fr", "displayName": "Stale NotFr", "isFr": 0, "isValid": 1 },
                    { "userId": "u_stale_invalid", "displayName": "Stale Invalid", "isFr": 1, "isValid": 0 },
                    { "userId": "u_me", "displayName": "Self", "isFr": 1, "isValid": 1 },
                    { "userId": "s2m_cloud", "displayName": "Cloud", "isFr": 1, "isValid": 1 },
                    { "userId": "u_oa_type", "displayName": "Now Regular User", "type": 0 }
                ]
            })),
            Some(&json!({
                "data": { "gridVerMap": { "8001": 9 } }
            })),
        )
        .unwrap();

        assert!(!eng.friends.iter().any(|f| f.user_id == "u_stale_not_fr"));
        assert!(!eng.friends.iter().any(|f| f.user_id == "u_stale_invalid"));
        assert!(!eng.friends.iter().any(|f| f.user_id == "u_me"));
        assert!(!eng.friends.iter().any(|f| f.user_id == "s2m_cloud"));
        assert!(!eng.conversations.iter().any(|c| c.id == "u_stale_not_fr"));
        assert!(!eng.conversations.iter().any(|c| c.id == "u_stale_invalid"));
        assert!(
            eng.conversations.iter().any(|c| c.id == "s2m_cloud" && c.is_cloud),
            "pruning self/send2me friend must NOT delete Cloud of Me conversation"
        );
        assert!(
            !eng.friend_meta.get("u_oa_type").is_some_and(|m| m.is_oa),
            "stale is_oa flag must clear to false when server returns non-OA"
        );
        assert!(!eng.storage.get_friend_meta("u_oa_type").unwrap().is_oa);

        assert!(!eng.groups.iter().any(|g| g.group_id == "g8005"));
        assert!(!eng.conversations.iter().any(|c| c.id == "g8005"));
        assert!(!eng.groups.iter().any(|g| g.group_id == "g8004"));
        assert!(
            eng.conversations.iter().any(|c| c.id == "g8004"),
            "pruning absent group must preserve conversation row that has messages"
        );

        let count = eng
            .ingest_group_cloud_messages(
                "9999",
                &json!({
                    "data": {
                        "groupMsgs": [{
                            "msgId": "unhyd_1",
                            "uidFrom": "u_an",
                            "dName": "An",
                            "msgType": "webchat",
                            "content": "Tin nhóm chưa hydrate",
                            "ts": 1_733_800_000_000i64
                        }]
                    }
                }),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert!(
            !eng.conversations.iter().any(|c| c.id == "9999"),
            "ingest_group_cloud_messages must never create unprefixed non-group duplicate"
        );
        let c9999 = eng
            .conversations
            .iter()
            .find(|c| c.id == "g9999")
            .expect("must create g-prefixed group conversation");
        assert!(c9999.is_group);
    }

    #[test]
    fn test_repro_vietnamese_collation_mutation_resorting_and_empty_cloud_ts() {
        let dir = TempDirGuard::new("vi_collation_mutations");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_zero".into()),
        )
        .unwrap();

        let cloud_c = eng.conversations.iter().find(|c| c.id == "s2m_zero").unwrap();
        assert!(cloud_c.pinned);
        assert_eq!(
            cloud_c.last_message_time_ms, 0,
            "empty Cloud of Me must initialize with last_message_time_ms = 0"
        );

        let names = [
            ("f_duc", "Đức"),
            ("f_dung", "Dũng"),
            ("f_aa", "Ân"),
            ("f_aw", "Ăn"),
            ("f_a", "An"),
            ("f_ba_nang", "Bạ"),
            ("f_ba_sac", "Bá"),
            ("f_ba_nga", "Bã"),
            ("f_ba_hoi", "Bả"),
            ("f_ba_huyen", "Bà"),
            ("f_ba_ngang", "Ba"),
        ];
        for (uid, name) in names {
            eng.storage
                .upsert_friend(&Friend {
                    user_id: uid.into(),
                    display_name: name.into(),
                    alias: None,
                    phone: String::new(),
                    avatar_url: String::new(),
                    status_text: String::new(),
                    is_online: false,
                    last_online_ms: 0,
                    is_close_friend: false,
                    is_blocked: false,
                })
                .unwrap();
            eng.storage
                .upsert_conversation(&Conversation {
                    id: uid.into(),
                    title: name.into(),
                    avatar_url: String::new(),
                    is_group: false,
                    is_cloud: false,
                    is_online: false,
                    pinned: false,
                    muted: false,
                    archived: false,
                    e2ee_enabled: false,
                    unread_count: 0,
                    label_id: None,
                    last_message_preview: String::new(),
                    last_message_sender: String::new(),
                    last_message_time_ms: 0,
                    pinned_msg_id: None,
                    typing_users: vec![],
                    draft_text: String::new(),
                    auto_delete_ttl_secs: 0,
                })
                .unwrap();
        }
        eng.hydrate_from_storage().unwrap();

        let expected = vec![
            "f_a",
            "f_aw",
            "f_aa",
            "f_ba_ngang",
            "f_ba_huyen",
            "f_ba_hoi",
            "f_ba_nga",
            "f_ba_sac",
            "f_ba_nang",
            "f_dung",
            "f_duc",
        ];
        let friend_ids: Vec<&str> = eng.friends.iter().map(|f| f.user_id.as_str()).collect();
        assert_eq!(friend_ids, expected, "friends must use true Vietnamese collation");
        let conv_ids: Vec<&str> = eng
            .conversations
            .iter()
            .filter(|c| !c.is_cloud)
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(conv_ids, expected, "conversations must tie-break with true Vietnamese collation");

        eng.add_friend_local_or_request("f_00", "Aaa Bạn Mới", "", "hi", true)
            .unwrap();
        eng.accept_friend_request("f_00").unwrap();
        assert_eq!(
            eng.friends.first().map(|f| f.user_id.as_str()),
            Some("f_00"),
            "accept_friend_request must re-sort self.friends"
        );

        eng.set_friend_alias("f_duc", Some("Aa Alias Đầu".into()))
            .unwrap();
        assert_eq!(
            eng.friends.first().map(|f| f.user_id.as_str()),
            Some("f_duc"),
            "set_friend_alias must re-sort self.friends"
        );

        let new_gid = eng.create_group_local("Nhóm Z", vec![]).unwrap();
        assert_eq!(
            eng.conversations.first().map(|c| c.id.as_str()),
            Some("s2m_zero"),
            "create_group_local must NOT insert unpinned group above pinned Cloud of Me"
        );
        let new_gid_a = eng.create_group_local("Nhóm A", vec![]).unwrap();
        assert_eq!(
            eng.groups.first().map(|g| g.group_id.as_str()),
            Some(new_gid_a.as_str()),
            "create_group_local must re-sort self.groups"
        );

        eng.rename_group(&new_gid, "Aa Nhóm Đầu").unwrap();
        assert_eq!(
            eng.groups.first().map(|g| g.group_id.as_str()),
            Some(new_gid.as_str()),
            "rename_group must re-sort self.groups"
        );

        eng.toggle_block_friend("f_dung").unwrap();
        eng.toggle_block_friend("f_a").unwrap();
        assert_eq!(
            eng.blocked_friends.first().map(|f| f.user_id.as_str()),
            Some("f_a"),
            "toggle_block_friend must keep contacts sorted"
        );
    }

    #[test]
    fn test_repro_preload_nested_data_data_and_page_msgs_ingestion() {
        let dir = TempDirGuard::new("preload_nested_page");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_p".into()),
        )
        .unwrap();

        let nested = json!({
            "error_code": 0,
            "data": {
                "data": {
                    "msgs": [{
                        "msgId": "nested_m1",
                        "uidFrom": "u_peer",
                        "idTo": "u_me",
                        "dName": "Bạn A",
                        "msgType": "webchat",
                        "content": "Tin 1:1 lồng 2 lớp data",
                        "ts": 1_733_900_001_000i64
                    }],
                    "groupMsgs": [{
                        "msgId": "nested_g1",
                        "uidFrom": "u_peer",
                        "idTo": "5501",
                        "dName": "Bạn A",
                        "msgType": "webchat",
                        "content": "Tin nhóm lồng 2 lớp data",
                        "ts": 1_733_900_002_000i64
                    }],
                    "pageMsgs": [{
                        "msgId": "nested_oa1",
                        "uidFrom": "oa_9901",
                        "idTo": "u_me",
                        "dName": "ZaloPay OA",
                        "msgType": "webchat",
                        "content": "Thông báo giao dịch OA",
                        "ts": 1_733_900_003_000i64
                    }]
                }
            }
        });

        let ingested = eng.ingest_preload_last_msgs(&nested).unwrap();
        assert_eq!(
            ingested, 3,
            "ingest_preload_last_msgs must unwrap nested data.data and ingest msgs, groupMsgs, and pageMsgs"
        );
        assert!(eng.storage.get_message_by_id("nested_m1").unwrap().is_some());
        assert!(eng.storage.get_message_by_id("nested_g1").unwrap().is_some());
        assert!(eng.storage.get_message_by_id("nested_oa1").unwrap().is_some());
        let oa_conv = eng
            .conversations
            .iter()
            .find(|c| c.id == "oa_9901")
            .expect("pageMsgs must create/update OA conversation");
        assert_eq!(oa_conv.last_message_preview, "Thông báo giao dịch OA");
        assert_eq!(oa_conv.last_message_time_ms, 1_733_900_003_000);
    }

    #[test]
    fn test_group_visibility_persists_and_member_profiles_upgrade_unnamed_group_and_sync_endpoints() {
        let dir = TempDirGuard::new("vis_unnamed_sync_ep");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.activate_live_session(
            make_live_session("u_me", "Tôi", None),
            Some("s2m_v".into()),
        )
        .unwrap();

        eng.ingest_group_details(&json!({
            "data": {
                "gridInfoMap": {
                    "7701": {
                        "name": "",
                        "memVerList": ["90001_1", "90002_1"],
                        "totalMember": 2,
                        "visibility": 2,
                        "version": 11
                    }
                }
            }
        }))
        .unwrap();

        let g = eng.groups.iter().find(|g| g.group_id == "g7701").unwrap();
        assert_eq!(g.visibility, 2);
        assert_eq!(g.version, 11);
        assert!(!crate::is_placeholder_group_name(&g.name));
        assert_eq!(
            eng.storage
                .list_groups()
                .unwrap()
                .into_iter()
                .find(|g| g.group_id == "g7701")
                .unwrap()
                .visibility,
            2
        );

        let mut ver_map = HashMap::new();
        ver_map.insert("7701".into(), 11);
        assert!(
            eng.compute_stale_group_ver_batches(&ver_map, 50).is_empty(),
            "unnamed group hydrated with server version must not re-fetch infinitely"
        );

        eng.ingest_group_members_profiles(
            "7701",
            &json!({
                "data": {
                    "profiles": {
                        "90001": { "id": "90001", "dName": "Hùng" },
                        "90002": { "id": "90002", "dName": "Linh" }
                    }
                }
            }),
        )
        .unwrap();
        let g_upgraded = eng.groups.iter().find(|g| g.group_id == "g7701").unwrap();
        assert_eq!(g_upgraded.name, "Hùng, Linh");
        assert_eq!(
            eng.conversations
                .iter()
                .find(|c| c.id == "g7701")
                .unwrap()
                .title,
            "Hùng, Linh"
        );

        let mut fresh_ep = ServiceEndpoints::for_domain("zalo.me");
        fresh_ep.ws_urls = vec!["wss://refreshed.zalo.me".into()];
        eng.api.override_endpoints(fresh_ep);
        eng.sync_endpoints_from_api();
        assert_eq!(
            eng.session.as_ref().unwrap().endpoints.ws_urls,
            vec!["wss://refreshed.zalo.me".to_string()]
        );
    }

    #[test]
    fn test_e2ee_cmd_540_wire_format_and_once_per_session_gating() {
        use futures_util::{SinkExt, StreamExt};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        use zalo_protocol::constants::{encrypt_type, signal_cmd};
        use zalo_protocol::frame::WireFrame;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let captured: Arc<Mutex<Vec<WireFrame>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_srv = captured.clone();
        let key = B64.encode([0x41u8; 32]);

        let (ws_url, srv_handle) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url = format!("ws://{addr}/ws");
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let mut ws = accept_async(stream).await.unwrap();
                    let auth = WireFrame::encode_server_frame(
                        signal_cmd::AUTHEN,
                        1,
                        &json!({ "uid": "u_e2ee_540" }),
                        encrypt_type::AES_GCM_ZLIB,
                        Some(&key),
                        Some(&key),
                    )
                    .unwrap();
                    let _ = ws.send(WsMsg::Binary(auth)).await;
                    while let Some(Ok(WsMsg::Binary(bytes))) = ws.next().await {
                        if let Ok(frame) = WireFrame::decode_raw(&bytes) {
                            cap_srv.lock().unwrap().push(frame);
                        }
                    }
                }
            });
            (url, task)
        });

        let dir = TempDirGuard::new("e2ee_540_wire_gating");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        let mut sess = make_live_session("u_e2ee_540", "E2EE User", None);
        sess.endpoints.ws_urls = vec![ws_url.clone()];
        eng.activate_live_session(sess, None).unwrap();
        eng.start_realtime_socket(rt.handle());

        let mut saw_540 = false;
        for _ in 0..40 {
            eng.poll_realtime_events();
            if captured
                .lock()
                .unwrap()
                .iter()
                .any(|f| f.cmd as i32 == signal_cmd::E2EE_SUBMIT_BUNDLE)
            {
                saw_540 = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(saw_540, "expected cmd=540 E2EE_SUBMIT_BUNDLE after Authenticated");

        eng.handle_realtime_event(RealtimeEvent::Authenticated {
            uid: "u_e2ee_540".into(),
            cipher_key_present: true,
        });
        std::thread::sleep(Duration::from_millis(100));

        let sent_540: Vec<WireFrame> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.cmd as i32 == signal_cmd::E2EE_SUBMIT_BUNDLE)
            .cloned()
            .collect();
        assert_eq!(
            sent_540.len(),
            1,
            "cmd=540 must be submitted only once per session across reconnects, got {}",
            sent_540.len()
        );

        let f540 = &sent_540[0];
        assert_eq!(f540.sub_cmd, 0, "cmd=540 must use subCmd=0");
        assert!(
            f540.data["reqId"].as_u64().is_some_and(|n| n > 0),
            "cmd=540 must include positive reqId, got: {}",
            f540.data
        );
        let inner = &f540.data["data"];
        assert_eq!(inner["delSS"].as_i64(), Some(0));
        let key_obj = &inner["key"];
        assert_eq!(key_obj["deviceId"].as_u64(), Some(zalo_e2ee::DEVICE_PC as u64));
        let pre_key = &key_obj["preKey"];
        assert_eq!(
            pre_key["iKey"]["id"].as_u64(),
            Some(eng.e2ee.identity.registration_id as u64)
        );
        let ik_bytes = B64
            .decode(pre_key["iKey"]["key"].as_str().unwrap_or_default())
            .unwrap();
        assert_eq!(ik_bytes.len(), 33);
        assert_eq!(ik_bytes[0], 0x05);
        assert_eq!(&ik_bytes[1..], &eng.e2ee.identity.dh_identity.public);

        assert_eq!(
            pre_key["spKey"]["id"].as_u64(),
            Some(eng.e2ee.signed_pre_key_id as u64)
        );
        let spk_bytes = B64
            .decode(pre_key["spKey"]["key"].as_str().unwrap_or_default())
            .unwrap();
        assert_eq!(spk_bytes.len(), 33);
        assert_eq!(spk_bytes[0], 0x05);
        assert_eq!(&spk_bytes[1..], &eng.e2ee.signed_pre_key.public);

        let sig_bytes = B64
            .decode(pre_key["signature"].as_str().unwrap_or_default())
            .unwrap();
        assert_eq!(sig_bytes.as_slice(), &eng.e2ee.signed_pre_key_sig);

        let op_keys = key_obj["opKeys"].as_array().expect("data.key.opKeys array");
        assert!(!op_keys.is_empty());
        assert!(op_keys[0]["id"].as_u64().is_some());
        let first_opk = B64
            .decode(op_keys[0]["key"].as_str().unwrap_or_default())
            .unwrap();
        assert_eq!(first_opk.len(), 33);
        assert_eq!(first_opk[0], 0x05);

        eng.logout().unwrap();
        let mut sess2 = make_live_session("u_e2ee_540", "E2EE User", None);
        sess2.endpoints.ws_urls = vec![ws_url];
        eng.activate_live_session(sess2, None).unwrap();
        eng.start_realtime_socket(rt.handle());

        let mut sent_after_relogin = 0usize;
        for _ in 0..40 {
            eng.poll_realtime_events();
            sent_after_relogin = captured
                .lock()
                .unwrap()
                .iter()
                .filter(|f| f.cmd as i32 == signal_cmd::E2EE_SUBMIT_BUNDLE)
                .count();
            if sent_after_relogin >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            sent_after_relogin, 2,
            "logout + new live session must reset cmd=540 gating and submit once more"
        );

        if let Some(h) = eng.socket_handle.take() {
            h.shutdown();
        }
        srv_handle.abort();
    }

    #[test]
    fn test_repro_unit2_transfer_sync2_and_transfer_msg_control_events_update_status_banner() {
        let dir = TempDirGuard::new("transfer_sync2_ctrl");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.status_banner = None;

        eng.handle_realtime_event(RealtimeEvent::ControlEvent {
            control_id: "c1".into(),
            act_type: "transfer_sync2".into(),
            act: "transfer_status".into(),
            data: serde_json::json!({ "status": 3, "fromDevice": 0, "syncId": "sync_1" }),
        });
        let waiting = eng
            .status_banner
            .clone()
            .expect("transfer_status WaitingConfirm must set status_banner");
        assert!(
            waiting.contains("xác nhận") || waiting.to_lowercase().contains("confirm"),
            "unexpected WaitingConfirm banner: {waiting}"
        );

        eng.handle_realtime_event(RealtimeEvent::ControlEvent {
            control_id: "c2".into(),
            act_type: "transfer_sync2".into(),
            act: "upload_batch".into(),
            data: serde_json::json!({ "syncId": "sync_1", "idx": 2, "err": 0, "isLast": false }),
        });
        let batch = eng
            .status_banner
            .clone()
            .expect("upload_batch must update status_banner");
        assert!(
            batch.contains("2") && batch != waiting,
            "unexpected upload_batch banner: {batch}"
        );

        eng.handle_realtime_event(RealtimeEvent::ControlEvent {
            control_id: "c3".into(),
            act_type: "transfer_sync2".into(),
            act: "transfer_error".into(),
            data: serde_json::json!({ "syncId": "sync_1", "error_code": 1200 }),
        });
        let err_banner = eng
            .status_banner
            .clone()
            .expect("transfer_error must update status_banner");
        assert!(
            err_banner.contains("1200") && err_banner != batch,
            "unexpected transfer_error banner: {err_banner}"
        );

        eng.status_banner = None;
        eng.settings.language = Language::English;
        eng.handle_realtime_event(RealtimeEvent::ControlEvent {
            control_id: "c4".into(),
            act_type: "transfer_msg".into(),
            act: "transfer_after_login".into(),
            data: serde_json::json!({ "temp_key": "tk_abc", "imei": "imei_1" }),
        });
        let after_login = eng
            .status_banner
            .clone()
            .expect("transfer_msg transfer_after_login must update status_banner");
        assert!(
            after_login.to_lowercase().contains("sync"),
            "transfer_after_login English banner must mention sync: {after_login}"
        );
    }

    #[test]
    fn test_photo_group_metadata_storage_roundtrip_legacy_compat_and_reconciliation() {
        let dir = TempDirGuard::new("photo_group_storage_reconcile");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();
        eng.select_conversation("u_quoc_bao").unwrap();

        let grouped_msg = Message {
            msg_id: "srv_pg_rt_1".into(),
            cli_msg_id: "1796784600001".into(),
            conv_id: "u_quoc_bao".into(),
            from_uid: "u_quoc_bao".into(),
            sender_name: "Quốc Bảo".into(),
            msg_type: msg_type::PHOTO,
            content: "[Hình ảnh]".into(),
            timestamp_ms: 1_796_784_600_001,
            status: msg_type::STATUS_DELIVERED,
            is_outgoing: false,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: "srv_pg_rt_1".into(),
                name: "photo_1.jpg".into(),
                mime_type: "image/jpeg".into(),
                size_bytes: 2048,
                url: Some("https://cdn.zalo.me/hd_1.jpg".into()),
                thumb_url: Some("https://cdn.zalo.me/th_1.jpg".into()),
                local_path: None,
                width: Some(1536),
                height: Some(2048),
                duration_secs: None,
                ocr_text: None,
                transfer_progress: Some(1.0),
                group_layout_id: Some("1796784600000".into()),
                id_in_group: Some(1),
                total_item_in_group: Some(4),
            }),
            poll: None,
            sticker_id: None,
            ttl_secs: 0,
        };
        eng.storage
            .upsert_messages_batch(std::slice::from_ref(&grouped_msg))
            .unwrap();
        let (loaded, _) = eng
            .storage
            .get_messages_before("u_quoc_bao", None, None, 200)
            .unwrap();
        let found = loaded
            .iter()
            .find(|m| m.msg_id == "srv_pg_rt_1")
            .expect("grouped photo must round-trip through SQLite");
        let found_att = found.attachment.as_ref().expect("attachment present");
        assert_eq!(found_att.group_layout_id.as_deref(), Some("1796784600000"));
        assert_eq!(found_att.id_in_group, Some(1));
        assert_eq!(found_att.total_item_in_group, Some(4));

        let old_json = serde_json::json!({
            "id": "old_1",
            "name": "legacy.jpg",
            "mime_type": "image/jpeg",
            "size_bytes": 500,
            "url": "https://cdn.zalo.me/old.jpg",
            "thumb_url": null,
            "local_path": null,
            "width": 640,
            "height": 480,
            "duration_secs": null,
            "ocr_text": null,
            "transfer_progress": 1.0
        });
        let legacy_att: Attachment = serde_json::from_value(old_json).unwrap();
        assert_eq!(legacy_att.group_layout_id, None);
        assert_eq!(legacy_att.id_in_group, None);
        assert_eq!(legacy_att.total_item_in_group, None);

        let prev = found_att.clone();
        let mut incoming = Some(Attachment {
            id: "srv_echo_pg".into(),
            name: "photo_1.jpg".into(),
            mime_type: "image/jpeg".into(),
            size_bytes: 0,
            url: Some("https://cdn.zalo.me/echo_hd.jpg".into()),
            thumb_url: None,
            local_path: None,
            width: None,
            height: None,
            duration_secs: None,
            ocr_text: None,
            transfer_progress: None,
            group_layout_id: None,
            id_in_group: None,
            total_item_in_group: None,
        });
        crate::sync_events::merge_reconciled_attachment(Some(&prev), &mut incoming);
        let merged = incoming.unwrap();
        assert_eq!(
            merged.group_layout_id.as_deref(),
            Some("1796784600000"),
            "merge_reconciled_attachment must preserve group_layout_id"
        );
        assert_eq!(merged.id_in_group, Some(1));
        assert_eq!(merged.total_item_in_group, Some(4));
    }

    #[test]
    fn test_rapid_multi_photo_send_produces_distinct_ids_and_shared_bundle_meta() {
        let dir = TempDirGuard::new("rapid_multi_photo_send");
        let mut eng = ZaloEngine::initialize(dir.path(), None).unwrap();
        eng.suppress_os_side_effects = true;
        eng.enter_demo_workspace().unwrap();
        eng.select_conversation("u_quoc_bao").unwrap();

        let rgba = vec![200u8; 8 * 8 * 4];
        let png_bytes = zalo_native::zimage::encode_rgba_to_png(8, 8, &rgba).unwrap();
        let mut paths = Vec::new();
        for i in 0..3 {
            let p = dir.path().join(format!("multi_{i}.png"));
            std::fs::write(&p, &png_bytes).unwrap();
            paths.push(p);
        }

        let shared_gid = "1796784700000".to_string();
        let mut sent = Vec::new();
        for (idx, p) in paths.iter().enumerate() {
            let bundle = PhotoBundleMeta {
                group_layout_id: shared_gid.clone(),
                id_in_group: idx as u32,
                total_item_in_group: 3,
            };
            let m = eng
                .send_attachment_message_with_bundle("u_quoc_bao", p, false, Some(&bundle))
                .unwrap();
            sent.push(m);
        }

        let cli_ids: std::collections::HashSet<&str> =
            sent.iter().map(|m| m.cli_msg_id.as_str()).collect();
        let att_ids: std::collections::HashSet<&str> = sent
            .iter()
            .filter_map(|m| m.attachment.as_ref().map(|a| a.id.as_str()))
            .collect();
        assert_eq!(
            cli_ids.len(),
            3,
            "3 rapid photo sends must have 3 strictly distinct cli_msg_ids: {:?}",
            sent.iter().map(|m| &m.cli_msg_id).collect::<Vec<_>>()
        );
        assert_eq!(
            att_ids.len(),
            3,
            "3 rapid photo sends must have 3 strictly distinct Attachment.ids to prevent SQLite image row overwrite"
        );

        for (idx, m) in sent.iter().enumerate() {
            let att = m.attachment.as_ref().expect("photo attachment");
            assert_eq!(
                att.group_layout_id.as_deref(),
                Some(shared_gid.as_str()),
                "sent photo {idx} must carry shared group_layout_id"
            );
            assert_eq!(att.id_in_group, Some(idx as u32));
            assert_eq!(att.total_item_in_group, Some(3));
        }

        let mfl = eng
            .storage
            .list_conv_media_files_links("u_quoc_bao", 200)
            .unwrap();
        let matching_imgs = mfl
            .media
            .iter()
            .filter(|img| att_ids.contains(img.media_id.as_str()))
            .count();
        assert_eq!(
            matching_imgs, 3,
            "all 3 rapid photos must persist as distinct rows in SQLite image table"
        );
    }
}
