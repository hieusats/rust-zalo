//! Rich strongly-typed domain models for Zalo PC 26.11.12.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::endpoints::ServiceEndpoints;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppTheme {
    Light,
    Dark,
}

impl Default for AppTheme {
    fn default() -> Self {
        Self::Light
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    Vietnamese,
    English,
}

impl Default for Language {
    fn default() -> Self {
        Self::Vietnamese
    }
}

impl Language {
    pub fn code(&self) -> &'static str {
        match self {
            Language::Vietnamese => "vi",
            Language::English => "en",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NavTab {
    Chats,
    Contacts,
    Todo,
    Cloud,
    Tools,
}

impl Default for NavTab {
    fn default() -> Self {
        Self::Chats
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConversationFilter {
    All,
    Focused,
    Other,
    Unread,
    Groups,
    Archived,
    Hidden,
    Label(i32),
}

impl Default for ConversationFilter {
    fn default() -> Self {
        Self::All
    }
}

/// Companion metadata extensions for `Conversation` (hidden chats, Focused/Other tab,
/// multi-pin list, multi-label IDs, manual unread mark).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationMeta {
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub is_other_tab: bool,
    #[serde(default)]
    pub pinned_msg_ids: Vec<String>,
    #[serde(default)]
    pub label_ids: Vec<i32>,
    #[serde(default)]
    pub unread_marked: bool,
}

/// Companion metadata extensions for `Friend` (Official Account flag).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriendMeta {
    #[serde(default)]
    pub is_oa: bool,
}

/// Companion metadata extensions for `SearchResult` (byte/char match highlight ranges).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchMatchMeta {
    #[serde(default)]
    pub match_ranges: Vec<(usize, usize)>,
}

/// Companion metadata extensions for `LoginSession` (Cloud of My Own / Send2Me ID).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMeta {
    #[serde(default)]
    pub send2me_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    pub uid: String,
    pub display_name: String,
    pub zalo_name: String,
    pub phone: String,
    pub avatar_url: String,
    pub cover_url: String,
    pub status_text: String,
    pub gender: i32,
    pub dob: String,
    pub is_online: bool,
    pub last_seen_ms: i64,
}

impl Default for UserProfile {
    fn default() -> Self {
        Self {
            uid: String::new(),
            display_name: "Zalo User".into(),
            zalo_name: String::new(),
            phone: String::new(),
            avatar_url: String::new(),
            cover_url: String::new(),
            status_text: String::new(),
            gender: 0,
            dob: String::new(),
            is_online: true,
            last_seen_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Friend {
    pub user_id: String,
    pub display_name: String,
    pub alias: Option<String>,
    pub phone: String,
    pub avatar_url: String,
    pub status_text: String,
    pub is_online: bool,
    pub last_online_ms: i64,
    pub is_close_friend: bool,
    pub is_blocked: bool,
}

impl Friend {
    pub fn effective_name(&self) -> &str {
        self.alias
            .as_deref()
            .filter(|a| !a.is_empty())
            .unwrap_or(&self.display_name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriendRequest {
    pub user_id: String,
    pub display_name: String,
    pub avatar_url: String,
    pub message: String,
    pub created_ms: i64,
    pub is_incoming: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMember {
    pub user_id: String,
    pub display_name: String,
    pub avatar_url: String,
    pub is_admin: bool,
    pub is_creator: bool,
    pub is_online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub group_id: String,
    pub name: String,
    pub avatar_url: String,
    pub description: String,
    pub creator_id: String,
    pub member_count: usize,
    pub members: Vec<GroupMember>,
    pub invite_link: Option<String>,
    pub is_e2ee: bool,
    pub version: i64,
    #[serde(default)]
    pub visibility: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvLabel {
    pub id: i32,
    pub name: String,
    pub color_rgb: [u8; 3],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conversation {
    pub id: String,
    pub title: String,
    pub avatar_url: String,
    pub is_group: bool,
    pub is_cloud: bool,
    pub is_online: bool,
    pub pinned: bool,
    pub muted: bool,
    pub archived: bool,
    pub e2ee_enabled: bool,
    pub unread_count: u32,
    pub label_id: Option<i32>,
    pub last_message_preview: String,
    pub last_message_sender: String,
    pub last_message_time_ms: i64,
    pub pinned_msg_id: Option<String>,
    pub typing_users: Vec<String>,
    pub draft_text: String,
    pub auto_delete_ttl_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuoteRef {
    pub msg_id: String,
    pub cli_msg_id: String,
    pub from_uid: String,
    pub sender_name: String,
    pub preview: String,
    pub msg_type: i32,
    pub ts_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mention {
    pub uid: String,
    pub pos: usize,
    pub len: usize,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reaction {
    pub msg_id: String,
    pub user_id: String,
    pub icon: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoBundleMeta {
    pub group_layout_id: String,
    pub id_in_group: u32,
    pub total_item_in_group: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub id: String,
    pub name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub url: Option<String>,
    pub thumb_url: Option<String>,
    pub local_path: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_secs: Option<u32>,
    pub ocr_text: Option<String>,
    pub transfer_progress: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_layout_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_in_group: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_item_in_group: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollOption {
    pub id: String,
    pub text: String,
    pub voter_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Poll {
    pub id: String,
    pub conv_id: String,
    pub question: String,
    pub creator_id: String,
    pub creator_name: String,
    pub options: Vec<PollOption>,
    pub allow_multi_choice: bool,
    pub anonymous: bool,
    pub closed: bool,
    pub created_ms: i64,
    pub expire_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub msg_id: String,
    pub cli_msg_id: String,
    pub conv_id: String,
    pub from_uid: String,
    pub sender_name: String,
    pub msg_type: i32,
    pub content: String,
    pub timestamp_ms: i64,
    pub status: i32,
    pub is_outgoing: bool,
    pub is_recalled: bool,
    pub is_starred: bool,
    pub is_pinned: bool,
    pub e2ee_status: i32,
    pub quote: Option<QuoteRef>,
    pub mentions: Vec<Mention>,
    pub reactions: Vec<Reaction>,
    pub attachment: Option<Attachment>,
    pub poll: Option<Poll>,
    pub sticker_id: Option<String>,
    pub ttl_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TodoItem {
    pub id: String,
    pub title: String,
    pub description: String,
    pub creator_id: String,
    pub assignee_ids: Vec<String>,
    pub conv_id: Option<String>,
    pub due_ms: Option<i64>,
    pub done: bool,
    pub priority: u8,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickMessage {
    pub id: String,
    pub shortcut: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardTopic {
    pub id: String,
    pub conv_id: String,
    pub title: String,
    pub body: String,
    pub author_name: String,
    pub is_reminder: bool,
    pub reminder_ms: Option<i64>,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StickerItem {
    pub id: String,
    pub cate_id: i32,
    pub sticker_type: i32,
    pub label: String,
    pub emoji_fallback: String,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StickerCategory {
    pub id: i32,
    pub name: String,
    pub stickers: Vec<StickerItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallKind {
    Audio,
    Video,
    GroupAudio,
    GroupVideo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallState {
    Idle,
    OutgoingRinging,
    IncomingRinging,
    Connecting,
    Active,
    OnHold,
    Ended,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallSession {
    pub call_id: String,
    pub conv_id: String,
    pub peer_name: String,
    pub kind: CallKind,
    pub state: CallState,
    pub started_ms: i64,
    pub mic_muted: bool,
    pub cam_enabled: bool,
    pub screen_sharing: bool,
    pub speaker_volume: f32,
    pub participants: Vec<String>,
}

fn default_qr_retry() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QrSession {
    pub token_id: String,
    pub qr_png_base64: String,
    pub chk_wait_scan: String,
    pub chk_wait_cfirm: String,
    pub timeout_secs: u64,
    #[serde(default = "default_qr_retry")]
    pub qr_retry: u32,
    pub status_text: String,
    pub scanned_user_name: Option<String>,
    pub scanned_user_avatar: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginSession {
    pub uid: String,
    pub imei: String,
    /// Session auth cookie (`zpw_sek`) returned by QR confirm / password login.
    pub zpw_sek: String,
    /// Base64 AES-CBC encryption key (`zpw_enk`) returned by `getLoginInfo`.
    #[serde(default)]
    pub zpw_enk: String,
    pub dkey: Option<String>,
    pub domain: String,
    pub cookies: HashMap<String, String>,
    pub endpoints: ServiceEndpoints,
    pub is_demo: bool,
    pub profile: UserProfile,
}

fn default_socket_ping_interval_secs() -> u64 {
    60
}

fn default_keepalive_duration_secs() -> u64 {
    120
}

fn default_establish_timeout_ms() -> u64 {
    15_000
}

fn default_authen_timeout_ms() -> u64 {
    15_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub server_time: i64,
    pub encrypt_param_enabled: bool,
    pub enable_password_login: bool,
    pub enable_enterprise_email: bool,
    #[serde(default = "default_socket_ping_interval_secs")]
    pub socket_ping_interval_secs: u64,
    #[serde(default = "default_keepalive_duration_secs")]
    pub keepalive_duration_secs: u64,
    #[serde(default = "default_establish_timeout_ms")]
    pub establish_timeout_ms: u64,
    #[serde(default = "default_authen_timeout_ms")]
    pub authen_timeout_ms: u64,
    pub raw: serde_json::Value,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server_time: 0,
            encrypt_param_enabled: true,
            enable_password_login: true,
            enable_enterprise_email: true,
            socket_ping_interval_secs: default_socket_ping_interval_secs(),
            keepalive_duration_secs: default_keepalive_duration_secs(),
            establish_timeout_ms: default_establish_timeout_ms(),
            authen_timeout_ms: default_authen_timeout_ms(),
            raw: serde_json::Value::Null,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: AppTheme,
    pub language: Language,
    pub domain: String,
    pub font_scale: f32,
    pub notifications_enabled: bool,
    pub notification_sound: bool,
    pub notification_preview: bool,
    pub enter_to_send: bool,
    pub send_typing_indicator: bool,
    pub send_seen_receipts: bool,
    pub e2ee_default_new_chats: bool,
    pub auto_download_media_mb: u64,
    pub launch_on_startup: bool,
    pub close_to_tray: bool,
    pub hardware_acceleration: bool,
    pub proxy_url: String,
    pub download_dir: String,
    #[serde(default)]
    pub hidden_chat_pin_hash: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: AppTheme::Light,
            language: Language::Vietnamese,
            domain: "zalo.me".into(),
            font_scale: 1.0,
            notifications_enabled: true,
            notification_sound: true,
            notification_preview: true,
            enter_to_send: true,
            send_typing_indicator: true,
            send_seen_receipts: true,
            e2ee_default_new_chats: false,
            auto_download_media_mb: 10,
            launch_on_startup: false,
            close_to_tray: true,
            hardware_acceleration: true,
            proxy_url: String::new(),
            download_dir: String::new(),
            hidden_chat_pin_hash: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PerfMetrics {
    pub startup_ms: f64,
    pub rss_mb: f64,
    pub fps: f32,
    pub frame_ms: f32,
    pub db_query_us: f64,
    pub search_us: f64,
    pub ws_rtt_ms: f64,
    pub ws_connected: bool,
    pub db_tables_count: usize,
    pub cached_messages: usize,
    pub cached_conversations: usize,
    pub e2ee_sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub kind: SearchResultKind,
    pub id: String,
    pub conv_id: String,
    pub title: String,
    pub snippet: String,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchResultKind {
    Message,
    Conversation,
    Friend,
    Group,
    File,
    Link,
}

/// Typed realtime events emitted by `ZaloSocketEngine`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RealtimeEvent {
    Connected { endpoint: String },
    Authenticated { uid: String, cipher_key_present: bool },
    AuthenticatedQueues { q_cmds: Vec<serde_json::Value>, ctrl_q_cmds: Vec<serde_json::Value> },
    Pong { rtt_ms: f64 },
    Disconnected { reason: String },
    AuthExpired,
    IncomingMessage(Message),
    MessageStatusUpdate { conv_id: String, msg_id: String, status: i32 },
    MessageRecalled { conv_id: String, msg_id: String },
    ReactionUpdate { conv_id: String, reaction: Reaction },
    ReactionRemoved { conv_id: String, msg_id: String, user_id: String, icon: String },
    TypingIndicator { conv_id: String, user_id: String, is_typing: bool },
    FriendPresence { user_id: String, is_online: bool, last_seen_ms: i64 },
    CallSignal { call_id: String, from_uid: String, action: String, payload: serde_json::Value },
    ControlEvent { control_id: String, act_type: String, act: String, data: serde_json::Value },
    E2eeFrame { cmd: u16, sub_cmd: u8, data: serde_json::Value },
    CloudPush { data: serde_json::Value },
    HasMessages { queue_id: String, ids: Vec<String> },
    ClearUnreads { conv_id: String, is_group: bool },
    RawFrame { cmd: u16, sub_cmd: u8, data: serde_json::Value },
}
