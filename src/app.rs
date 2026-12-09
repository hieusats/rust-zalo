//! Full Zalo PC 26.11.12 native Linux Desktop App built on CPUI (CPU-rendered, ultra-low RAM,
//! zero GPU overhead, native Wayland/X11, native IBus/Fcitx5 Vietnamese IME, native XDG File Dialogs).
//!
//! Coordinates:
//! - Bounded LRU bitmap cache (max 128 images) + async remote CDN avatar/photo downloader
//! - `cpui::Waker`-driven WebSocket & async event bridge (zero wasteful tight polling)
//! - Single-instance IPC (`FOCUS` + `zalo://` deep links) & `ZaloFileLogger`
//! - Full VI/EN i18n across Login, Left Rail, Sidebar, Chat, Info Panel, Contacts, To-Do, Cloud, Tools, Modals
//! - Complete live Zalo HTTP API wiring (zero dead `ZaloApiClient` methods!)

use cpui::{
    App, AppControl, Appearance, Bitmap, Color, IconName, Key, Shortcut, Ui, Waker, Window,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use zalo_core::{BenchmarkReport, ZaloEngine};
use zalo_native::os_linux::SingleInstanceGuard;
use zalo_native::zaudio::DeviceInventory;
use zalo_native::zcall::{AudioBackendInfo, NativeModuleStatus};
use zalo_native::zlogger::{LogChannel, ZaloFileLogger};
use zalo_net::{QrScanResult, ZaloApiClient};
use zalo_protocol::constants::{forward_type, limits, msg_type};
use zalo_protocol::endpoints::ServiceDomain;
use zalo_protocol::models::*;

use crate::doodle::DoodleState;
use crate::modals::{
    FoundUserCandidate, HiddenPinMode, ModalAction, ModalAvatars, ModalsState, SyncUiStatus,
};
use crate::photo_viewer::{PhotoViewerAction, PhotoViewerState};
use crate::theme::{
    bi, color_from_rgb, compose_group_avatar_rgba, format_short_time,
    prepare_circular_avatar_rgba, status_dot, truncate_str, zalo_avatar_with_bitmap, ZaloColors,
};

const THUMB_CACHE_MAX: usize = 128;
const THUMB_MAX_EDGE: u32 = 640;
const THUMB_CACHE_MAX_BYTES: usize = 48 * 1024 * 1024;
pub(crate) const AVATAR_CACHE_MAX: usize = 4096;
const AVATAR_CACHE_MAX_BYTES: usize = 24 * 1024 * 1024;
const AVATAR_RENDER_SIDE: u32 = 96;
const AVATAR_DECODE_MAX_EDGE: u32 = 256;
const IMAGE_FETCH_CONCURRENCY: usize = 4;
const AVATAR_DISK_CONCURRENCY: usize = 4;
pub(crate) const CLOUD_MAX_MSG_ID: &str = "9223372036854775808";
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub(crate) enum DownloadOpenMode {
    None,
    System,
    PhotoViewer { title: String },
}

fn bitmap_byte_len(bmp: &Bitmap) -> usize {
    let (w, h) = bmp.size();
    (w as usize).saturating_mul(h as usize).saturating_mul(4)
}

struct LruBitmapEntry {
    bmp: Bitmap,
    rgba: Option<(Arc<[u8]>, u32, u32)>,
    bytes: usize,
    last_used: u64,
}

pub(crate) struct LruBitmapCache {
    cap: usize,
    max_bytes: usize,
    total_bytes: usize,
    tick: u64,
    map: HashMap<String, LruBitmapEntry>,
}

impl LruBitmapCache {
    pub(crate) fn with_byte_budget(cap: usize, max_bytes: usize) -> Self {
        Self {
            cap: cap.max(1),
            max_bytes,
            total_bytes: 0,
            tick: 0,
            map: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub(crate) fn get(&mut self, key: &str) -> Option<Bitmap> {
        let entry = self.map.get_mut(key)?;
        self.tick = self.tick.wrapping_add(1);
        entry.last_used = self.tick;
        Some(entry.bmp.clone())
    }

    pub(crate) fn get_rgba(&self, key: &str) -> Option<(&[u8], u32, u32)> {
        let entry = self.map.get(key)?;
        let (buf, w, h) = entry.rgba.as_ref()?;
        Some((buf.as_ref(), *w, *h))
    }

    fn insert_entry(
        &mut self,
        key: String,
        bmp: Bitmap,
        rgba: Option<(Arc<[u8]>, u32, u32)>,
    ) {
        let entry_bytes = bitmap_byte_len(&bmp)
            .max(rgba.as_ref().map_or(0, |(buf, _, _)| buf.len()));
        if let Some(old) = self.map.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
        }
        while !self.map.is_empty()
            && (self.map.len() >= self.cap
                || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes)
        {
            let Some(oldest_k) = self
                .map
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.map.remove(&oldest_k) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.map.insert(
            key,
            LruBitmapEntry {
                bmp,
                rgba,
                bytes: entry_bytes,
                last_used: self.tick,
            },
        );
    }

    pub(crate) fn insert(&mut self, key: String, bmp: Bitmap) {
        self.insert_entry(key, bmp, None);
    }

    pub(crate) fn insert_with_rgba(
        &mut self,
        key: String,
        bmp: Bitmap,
        rgba: Arc<[u8]>,
        w: u32,
        h: u32,
    ) {
        self.insert_entry(key, bmp, Some((rgba, w, h)));
    }

    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.total_bytes = 0;
        self.tick = 0;
    }
}

#[derive(Default)]
pub(crate) struct ConvUiCache {
    pub(crate) conv_id: String,
    pub(crate) data_rev: u64,
    pub(crate) pinned_msgs: Vec<Message>,
    pub(crate) mfl: zalo_storage::ConvMediaFilesLinks,
    pub(crate) polls: Vec<Poll>,
    pub(crate) query_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginTab {
    Qr,
    Password,
    Enterprise,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContactsSubTab {
    Friends,
    Groups,
    Requests,
    OfficialAccounts,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TodoFilter {
    All,
    Open,
    Done,
    AssignedToMe,
    CreatedByMe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InfoMediaTab {
    Media,
    Files,
    Links,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloudCategoryFilter {
    All,
    Photos,
    Files,
    Links,
    Notes,
}

pub(crate) enum AsyncEvent {
    ServerInfoLoaded(Result<ServerConfig, String>),
    QrLoaded(Result<QrSession, String>),
    QrRenewed(QrSession),
    QrScanned { name: String, avatar: String },
    QrStatus(String),
    QrExpired,
    QrRejected(String),
    QrConfirmed(Result<LoginSession, String>),
    ProfileMeLoaded(Value),
    LiveSyncLoaded {
        friends: Option<Value>,
        groups: Option<Value>,
        friends_ok: bool,
        groups_ok: bool,
    },
    GroupDetailsLoaded(Value),
    GroupMembersProfilesLoaded {
        group_id: String,
        raw: Value,
    },
    FriendRequestsLoaded(Value),
    SentFriendRequestsLoaded(Value),
    BlockedListLoaded(Value),
    PreloadLastMsgsLoaded(Value),
    CloudMgetLoaded(Value),
    GroupCloudMessagesLoaded {
        conv_id: String,
        raw: Value,
    },
    GroupCloudFetchFailed {
        conv_id: String,
    },
    CloudRecentLoaded(Value),
    SyncCompleted {
        summary: String,
        succeeded: usize,
        failed: usize,
        manual: bool,
    },
    PinnedConvsLoaded(Value),
    MutedConvsLoaded(Value),
    ArchivedConvsLoaded(Value),
    ConvLabelsLoaded(Value),
    TodosSynced(Value),
    QuickMessagesSynced(Value),
    CaptchaLoaded { token: String, png_b64: String },
    CaptchaFailed(String),
    PasswordLoginResult { msg: String, need_captcha: bool },
    ResetPasswordResult(Result<String, String>),
    BenchmarkFinished(BenchmarkReport),
    OcrFinished { path: String, text: Result<String, String> },
    PhotoViewerOcrFinished {
        path: PathBuf,
        result: Result<zalo_native::zocr::OcrResult, String>,
    },
    NativeToolsProbed {
        sys: zalo_native::os_linux::SystemSnapshot,
        has_ocr: bool,
        has_ffmpeg: bool,
        inventory: Vec<NativeModuleStatus>,
    },
    AvDevicesRefreshed {
        devices: DeviceInventory,
        backend: AudioBackendInfo,
    },
    AvatarLoaded {
        key: String,
        bitmap: Bitmap,
        rgba: Arc<[u8]>,
        w: u32,
        h: u32,
    },
    RemoteImageLoaded {
        key: String,
        bitmap: Bitmap,
    },
    SingleInstanceCommand(String),
    RemoteImageFailed(String),
    RemoteFileDownloaded {
        path: PathBuf,
        open_mode: DownloadOpenMode,
        conv_id: Option<String>,
        msg_id: Option<String>,
    },
    StickerCategoriesLoaded(Vec<StickerCategory>),
    StickerDetailLoaded {
        sticker_id: String,
        url: Option<String>,
    },
    RemoteFileDownloadFailed(String),
    ScreenshotCaptured {
        conv_id: String,
        path: Result<PathBuf, String>,
    },
    MessageSendConfirmed {
        conv_id: String,
        local_msg_id: String,
        server_msg_id: String,
    },
    MessageSendFailed {
        conv_id: String,
        msg_id: String,
        reason: String,
    },
    GifSearchLoaded {
        items: Vec<(String, String)>,
    },
    LinkParsed {
        msg_id: String,
        title: String,
        desc: String,
    },
    AiTranslateResult {
        msg_id: String,
        translated: Result<String, String>,
    },
    AiVoice2TextResult {
        msg_id: String,
        transcript: Result<String, String>,
    },
    UserSearchResult(Result<Option<FoundUserCandidate>, String>),
    GroupInviteLinkLoaded {
        group_id: String,
        link: String,
    },
    RealtimeEventReceived(RealtimeEvent),
    ToastNotice {
        text: String,
        is_err: bool,
    },
}

pub struct ZaloCpuiApp {
    pub engine: ZaloEngine,
    pub(crate) rt: tokio::runtime::Handle,
    pub(crate) async_tx: mpsc::UnboundedSender<AsyncEvent>,
    async_rx: mpsc::UnboundedReceiver<AsyncEvent>,
    sync_task: Option<tokio::task::JoinHandle<()>>,
    ws_relay_task: Option<tokio::task::JoinHandle<()>>,
    keepalive_task: Option<tokio::task::JoinHandle<()>>,
    pub(crate) waker_slot: Arc<Mutex<Option<Waker>>>,
    bootstrapped_net: bool,
    zoom_applied: bool,
    instance_guard: Option<SingleInstanceGuard>,
    pending_deep_link: Option<String>,
    file_logger: Option<Arc<ZaloFileLogger>>,
    minimize_requested: bool,
    focus_window_requested: bool,
    allow_close_now: bool,

    // Navigation & layout
    pub(crate) nav_tab: NavTab,
    pub(crate) conv_filter: ConversationFilter,
    pub(crate) contacts_sub: ContactsSubTab,
    pub(crate) contacts_search: String,
    pub(crate) todo_filter: TodoFilter,
    pub(crate) info_media_tab: InfoMediaTab,
    pub(crate) cloud_filter: CloudCategoryFilter,
    pub(crate) show_info_panel: bool,
    pub(crate) compact_mode: bool,

    pub(crate) login_tab: LoginTab,
    pub(crate) login_phone: String,
    pub(crate) login_password: String,
    pub(crate) login_country: String,
    pub(crate) login_email: String,
    pub(crate) enterprise_password: String,
    pub(crate) login_captcha_token: String,
    pub(crate) login_captcha_answer: String,
    pub(crate) captcha_bitmap: Option<Bitmap>,
    pub(crate) login_status: String,
    pub(crate) qr_bitmap: Option<Bitmap>,
    pub(crate) qr_loaded_at: Option<Instant>,
    pub(crate) qr_poll_generation: Arc<AtomicU64>,
    pub(crate) show_reset_pwd_panel: bool,
    pub(crate) reset_pwd_new: String,
    pub(crate) reset_pwd_token: String,

    pub(crate) playing_voice_id: Option<String>,

    pub(crate) composer_text: String,
    pub(crate) pending_mentions: Vec<Mention>,
    pub(crate) reply_quote: Option<QuoteRef>,
    pub(crate) search_query: String,
    pub(crate) focus_search_requested: bool,
    pub(crate) in_chat_search_open: bool,
    pub(crate) focus_in_chat_search: bool,
    pub(crate) in_chat_search: String,
    pub(crate) in_chat_hits: Vec<SearchResult>,
    pub(crate) in_chat_hit_idx: usize,
    pub(crate) highlighted_msg_id: Option<String>,
    pub(crate) jump_to_bottom_requested: bool,
    pub(crate) pinned_banner_expanded: bool,
    pub(crate) last_typing_sent: Option<(String, Instant)>,

    pub(crate) emoji_search: String,
    pub(crate) active_emoji_cat: usize,
    pub(crate) active_sticker_cat: usize,
    pub(crate) gif_query: String,
    pub(crate) gif_results: Vec<(String, String)>,
    pub(crate) poll_new_opt_inputs: HashMap<String, String>,
    pub(crate) ai_translations: HashMap<String, String>,
    pub(crate) ai_transcripts: HashMap<String, String>,
    pub(crate) link_previews: HashMap<String, (String, String)>,

    pub(crate) new_board_title: String,
    pub(crate) new_board_body: String,
    pub(crate) new_board_is_reminder: bool,
    pub(crate) new_board_due_hours: u64,
    pub(crate) group_rename_input: String,
    pub(crate) show_group_rename: bool,
    pub(crate) show_group_add_member: bool,

    pub(crate) new_qm_shortcut: String,
    pub(crate) new_qm_content: String,
    pub(crate) ocr_tool_path: String,
    pub(crate) ocr_tool_output: String,

    pub(crate) thumb_cache: LruBitmapCache,
    pub(crate) avatar_cache: LruBitmapCache,
    pub(crate) conv_ui_cache: ConvUiCache,
    pub(crate) friend_avatar_cache: (u64, HashMap<String, String>),
    pub(crate) image_fetch_sem: Arc<tokio::sync::Semaphore>,
    pub(crate) avatar_disk_sem: Arc<tokio::sync::Semaphore>,
    pub(crate) avatar_wake_pending: Arc<AtomicBool>,
    pub(crate) inflight_images: HashSet<String>,
    pub(crate) failed_images: HashMap<String, (Instant, u8)>,
    pub(crate) sticker_url_cache: HashMap<String, String>,
    pub(crate) inflight_stickers: HashSet<String>,
    pub(crate) fetched_cloud_convs: HashSet<String>,
    pub(crate) send_error_reasons: HashMap<String, String>,
    pub(crate) sidebar_stub_limit: usize,
    pub(crate) last_conv_filter: ConversationFilter,
    pub(crate) contacts_display_limit: usize,
    pub(crate) last_contacts_sub: ContactsSubTab,
    pub(crate) last_contacts_search: String,
    pub(crate) sync_in_progress: bool,
    pub(crate) last_sync_time_ms: Option<i64>,
    pub(crate) last_sync_summary: String,

    // Modals & viewers
    pub(crate) doodle: DoodleState,
    pub(crate) photo_viewer: PhotoViewerState,
    pub(crate) modals: ModalsState,

    // Telemetry & cached native capabilities (never spawn subprocesses on UI thread)
    pub(crate) sys_snapshot: zalo_native::os_linux::SystemSnapshot,
    pub(crate) has_ocr: bool,
    pub(crate) has_ffmpeg: bool,
    pub(crate) native_inventory: Vec<NativeModuleStatus>,
    last_frame_instant: Instant,
    last_housekeeping: Instant,
    last_rss_sample: Option<Instant>,
    smoothed_fps: f32,
    auto_exit_ms: Option<u64>,
    launch_instant: Instant,
}

impl ZaloCpuiApp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mut engine: ZaloEngine,
        rt: tokio::runtime::Handle,
        compact_mode: bool,
        initial_tab: NavTab,
        auto_exit_ms: Option<u64>,
        instance_guard: Option<SingleInstanceGuard>,
        deep_link: Option<String>,
        file_logger: Option<Arc<ZaloFileLogger>>,
    ) -> Self {
        apply_initial_tab_selection(&mut engine, initial_tab);
        let (async_tx, async_rx) = mpsc::unbounded_channel();
        let initial_draft = engine
            .active_conversation()
            .map(|c| c.draft_text.clone())
            .unwrap_or_default();
        Self {
            engine,
            rt,
            async_tx,
            async_rx,
            sync_task: None,
            ws_relay_task: None,
            keepalive_task: None,
            waker_slot: Arc::new(Mutex::new(None)),
            bootstrapped_net: false,
            zoom_applied: false,
            instance_guard,
            pending_deep_link: deep_link,
            file_logger,
            minimize_requested: false,
            focus_window_requested: false,
            allow_close_now: false,
            nav_tab: initial_tab,
            conv_filter: ConversationFilter::All,
            contacts_sub: ContactsSubTab::Friends,
            contacts_search: String::new(),
            todo_filter: TodoFilter::All,
            info_media_tab: InfoMediaTab::Media,
            cloud_filter: CloudCategoryFilter::All,
            show_info_panel: !compact_mode,
            compact_mode,
            login_tab: LoginTab::Qr,
            login_phone: String::new(),
            login_password: String::new(),
            login_country: "VN".into(),
            login_email: String::new(),
            enterprise_password: String::new(),
            login_captcha_token: String::new(),
            login_captcha_answer: String::new(),
            captcha_bitmap: None,
            login_status: "Đang kết nối máy chủ Zalo...".into(),
            qr_bitmap: None,
            qr_loaded_at: None,
            qr_poll_generation: Arc::new(AtomicU64::new(0)),
            show_reset_pwd_panel: false,
            reset_pwd_new: String::new(),
            reset_pwd_token: String::new(),
            playing_voice_id: None,
            composer_text: initial_draft,
            pending_mentions: Vec::new(),
            reply_quote: None,
            search_query: String::new(),
            focus_search_requested: false,
            in_chat_search_open: false,
            focus_in_chat_search: false,
            in_chat_search: String::new(),
            in_chat_hits: Vec::new(),
            in_chat_hit_idx: 0,
            highlighted_msg_id: None,
            jump_to_bottom_requested: false,
            pinned_banner_expanded: false,
            last_typing_sent: None,
            emoji_search: String::new(),
            active_emoji_cat: 0,
            active_sticker_cat: 0,
            gif_query: String::new(),
            gif_results: vec![
                ("🎉 Chúc mừng / Congrats".into(), "https://media.giphy.com/media/g9582DNuQppxC/giphy.gif".into()),
                ("👍 Tuyệt vời / Awesome".into(), "https://media.giphy.com/media/111ebonMs90YLu/giphy.gif".into()),
                ("😂 Cười xỉu / Laugh".into(), "https://media.giphy.com/media/10JhviFuU2gWD6/giphy.gif".into()),
                ("🚀 Tăng tốc / Rocket".into(), "https://media.giphy.com/media/tXLpxypfSXvUc/giphy.gif".into()),
                ("☕ Cà phê / Coffee".into(), "https://media.giphy.com/media/3oriO04qxVReM5rJEA/giphy.gif".into()),
                ("❤️ Yêu thương / Love".into(), "https://media.giphy.com/media/l4pTdcifPZLpDjL1e/giphy.gif".into()),
            ],
            poll_new_opt_inputs: HashMap::new(),
            ai_translations: HashMap::new(),
            ai_transcripts: HashMap::new(),
            link_previews: HashMap::new(),
            new_board_title: String::new(),
            new_board_body: String::new(),
            new_board_is_reminder: false,
            new_board_due_hours: 1,
            group_rename_input: String::new(),
            show_group_rename: false,
            show_group_add_member: false,
            new_qm_shortcut: String::new(),
            new_qm_content: String::new(),
            ocr_tool_path: String::new(),
            ocr_tool_output: String::new(),
            thumb_cache: LruBitmapCache::with_byte_budget(THUMB_CACHE_MAX, THUMB_CACHE_MAX_BYTES),
            avatar_cache: LruBitmapCache::with_byte_budget(AVATAR_CACHE_MAX, AVATAR_CACHE_MAX_BYTES),
            conv_ui_cache: ConvUiCache::default(),
            friend_avatar_cache: (0, HashMap::new()),
            image_fetch_sem: Arc::new(tokio::sync::Semaphore::new(IMAGE_FETCH_CONCURRENCY)),
            avatar_disk_sem: Arc::new(tokio::sync::Semaphore::new(AVATAR_DISK_CONCURRENCY)),
            avatar_wake_pending: Arc::new(AtomicBool::new(false)),
            inflight_images: HashSet::new(),
            failed_images: HashMap::new(),
            sticker_url_cache: HashMap::new(),
            inflight_stickers: HashSet::new(),
            fetched_cloud_convs: HashSet::new(),
            send_error_reasons: HashMap::new(),
            sidebar_stub_limit: 40,
            last_conv_filter: ConversationFilter::All,
            contacts_display_limit: 60,
            last_contacts_sub: ContactsSubTab::Friends,
            last_contacts_search: String::new(),
            sync_in_progress: false,
            last_sync_time_ms: None,
            last_sync_summary: String::new(),
            doodle: DoodleState::default(),
            photo_viewer: PhotoViewerState::default(),
            modals: ModalsState::new(),
            sys_snapshot: zalo_native::os_linux::get_system_snapshot(),
            has_ocr: false,
            has_ffmpeg: false,
            native_inventory: Vec::new(),
            last_frame_instant: Instant::now(),
            last_housekeeping: Instant::now(),
            last_rss_sample: None,
            smoothed_fps: 60.0,
            auto_exit_ms,
            launch_instant: Instant::now(),
        }
    }

    pub(crate) fn set_conv_filter(&mut self, filter: ConversationFilter) {
        if self.conv_filter != filter {
            self.conv_filter = filter;
            self.last_conv_filter = filter;
            self.sidebar_stub_limit = 40;
        }
    }

    pub(crate) fn group_visibility_for(&self, conv_id: &str) -> i32 {
        self.engine
            .groups
            .iter()
            .find(|g| g.group_id == conv_id)
            .map(|g| g.visibility)
            .unwrap_or(0)
    }

    pub(crate) fn cached_conv_ui(&mut self, conv_id: &str) -> &ConvUiCache {
        let rev = self.engine.storage.data_rev();
        if self.conv_ui_cache.conv_id != conv_id || self.conv_ui_cache.data_rev != rev {
            self.conv_ui_cache.conv_id.clear();
            self.conv_ui_cache.conv_id.push_str(conv_id);
            self.conv_ui_cache.data_rev = rev;
            self.conv_ui_cache.pinned_msgs = self.engine.list_pinned_messages(conv_id);
            self.conv_ui_cache.mfl = self
                .engine
                .storage
                .list_conv_media_files_links(conv_id, 40)
                .unwrap_or_default();
            self.conv_ui_cache.polls = self
                .engine
                .storage
                .list_polls_for_conv(conv_id)
                .unwrap_or_default();
            self.conv_ui_cache.query_count = self.conv_ui_cache.query_count.saturating_add(1);
        }
        &self.conv_ui_cache
    }

    pub(crate) fn cached_friend_avatar_urls(&mut self) -> &HashMap<String, String> {
        let rev = self.engine.storage.data_rev();
        if self.friend_avatar_cache.0 != rev {
            let mut map = HashMap::with_capacity(self.engine.friends.len());
            for f in &self.engine.friends {
                if !f.avatar_url.is_empty() {
                    map.insert(f.user_id.clone(), f.avatar_url.clone());
                }
            }
            self.friend_avatar_cache = (rev, map);
        }
        &self.friend_avatar_cache.1
    }

    pub(crate) fn build_group_composite_avatar(&mut self, group_id: &str) -> Option<Bitmap> {
        let _ = self.cached_friend_avatar_urls();
        let group = self.engine.groups.iter().find(|g| g.group_id == group_id)?;
        if !group.avatar_url.trim().is_empty() {
            return None;
        }
        let mut member_urls: Vec<String> = Vec::new();
        for m in &group.members {
            let candidate = if !m.avatar_url.trim().is_empty() {
                Some(m.avatar_url.as_str())
            } else {
                self.friend_avatar_cache
                    .1
                    .get(&m.user_id)
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
            };
            if let Some(raw_url) = candidate {
                if let Some(norm) = normalize_remote_media_url(raw_url) {
                    if !member_urls.contains(&norm) {
                        member_urls.push(norm);
                        if member_urls.len() == 4 {
                            break;
                        }
                    }
                }
            }
        }
        if member_urls.is_empty() {
            return None;
        }
        let mut ready_urls: Vec<String> = Vec::new();
        for url in &member_urls {
            let _ = self.get_or_fetch_remote_avatar(url);
            if self.avatar_cache.get_rgba(url).is_some() {
                ready_urls.push(url.clone());
            }
        }
        if ready_urls.is_empty() {
            return None;
        }
        let comp_key = format!("__group_composite__:{group_id}:{}", ready_urls.join("|"));
        if let Some(bmp) = self.avatar_cache.get(&comp_key) {
            return Some(bmp);
        }
        let tiles: Vec<(&[u8], u32, u32)> = ready_urls
            .iter()
            .filter_map(|u| self.avatar_cache.get_rgba(u))
            .collect();
        let (rgba, w, h) = compose_group_avatar_rgba(&tiles, AVATAR_RENDER_SIDE)?;
        let bmp = Bitmap::from_rgba(w, h, rgba)?;
        self.avatar_cache.insert(comp_key, bmp.clone());
        Some(bmp)
    }

    pub(crate) fn resolve_conv_avatar(
        &mut self,
        conv_id: &str,
        avatar_url: &str,
        is_group: bool,
        is_cloud: bool,
    ) -> Option<Bitmap> {
        if is_cloud {
            return None;
        }
        if !avatar_url.trim().is_empty() {
            self.get_or_fetch_remote_avatar(avatar_url)
        } else if is_group {
            self.build_group_composite_avatar(conv_id)
        } else {
            None
        }
    }

    pub(crate) fn is_live_session(&self) -> bool {
        self.engine
            .session
            .as_ref()
            .is_some_and(|s| !s.is_demo)
    }

    pub(crate) fn waker(&self) -> Option<Waker> {
        self.waker_slot.lock().ok().and_then(|g| g.clone())
    }

    pub(crate) fn log_info(&self, ch: LogChannel, msg: &str) {
        if let Some(ref fl) = self.file_logger {
            let _ = fl.info(ch, msg);
        }
    }

    /// Switch active conversation cleanly: saves draft for previous conv, restores draft for new conv,
    /// clears transient in-chat search/mentions, and dispatches `api.send_seen_v2` in live mode!
    pub(crate) fn switch_conversation(&mut self, conv_id: &str) {
        if let Some(prev_id) = self.engine.active_conv_id.clone() {
            if prev_id != conv_id {
                let _ = self
                    .engine
                    .set_conversation_draft(&prev_id, &self.composer_text);
            }
        }

        let prev_unread = self
            .engine
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .map(|c| (c.unread_count, c.is_group, c.is_cloud))
            .unwrap_or((0, false, false));

        if self.engine.select_conversation(conv_id).is_ok() {
            self.composer_text = self
                .engine
                .active_conversation()
                .map(|c| c.draft_text.clone())
                .unwrap_or_default();
            self.pending_mentions.clear();
            self.reply_quote = None;
            self.in_chat_search_open = false;
            self.in_chat_search.clear();
            self.in_chat_hits.clear();
            self.in_chat_hit_idx = 0;
            self.highlighted_msg_id = None;
            self.show_group_rename = false;
            self.show_group_add_member = false;
            self.jump_to_bottom_requested = true;

            let target_id = self
                .engine
                .active_conv_id
                .clone()
                .unwrap_or_else(|| conv_id.to_string());
            let (is_group, is_cloud) = self
                .engine
                .conversations
                .iter()
                .find(|c| c.id == target_id)
                .map(|c| (c.is_group, c.is_cloud))
                .unwrap_or((prev_unread.1, prev_unread.2));

            if self.is_live_session()
                && (is_group || is_cloud)
                && self.engine.active_messages().is_empty()
                && !self.fetched_cloud_convs.contains(&target_id)
            {
                if let Ok(api_cid) = self.resolve_live_target_conv_id(&target_id) {
                    self.fetched_cloud_convs.insert(target_id.clone());
                    let api = self.engine.api.clone();
                    let tx = self.async_tx.clone();
                    let waker = self.waker();
                    let local_cid = target_id.clone();
                    self.rt.spawn(async move {
                        match check_api_response_ok(
                            api.get_cloud_recent(&api_cid, CLOUD_MAX_MSG_ID, 30).await,
                        ) {
                            Ok(raw) => {
                                let _ = tx.send(AsyncEvent::GroupCloudMessagesLoaded {
                                    conv_id: local_cid,
                                    raw,
                                });
                            }
                            Err(e) => {
                                warn!("lazy get_cloud_recent({api_cid}) failed: {e}");
                                let _ = tx.send(AsyncEvent::GroupCloudFetchFailed {
                                    conv_id: local_cid,
                                });
                            }
                        }
                        if let Some(w) = waker {
                            w.wake();
                        }
                    });
                }
            }

            if self.is_live_session()
                && self.engine.settings.send_seen_receipts
                && prev_unread.0 > 0
            {
                if let Some(last_msg) = self.engine.active_messages().last().cloned() {
                    let api = self.engine.api.clone();
                    let my_uid = self
                        .engine
                        .session
                        .as_ref()
                        .map(|s| s.uid.clone())
                        .unwrap_or_default();
                    if let Some(msg_infos) =
                        build_seen_v2_payload(&target_id, is_group, is_cloud, &my_uid, &last_msg)
                    {
                        self.rt.spawn(async move {
                            let _ = api.send_seen_v2(is_group, msg_infos).await;
                        });
                    }
                }
            }
        }
    }

    /// Parse and route `zalo://` deep link URIs (`zalo://conversation?phone=...`, `zalo://chat/<id>`, `zalo://group/<id>`).
    pub(crate) fn handle_deep_link(&mut self, uri: &str) {
        let trimmed = uri.trim();
        if trimmed.is_empty() || trimmed == "FOCUS" {
            self.focus_window_requested = true;
            return;
        }
        self.log_info(LogChannel::UI, &format!("Routing deep link: {trimmed}"));
        self.focus_window_requested = true;

        if !self.engine.is_logged_in() {
            self.pending_deep_link = Some(trimmed.to_string());
            return;
        }

        let rest = trimmed
            .strip_prefix("zalo://")
            .unwrap_or(trimmed)
            .trim_start_matches('/');

        let mut target_phone: Option<String> = None;
        let mut target_id: Option<String> = None;
        if let Some((_, query)) = rest.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let key = k.to_ascii_lowercase();
                    if key == "phone" || key == "p" {
                        target_phone = Some(v.to_string());
                    } else if key == "uid" || key == "id" || key == "conv" || key == "group" {
                        target_id = Some(v.to_string());
                    }
                }
            }
        } else if let Some(id_part) = rest
            .strip_prefix("conversation/")
            .or_else(|| rest.strip_prefix("chat/"))
            .or_else(|| rest.strip_prefix("group/"))
        {
            target_id = Some(id_part.to_string());
        }

        if let Some(phone) = target_phone {
            let norm = zalo_storage::normalize_phone(&phone);
            if let Some(friend_id) = self
                .engine
                .friends
                .iter()
                .find(|f| {
                    !f.phone.is_empty()
                        && (zalo_storage::normalize_phone(&f.phone) == norm
                            || f.phone.contains(&phone))
                })
                .map(|f| f.user_id.clone())
            {
                self.nav_tab = NavTab::Chats;
                self.switch_conversation(&friend_id);
                return;
            }
            self.modals.add_friend_query = phone;
            self.nav_tab = NavTab::Contacts;
            return;
        }

        if let Some(tid) = target_id {
            if self.engine.conversations.iter().any(|c| c.id == tid) {
                self.nav_tab = NavTab::Chats;
                self.switch_conversation(&tid);
                return;
            }
            let gid = format!("{}{tid}", limits::GROUPID_PREFIX);
            if self.engine.conversations.iter().any(|c| c.id == gid) {
                self.nav_tab = NavTab::Chats;
                self.switch_conversation(&gid);
            }
        }
    }

    /// Synchronous native tool + 16-module inventory probe used ONLY by `--render-offscreen`
    /// so zero-display PNG renders display real host module telemetry immediately without blocking GUI startup.
    pub fn probe_native_sync(&mut self) {
        self.sys_snapshot = zalo_native::os_linux::get_system_snapshot();
        self.has_ocr = zalo_native::zocr::is_tesseract_available();
        self.has_ffmpeg = zalo_native::mp4thumb::has_ffmpeg();
        self.native_inventory = zalo_native::zcall::native_module_inventory();
    }

    fn bootstrap_network_once(&mut self, waker: Waker) {
        if self.bootstrapped_net {
            return;
        }
        self.bootstrapped_net = true;
        if let Ok(mut g) = self.waker_slot.lock() {
            *g = Some(waker.clone());
        }

        if let Some(ref guard) = self.instance_guard {
            let tx_ipc = self.async_tx.clone();
            let w_ipc = waker.clone();
            if let Err(e) = guard.start_listener(move |cmd| {
                let _ = tx_ipc.send(AsyncEvent::SingleInstanceCommand(cmd));
                w_ipc.wake();
            }) {
                warn!("failed to start event-driven single-instance IPC listener: {e}");
            }
        }

        let tx_probe = self.async_tx.clone();
        let w_probe = waker.clone();
        self.rt.spawn_blocking(move || {
            let sys = zalo_native::os_linux::get_system_snapshot();
            let has_ocr = zalo_native::zocr::is_tesseract_available();
            let has_ffmpeg = zalo_native::mp4thumb::has_ffmpeg();
            let inventory = zalo_native::zcall::native_module_inventory();
            let _ = tx_probe.send(AsyncEvent::NativeToolsProbed {
                sys,
                has_ocr,
                has_ffmpeg,
                inventory,
            });
            w_probe.wake();
        });

        // Non-blocking getServerInfo handshake against live wpa.zalo.me
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        let w = waker.clone();
        self.rt.spawn(async move {
            let res = api.get_server_info().await.map_err(|e| e.to_string());
            let _ = tx.send(AsyncEvent::ServerInfoLoaded(res));
            w.wake();
        });

        if !self.engine.is_logged_in() {
            self.request_live_qr(waker);
        } else if self.is_live_session() {
            self.start_live_session_sync(waker);
        }

        if let Some(dl) = self.pending_deep_link.take() {
            self.handle_deep_link(&dl);
        }
    }

    fn abort_live_tasks(&mut self) {
        if let Some(h) = self.ws_relay_task.take() {
            h.abort();
        }
        if let Some(h) = self.sync_task.take() {
            h.abort();
        }
        if let Some(h) = self.keepalive_task.take() {
            h.abort();
        }
        self.sync_in_progress = false;
    }

    fn restart_realtime_socket(&mut self, waker: Waker) {
        if let Some(h) = self.ws_relay_task.take() {
            h.abort();
        }
        self.engine.start_realtime_socket(&self.rt);
        if let Some(mut ws_rx) = self.engine.ws_rx.take() {
            let tx_ws = self.async_tx.clone();
            let w_ws = waker;
            self.ws_relay_task = Some(self.rt.spawn(async move {
                while let Some(ev) = ws_rx.recv().await {
                    if tx_ws.send(AsyncEvent::RealtimeEventReceived(ev)).is_err() {
                        break;
                    }
                    w_ws.wake();
                }
            }));
        }
    }

    fn restart_keepalive_task(&mut self) {
        if let Some(h) = self.keepalive_task.take() {
            h.abort();
        }
        if !self.is_live_session() || self.engine.auth_expired {
            return;
        }
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        let waker_slot = self.waker_slot.clone();
        let interval_secs = self
            .engine
            .server_config
            .keepalive_duration_secs
            .clamp(30, 600);
        self.keepalive_task = Some(self.rt.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match api.keep_alive().await {
                    Ok(resp) if ZaloApiClient::is_kickout_response(&resp) => {
                        warn!("HTTP keepalive returned kickout error_code=600 — expiring session");
                        let _ = tx.send(AsyncEvent::RealtimeEventReceived(
                            RealtimeEvent::AuthExpired,
                        ));
                        if let Ok(guard) = waker_slot.lock() {
                            if let Some(w) = guard.as_ref() {
                                w.wake();
                            }
                        }
                        break;
                    }
                    Ok(_) => {
                        debug!(interval_secs, "HTTP keepalive succeeded");
                    }
                    Err(e) => {
                        debug!(interval_secs, error = %e, "HTTP keepalive failed");
                    }
                }
            }
        }));
    }

    pub(crate) fn start_live_session_sync(&mut self, waker: Waker) {
        self.abort_live_tasks();
        self.restart_realtime_socket(waker.clone());
        self.restart_keepalive_task();
        self.trigger_live_message_sync(waker, false);
    }

    pub(crate) fn trigger_live_message_sync(&mut self, waker: Waker, manual: bool) -> bool {
        if !self.is_live_session() || self.sync_in_progress {
            return false;
        }
        self.sync_in_progress = true;

        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        let lang = self.engine.settings.language;
        let cloud_id = self.engine.cloud_conversation_id();

        let local_groups: HashMap<String, LocalGroupHydration> = self
            .engine
            .groups
            .iter()
            .map(|g| {
                let raw_gid = g
                    .group_id
                    .trim_start_matches(limits::GROUPID_PREFIX)
                    .to_string();
                (raw_gid, LocalGroupHydration::from_group(g))
            })
            .collect();

        let mut cached_member_uids: HashSet<String> = self
            .engine
            .friends
            .iter()
            .filter(|f| {
                let dn = f.display_name.trim();
                !dn.is_empty() && dn != f.user_id && !f.avatar_url.trim().is_empty()
            })
            .map(|f| f.user_id.clone())
            .collect();
        if let Some(sess) = &self.engine.session {
            if !sess.profile.display_name.trim().is_empty() {
                cached_member_uids.insert(sess.uid.clone());
            }
        }

        let known_raw_group_ids: Vec<String> = local_groups.keys().cloned().collect();
        let db_latest = self
            .engine
            .storage
            .latest_msg_ids_by_conversation()
            .unwrap_or_default();
        let thread_id_local_msg_id = build_preload_thread_msg_ids(
            &self.engine.conversations,
            &db_latest,
            &self.engine.messages_by_conv,
        );

        self.sync_task = Some(self.rt.spawn(async move {
            let mut succeeded = 0usize;
            let mut failed = 0usize;

            let (srv_res, me_res, friends_res, groups_res) = tokio::join!(
                api.get_server_info(),
                api.get_me(),
                api.get_friends_list(),
                api.get_group_list_v4(),
            );

            match srv_res {
                Ok(cfg) => {
                    succeeded += 1;
                    let _ = tx.send(AsyncEvent::ServerInfoLoaded(Ok(cfg)));
                    waker.wake();
                }
                Err(e) => {
                    failed += 1;
                    warn!("get_server_info failed during sync: {e}");
                }
            }

            match check_api_response_ok(me_res) {
                Ok(me) => {
                    succeeded += 1;
                    let _ = tx.send(AsyncEvent::ProfileMeLoaded(me));
                    waker.wake();
                }
                Err(e) => {
                    failed += 1;
                    warn!("get_me failed during sync: {e}");
                }
            }

            let (friends, friends_ok) = match check_api_response_ok(friends_res) {
                Ok(v) => {
                    succeeded += 1;
                    (Some(v), true)
                }
                Err(e) => {
                    failed += 1;
                    warn!("get_friends_list failed during sync: {e}");
                    (None, false)
                }
            };
            let (groups, groups_ok) = match check_api_response_ok(groups_res) {
                Ok(v) => {
                    succeeded += 1;
                    (Some(v), true)
                }
                Err(e) => {
                    failed += 1;
                    warn!("get_group_list_v4 failed during sync: {e}");
                    (None, false)
                }
            };

            let mut server_grid_ver_map: HashMap<String, i64> = HashMap::new();
            if let Some(ref g) = groups {
                if let Some(obj) = g
                    .get("data")
                    .and_then(|d| d.get("gridVerMap"))
                    .and_then(|m| m.as_object())
                {
                    for (k, v) in obj {
                        let ver = v
                            .as_i64()
                            .or_else(|| v.as_u64().map(|n| n as i64))
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                            .unwrap_or(0);
                        server_grid_ver_map.insert(k.clone(), ver);
                    }
                }
            }

            let _ = tx.send(AsyncEvent::LiveSyncLoaded {
                friends,
                groups,
                friends_ok,
                groups_ok,
            });
            waker.wake();

            let stale_batches =
                build_stale_group_ver_batches(&server_grid_ver_map, &local_groups, 50);

            let mut all_raw_group_ids: Vec<String> = server_grid_ver_map
                .keys()
                .chain(known_raw_group_ids.iter())
                .cloned()
                .collect();
            all_raw_group_ids.sort();
            all_raw_group_ids.dedup();

            let group_hydration_fut = async {
                let mut merged_grid_info = serde_json::Map::new();
                let mut hydrated_batches = 0usize;
                let mut ok_n = 0usize;
                let mut fail_n = 0usize;

                for batch in stale_batches {
                    match check_api_response_ok(api.get_group_info(&batch).await) {
                        Ok(details) => {
                            hydrated_batches += 1;
                            ok_n += 1;
                            if let Some(map) = details
                                .get("data")
                                .and_then(|d| d.get("gridInfoMap"))
                                .or_else(|| details.get("gridInfoMap"))
                                .and_then(|m| m.as_object())
                            {
                                for (k, v) in map {
                                    merged_grid_info.insert(k.clone(), v.clone());
                                }
                            }
                            let _ = tx.send(AsyncEvent::GroupDetailsLoaded(details));
                            waker.wake();
                        }
                        Err(e) => {
                            fail_n += 1;
                            warn!("get_group_info batch ({} groups) failed: {e}", batch.len());
                        }
                    }
                }

                if !merged_grid_info.is_empty() {
                    let merged_val = json!({ "data": { "gridInfoMap": merged_grid_info } });
                    let mut seen_tokens: HashSet<String> = HashSet::new();
                    let mut mem_ver_tokens: Vec<String> = Vec::new();
                    let mut uid_to_groups: HashMap<String, Vec<String>> = HashMap::new();
                    collect_group_mem_ver_tokens(
                        &merged_val,
                        &cached_member_uids,
                        900,
                        &mut seen_tokens,
                        &mut mem_ver_tokens,
                        &mut uid_to_groups,
                    );
                    for chunk in mem_ver_tokens.chunks(300) {
                        match check_api_response_ok(api.get_group_members_profiles(chunk).await) {
                            Ok(raw) => {
                                ok_n += 1;
                                for (group_id, filtered) in
                                    split_profiles_by_group(&raw, &uid_to_groups)
                                {
                                    let _ = tx.send(AsyncEvent::GroupMembersProfilesLoaded {
                                        group_id,
                                        raw: filtered,
                                    });
                                }
                                waker.wake();
                            }
                            Err(e) => {
                                fail_n += 1;
                                warn!(
                                    "get_group_members_profiles ({} tokens) failed: {e}",
                                    chunk.len()
                                );
                            }
                        }
                    }
                }
                (hydrated_batches, ok_n, fail_n)
            };

            let preload_fut = async {
                match check_api_response_ok(
                    api.get_last_messages_for_preview(&thread_id_local_msg_id)
                        .await,
                ) {
                    Ok(v) => {
                        let _ = tx.send(AsyncEvent::PreloadLastMsgsLoaded(v));
                        waker.wake();
                        (1usize, 0usize)
                    }
                    Err(e) => {
                        warn!("get_last_messages_for_preview failed: {e}");
                        (0usize, 1usize)
                    }
                }
            };

            let mget_fut = async {
                let mut ok_n = 0usize;
                let mut fail_n = 0usize;
                for chunk in all_raw_group_ids.chunks(50) {
                    match check_api_response_ok(api.get_cloud_mget(chunk).await) {
                        Ok(v) => {
                            ok_n += 1;
                            let _ = tx.send(AsyncEvent::CloudMgetLoaded(v));
                            waker.wake();
                        }
                        Err(e) => {
                            fail_n += 1;
                            warn!("get_cloud_mget chunk ({} groups) failed: {e}", chunk.len());
                        }
                    }
                }
                (ok_n, fail_n)
            };

            let cloud_fut = async {
                if cloud_id == "cloud_of_me" {
                    (0usize, 0usize)
                } else {
                    match check_api_response_ok(
                        api.get_cloud_recent(&cloud_id, CLOUD_MAX_MSG_ID, 50).await,
                    ) {
                        Ok(v) => {
                            let _ = tx.send(AsyncEvent::CloudRecentLoaded(v));
                            waker.wake();
                            (1usize, 0usize)
                        }
                        Err(e) => {
                            warn!("get_cloud_recent({cloud_id}) failed: {e}");
                            (0usize, 1usize)
                        }
                    }
                }
            };

            let (
                (hydrated_batches, grp_ok, grp_fail),
                (preload_ok, preload_fail),
                (mget_ok, mget_fail),
                (cloud_ok, cloud_fail),
                reqs_in,
                reqs_out,
                blocked,
                pins,
                mutes,
                arch,
                lbls,
                todos,
                qms,
                sticker_cats_raw,
            ) = tokio::join!(
                group_hydration_fut,
                preload_fut,
                mget_fut,
                cloud_fut,
                api.get_friend_requests(false),
                api.get_friend_requests(true),
                api.get_blocked_list(1, 200),
                api.get_pinned_convs(),
                api.get_muted_convs(),
                api.get_archived_convs(),
                api.get_conv_labels(),
                api.list_personal_todos("", 0, 50, json!({ "role": "all" })),
                api.list_quick_messages(0, lang),
                api.get_sticker_categories(),
            );

            succeeded += grp_ok + preload_ok + mget_ok + cloud_ok;
            failed += grp_fail + preload_fail + mget_fail + cloud_fail;

            let mut tally = |res: anyhow::Result<Value>, event: fn(Value) -> AsyncEvent| {
                match check_api_response_ok(res) {
                    Ok(v) => {
                        succeeded += 1;
                        let _ = tx.send(event(v));
                    }
                    Err(_) => {
                        failed += 1;
                    }
                }
            };
            tally(reqs_in, AsyncEvent::FriendRequestsLoaded);
            tally(reqs_out, AsyncEvent::SentFriendRequestsLoaded);
            tally(blocked, AsyncEvent::BlockedListLoaded);
            tally(pins, AsyncEvent::PinnedConvsLoaded);
            tally(mutes, AsyncEvent::MutedConvsLoaded);
            tally(arch, AsyncEvent::ArchivedConvsLoaded);
            tally(lbls, AsyncEvent::ConvLabelsLoaded);
            tally(todos, AsyncEvent::TodosSynced);
            tally(qms, AsyncEvent::QuickMessagesSynced);

            if let Ok(v) = check_api_response_ok(sticker_cats_raw) {
                succeeded += 1;
                let mut parsed = parse_sticker_categories_response(&v);
                for cat in parsed.iter_mut().take(4) {
                    if cat.stickers.is_empty() && cat.id > 0 {
                        if let Ok(detail) = api
                            .call_encrypted_get(
                                ServiceDomain::Sticker,
                                "/api/message/sticker/category/detail",
                                &json!({ "cid": cat.id }),
                            )
                            .await
                        {
                            cat.stickers = parse_sticker_items_from_value(&detail, cat.id);
                        }
                    }
                }
                parsed.retain(|c| !c.stickers.is_empty());
                if !parsed.is_empty() {
                    let _ = tx.send(AsyncEvent::StickerCategoriesLoaded(parsed));
                }
            } else {
                failed += 1;
            }

            let summary = if succeeded == 0 && failed > 0 {
                format!(
                    "{} ({failed} {})",
                    bi(lang, "Đồng bộ thất bại", "Sync failed"),
                    bi(lang, "lỗi", "errors")
                )
            } else if failed > 0 {
                format!(
                    "{} • {succeeded} {}, {failed} {}",
                    bi(lang, "Đồng bộ một phần", "Partial sync"),
                    bi(lang, "thành công", "ok"),
                    bi(lang, "lỗi", "failed")
                )
            } else {
                format!(
                    "{} • {} {} ({} {})",
                    bi(lang, "Đồng bộ hoàn tất", "Sync complete"),
                    all_raw_group_ids.len(),
                    bi(lang, "nhóm", "groups"),
                    hydrated_batches,
                    bi(lang, "lô cập nhật", "batches")
                )
            };
            let _ = tx.send(AsyncEvent::SyncCompleted {
                summary,
                succeeded,
                failed,
                manual,
            });
            waker.wake();
        }));
        true
    }

    pub(crate) fn request_message_sync_action(&mut self, ui: &mut Ui<'_>) {
        let lang = self.engine.settings.language;
        if self.is_live_session() {
            if self.sync_in_progress {
                ui.toast(bi(
                    lang,
                    "Đang đồng bộ tin nhắn...",
                    "Message sync already in progress...",
                ));
                return;
            }
            let w = ui.waker();
            self.trigger_mobile_sync_wakeup();
            if self.trigger_live_message_sync(w, true) {
                ui.toast(bi(lang, "Đang đồng bộ tin nhắn...", "Syncing messages..."));
            }
        } else {
            self.sync_in_progress = false;
            self.last_sync_time_ms = Some(chrono::Utc::now().timestamp_millis());
            self.last_sync_summary = bi(
                lang,
                "Dữ liệu Demo cục bộ đã sẵn sàng",
                "Local Demo workspace up to date",
            )
            .to_string();
            ui.toast(bi(
                lang,
                "Đã làm mới trạng thái đồng bộ (Demo)",
                "Sync status refreshed (Demo)",
            ))
            .success();
        }
    }

    pub(crate) fn trigger_mobile_sync_wakeup(&self) -> bool {
        if !self.is_live_session() || !self.engine.perf.ws_connected {
            return false;
        }
        let Some(ref handle) = self.engine.socket_handle else {
            return false;
        };
        if let Err(e) = handle.request_mobile_sync() {
            warn!("request_mobile_sync WS send failed: {e}");
            return false;
        }
        true
    }

    pub(crate) fn request_live_qr(&mut self, waker: Waker) {
        let my_gen = self.qr_poll_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let gen_counter = self.qr_poll_generation.clone();
        self.qr_bitmap = None;
        self.qr_loaded_at = None;
        self.engine.qr_session = None;
        let lang = self.engine.settings.language;
        self.login_status = bi(
            lang,
            "Đang tải mã QR live từ wpa.zalo.me...",
            "Loading live QR code from wpa.zalo.me...",
        )
        .into();
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();

        self.rt.spawn(async move {
            let is_cancelled = || gen_counter.load(Ordering::SeqCst) != my_gen;

            let mut active_qr = match api.request_qr(lang).await {
                Ok(qr) => {
                    if is_cancelled() {
                        return;
                    }
                    info!(
                        "Loaded live Zalo QR (timeout={}s, retry={})",
                        qr.timeout_secs, qr.qr_retry
                    );
                    let _ = tx.send(AsyncEvent::QrLoaded(Ok(qr.clone())));
                    waker.wake();
                    qr
                }
                Err(e) => {
                    warn!("request_qr failed: {e}");
                    if !is_cancelled() {
                        let _ = tx.send(AsyncEvent::QrLoaded(Err(e.to_string())));
                        waker.wake();
                    }
                    return;
                }
            };

            let (scanned_name, scanned_avatar) = loop {
                if is_cancelled() {
                    return;
                }
                match api.wait_for_qr_scan(&active_qr, lang, &is_cancelled).await {
                    Ok(QrScanResult::Scanned {
                        display_name,
                        avatar,
                        ..
                    }) => {
                        if is_cancelled() {
                            return;
                        }
                        let _ = tx.send(AsyncEvent::QrScanned {
                            name: display_name.clone(),
                            avatar: avatar.clone(),
                        });
                        waker.wake();
                        break (display_name, avatar);
                    }
                    Ok(QrScanResult::RenewQr(next_qr)) => {
                        if is_cancelled() {
                            return;
                        }
                        active_qr = next_qr.clone();
                        let _ = tx.send(AsyncEvent::QrRenewed(next_qr));
                        waker.wake();
                        continue;
                    }
                    Ok(QrScanResult::Rejected(msg)) => {
                        if !is_cancelled() {
                            let _ = tx.send(AsyncEvent::QrRejected(msg));
                            waker.wake();
                        }
                        return;
                    }
                    Ok(QrScanResult::Expired) => {
                        if !is_cancelled() {
                            let _ = tx.send(AsyncEvent::QrExpired);
                            waker.wake();
                        }
                        return;
                    }
                    Ok(QrScanResult::Cancelled) => return,
                    Err(e) => {
                        warn!("wait_for_qr_scan failed: {e}");
                        if !is_cancelled() {
                            let _ = tx.send(AsyncEvent::QrConfirmed(Err(e.to_string())));
                            waker.wake();
                        }
                        return;
                    }
                }
            };

            match api.wait_for_qr_confirm(&active_qr, &is_cancelled).await {
                Ok(mut confirm) => {
                    if is_cancelled() {
                        return;
                    }
                    if confirm.display_name.as_deref().unwrap_or("").is_empty() {
                        confirm.display_name = Some(scanned_name);
                    }
                    if confirm.avatar.as_deref().unwrap_or("").is_empty() {
                        confirm.avatar = Some(scanned_avatar);
                    }
                    let _ = tx.send(AsyncEvent::QrStatus(
                        bi(
                            lang,
                            "Đã xác nhận trên điện thoại! Đang thiết lập phiên Zalo...",
                            "Confirmed on phone! Establishing Zalo session...",
                        )
                        .into(),
                    ));
                    waker.wake();

                    let login = api
                        .get_login_info(lang, Some(&confirm))
                        .await
                        .map_err(|e| {
                            warn!("get_login_info after QR confirm failed: {e}");
                            e.to_string()
                        });
                    if !is_cancelled() {
                        let _ = tx.send(AsyncEvent::QrConfirmed(login));
                        waker.wake();
                    }
                }
                Err(e) => {
                    if !is_cancelled() {
                        warn!("wait_for_qr_confirm failed: {e}");
                        let _ = tx.send(AsyncEvent::QrConfirmed(Err(e.to_string())));
                        waker.wake();
                    }
                }
            }
        });
    }

    pub(crate) fn request_captcha_async(&mut self, waker: Waker) {
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        self.rt.spawn(async move {
            match api.get_captcha().await {
                Ok(v) => {
                    let token = v["data"]["token"].as_str().unwrap_or_default().to_string();
                    let img = v["data"]["image"].as_str().unwrap_or_default().to_string();
                    if !img.is_empty() {
                        let _ = tx.send(AsyncEvent::CaptchaLoaded {
                            token,
                            png_b64: img,
                        });
                    } else {
                        let msg = v["error_message"]
                            .as_str()
                            .unwrap_or("Captcha image missing in server response")
                            .to_string();
                        let _ = tx.send(AsyncEvent::CaptchaFailed(msg));
                    }
                }
                Err(e) => {
                    let _ = tx.send(AsyncEvent::CaptchaFailed(e.to_string()));
                }
            }
            waker.wake();
        });
    }

    pub(crate) fn perform_logout(&mut self, ui: &mut Ui<'_>) {
        self.abort_live_tasks();
        let detached = if self.is_live_session() {
            self.engine.api.prepare_detached_logout()
        } else {
            None
        };
        let _ = self.engine.logout();
        if let Some(req) = detached {
            let api = self.engine.api.clone();
            self.rt.spawn(async move {
                let _ = api.send_detached_logout(req).await;
            });
        }
        self.thumb_cache.clear();
        self.avatar_cache.clear();
        self.inflight_images.clear();
        self.failed_images.clear();
        self.sticker_url_cache.clear();
        self.inflight_stickers.clear();
        self.fetched_cloud_convs.clear();
        self.send_error_reasons.clear();
        self.avatar_wake_pending.store(false, Ordering::Release);
        self.sidebar_stub_limit = 40;
        self.last_conv_filter = ConversationFilter::All;
        self.contacts_display_limit = 60;
        self.sync_in_progress = false;
        self.last_sync_time_ms = None;
        self.last_sync_summary.clear();
        self.qr_bitmap = None;
        self.qr_loaded_at = None;
        self.composer_text.clear();
        self.pending_mentions.clear();
        self.reply_quote = None;
        self.search_query.clear();
        self.in_chat_search.clear();
        self.in_chat_search_open = false;
        self.highlighted_msg_id = None;
        self.ai_translations.clear();
        self.ai_transcripts.clear();
        let w = ui.waker();
        self.request_live_qr(w);
    }

    pub(crate) fn get_or_load_thumb(&mut self, path: &str) -> Option<Bitmap> {
        if path.is_empty() {
            return None;
        }
        if let Some(bmp) = self.thumb_cache.get(path) {
            return Some(bmp);
        }
        if normalize_remote_media_url(path).is_some() {
            return self.get_or_fetch_remote_image(path);
        }
        if self.inflight_images.contains(path)
            || should_skip_failed_image(&self.failed_images, path, Instant::now())
        {
            return None;
        }
        let key = path.to_string();
        self.inflight_images.insert(key.clone());
        let tx = self.async_tx.clone();
        let waker = self.waker();
        let wake_pending = self.avatar_wake_pending.clone();
        let sem = self.image_fetch_sem.clone();
        self.rt.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let path_for_io = key.clone();
            let dec_res = tokio::task::spawn_blocking(move || {
                let bytes = std::fs::read(&path_for_io)?;
                let dec = zalo_native::zimage::decode_bytes_rgba_bounded(&bytes, THUMB_MAX_EDGE)?;
                Bitmap::from_rgba(dec.width, dec.height, dec.rgba)
                    .ok_or_else(|| anyhow::anyhow!("invalid decoded thumbnail dimensions"))
            })
            .await;
            match dec_res {
                Ok(Ok(bitmap)) => {
                    let _ = tx.send(AsyncEvent::RemoteImageLoaded { key, bitmap });
                }
                Ok(Err(e)) => {
                    warn!("local thumbnail decode failed for {key}: {e}");
                    let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                }
                Err(e) => {
                    warn!("local thumbnail decode task failed for {key}: {e}");
                    let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                }
            }
            wake_coalesced(&wake_pending, &waker);
        });
        None
    }

    pub(crate) fn get_or_fetch_remote_avatar(&mut self, url: &str) -> Option<Bitmap> {
        let key = normalize_remote_media_url(url)?;
        if let Some(bmp) = self.avatar_cache.get(&key) {
            return Some(bmp);
        }
        if self.inflight_images.contains(&key)
            || should_skip_failed_image(&self.failed_images, &key, Instant::now())
        {
            return None;
        }
        self.inflight_images.insert(key.clone());
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        let waker = self.waker();
        let wake_pending = self.avatar_wake_pending.clone();
        let sem = self.image_fetch_sem.clone();
        let disk_sem = self.avatar_disk_sem.clone();
        let disk_path = avatar_disk_cache_path(&self.engine.data_dir, &key);
        self.rt.spawn(async move {
            {
                let _disk_permit = disk_sem.acquire_owned().await;
                if let Ok(cached_bytes) = tokio::fs::read(&disk_path).await {
                    if !cached_bytes.is_empty() {
                        let dec_res = tokio::task::spawn_blocking(move || {
                            let dec = zalo_native::zimage::decode_bytes_rgba_bounded(
                                &cached_bytes,
                                AVATAR_DECODE_MAX_EDGE,
                            )?;
                            let (rgba, w, h) = prepare_circular_avatar_rgba(
                                &dec.rgba,
                                dec.width,
                                dec.height,
                                AVATAR_RENDER_SIDE,
                            )
                            .ok_or_else(|| anyhow::anyhow!("invalid circular avatar dimensions"))?;
                            let arc: Arc<[u8]> = rgba.into();
                            let bitmap = Bitmap::from_rgba(w, h, Arc::clone(&arc))
                                .ok_or_else(|| anyhow::anyhow!("invalid circular avatar bitmap"))?;
                            Ok::<_, anyhow::Error>((bitmap, arc, w, h))
                        })
                        .await;
                        if let Ok(Ok((bitmap, rgba, w, h))) = dec_res {
                            let _ = tx.send(AsyncEvent::AvatarLoaded {
                                key,
                                bitmap,
                                rgba,
                                w,
                                h,
                            });
                            wake_coalesced(&wake_pending, &waker);
                            return;
                        }
                    }
                }
            }

            let _permit = sem.acquire_owned().await;
            match api.download_bytes(&key).await {
                Ok(bytes) => {
                    let dec_res = tokio::task::spawn_blocking(move || {
                        let res = zalo_native::zimage::decode_bytes_rgba_bounded(
                            &bytes,
                            AVATAR_DECODE_MAX_EDGE,
                        )
                        .and_then(|dec| {
                            let (rgba, w, h) = prepare_circular_avatar_rgba(
                                &dec.rgba,
                                dec.width,
                                dec.height,
                                AVATAR_RENDER_SIDE,
                            )
                            .ok_or_else(|| anyhow::anyhow!("invalid circular avatar dimensions"))?;
                            let arc: Arc<[u8]> = rgba.into();
                            let bitmap = Bitmap::from_rgba(w, h, Arc::clone(&arc))
                                .ok_or_else(|| anyhow::anyhow!("invalid circular avatar bitmap"))?;
                            Ok((bitmap, arc, w, h))
                        });
                        (bytes, res)
                    })
                    .await;
                    match dec_res {
                        Ok((raw_bytes, Ok((bitmap, rgba, w, h)))) => {
                            let _ = write_file_atomic(&disk_path, &raw_bytes).await;
                            let _ = tx.send(AsyncEvent::AvatarLoaded {
                                key,
                                bitmap,
                                rgba,
                                w,
                                h,
                            });
                        }
                        Ok((_, Err(e))) => {
                            warn!("remote avatar decode failed for {key}: {e}");
                            let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                        }
                        Err(e) => {
                            warn!("remote avatar decode task failed for {key}: {e}");
                            let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                        }
                    }
                }
                Err(e) => {
                    warn!("remote avatar fetch failed for {key}: {e}");
                    let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                }
            }
            wake_coalesced(&wake_pending, &waker);
        });
        None
    }

    pub(crate) fn get_or_fetch_remote_image(&mut self, url: &str) -> Option<Bitmap> {
        let key = normalize_remote_media_url(url)?;
        if let Some(bmp) = self.thumb_cache.get(&key) {
            return Some(bmp);
        }
        if self.inflight_images.contains(&key)
            || should_skip_failed_image(&self.failed_images, &key, Instant::now())
        {
            return None;
        }
        self.inflight_images.insert(key.clone());
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        let waker = self.waker();
        let wake_pending = self.avatar_wake_pending.clone();
        let sem = self.image_fetch_sem.clone();
        self.rt.spawn(async move {
            let _permit = sem.acquire_owned().await;
            match api.download_bytes(&key).await {
                Ok(bytes) => {
                    let dec_res = tokio::task::spawn_blocking(move || {
                        let dec =
                            zalo_native::zimage::decode_bytes_rgba_bounded(&bytes, THUMB_MAX_EDGE)?;
                        Bitmap::from_rgba(dec.width, dec.height, dec.rgba)
                            .ok_or_else(|| anyhow::anyhow!("invalid decoded image dimensions"))
                    })
                    .await;
                    match dec_res {
                        Ok(Ok(bitmap)) => {
                            let _ = tx.send(AsyncEvent::RemoteImageLoaded { key, bitmap });
                        }
                        Ok(Err(e)) => {
                            warn!("remote image decode failed for {key}: {e}");
                            let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                        }
                        Err(e) => {
                            warn!("remote image decode task failed for {key}: {e}");
                            let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                        }
                    }
                }
                Err(e) => {
                    warn!("remote image fetch failed for {key}: {e}");
                    let _ = tx.send(AsyncEvent::RemoteImageFailed(key));
                }
            }
            wake_coalesced(&wake_pending, &waker);
        });
        None
    }

    pub(crate) fn download_remote_attachment(
        &mut self,
        url: String,
        file_name: String,
        open_mode: DownloadOpenMode,
        conv_id: Option<String>,
        msg_id: Option<String>,
        ui: &mut Ui<'_>,
    ) {
        let dl_dir = if self.engine.settings.download_dir.is_empty() {
            self.engine.data_dir.join("downloads")
        } else {
            PathBuf::from(&self.engine.settings.download_dir)
        };
        let safe_name: String = file_name
            .chars()
            .map(|c| if c == '/' || c == '\\' || c == '\0' { '_' } else { c })
            .collect();
        let unique_name = if safe_name.is_empty() {
            format!("zalo_file_{}", chrono::Utc::now().timestamp_millis())
        } else if matches!(open_mode, DownloadOpenMode::PhotoViewer { .. }) {
            if let Some(ref mid) = msg_id.as_deref().filter(|s| !s.is_empty()) {
                if safe_name.contains(mid) {
                    safe_name
                } else {
                    format!("{mid}_{safe_name}")
                }
            } else {
                safe_name
            }
        } else {
            safe_name
        };
        let dest = dl_dir.join(unique_name);
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        let w = ui.waker();
        self.rt.spawn(async move {
            match api.download_bytes(&url).await {
                Ok(bytes) => {
                    if let Some(parent) = dest.parent() {
                        let _ = tokio::fs::create_dir_all(parent).await;
                    }
                    match tokio::fs::write(&dest, bytes).await {
                        Ok(()) => {
                            let _ = tx.send(AsyncEvent::RemoteFileDownloaded {
                                path: dest,
                                open_mode,
                                conv_id,
                                msg_id,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(AsyncEvent::RemoteFileDownloadFailed(e.to_string()));
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(AsyncEvent::RemoteFileDownloadFailed(e.to_string()));
                }
            }
            w.wake();
        });
    }

    /// Send composer text:
    /// - Calls `engine.prepare_text_message(...)` (enforces 2500 chars, expands shortcuts & emojis, encrypts E2EE)
    /// - Preserves any `pending_mentions` onto the persisted message
    /// - In live mode:
    ///   * E2EE 1:1 -> `api.send_e2ee_message_1_1` (NEVER plaintext `send_text`!)
    ///   * E2EE group -> `api.send_e2ee_message_group`
    ///   * Quote reply -> `api.send_quote`
    ///   * Group mentions -> `api.send_mention`
    ///   * Plain text -> `api.send_text_with_ttl` / `api.send_text`
    /// - Tracks server `msgId` reconciliation OR marks `STATUS_FAIL` on network error!
    pub(crate) fn trigger_send_composer(&mut self, ui: &mut Ui<'_>) {
        let Some(cid) = self.engine.active_conv_id.clone() else {
            return;
        };
        let text = self.composer_text.trim().to_string();
        if text.is_empty() {
            return;
        }
        let quote = self.reply_quote.clone();
        let prepared = match self.engine.prepare_text_message(&cid, &text, quote.clone()) {
            Ok(p) => p,
            Err(e) => {
                self.engine.status_banner = Some(e.to_string());
                ui.toast(e.to_string()).danger();
                return;
            }
        };

        self.reply_quote = None;
        self.composer_text.clear();
        self.jump_to_bottom_requested = true;
        let _ = self.engine.set_conversation_draft(&cid, "");

        let mentions = std::mem::take(&mut self.pending_mentions);
        let mut sent_msg = prepared.message.clone();
        if !mentions.is_empty() {
            sent_msg.mentions = mentions.clone();
            let _ = self.engine.storage.upsert_message(&sent_msg);
            if let Some(list) = self.engine.messages_by_conv.get_mut(&cid) {
                if let Some(slot) = list.iter_mut().find(|m| m.msg_id == sent_msg.msg_id) {
                    slot.mentions = mentions.clone();
                }
            }
        }

        if self.is_live_session() && sent_msg.msg_type == msg_type::LINK_CLIENT {
            if let Some(url) = sent_msg.attachment.as_ref().and_then(|a| a.url.clone()) {
                let api = self.engine.api.clone();
                let tx = self.async_tx.clone();
                let w = ui.waker();
                let mid = sent_msg.msg_id.clone();
                self.rt.spawn(async move {
                    if let Ok(v) = api.parse_link(&url).await {
                        let title = v["data"]["title"].as_str().unwrap_or_default().to_string();
                        let desc = v["data"]["desc"].as_str().unwrap_or_default().to_string();
                        if !title.is_empty() || !desc.is_empty() {
                            let _ = tx.send(AsyncEvent::LinkParsed {
                                msg_id: mid,
                                title,
                                desc,
                            });
                            w.wake();
                        }
                    }
                });
            }
        }

        self.dispatch_live_message_send(
            &cid,
            &sent_msg,
            prepared.e2ee_wire_b64,
            prepared.per_device_wire,
            prepared.is_group_e2ee,
            ui.waker(),
        );
    }

    pub(crate) fn resolve_live_target_conv_id(&self, cid: &str) -> Result<String, String> {
        if cid != "cloud_of_me" {
            return Ok(cid.to_string());
        }
        self.engine
            .session_meta
            .send2me_id
            .clone()
            .filter(|s| !s.trim().is_empty() && s != "cloud_of_me")
            .or_else(|| {
                self.engine
                    .api
                    .send2me_id()
                    .filter(|s| !s.trim().is_empty() && s != "cloud_of_me")
            })
            .ok_or_else(|| {
                "Cloud of Me send2me_id unavailable; sync or sign in again".to_string()
            })
    }

    pub(crate) fn dispatch_live_message_send(
        &self,
        cid: &str,
        msg: &Message,
        e2ee_wire_b64: Option<String>,
        per_device_wire: Vec<(u32, String)>,
        is_group_e2ee: bool,
        waker: Waker,
    ) {
        if !self.is_live_session() {
            return;
        }
        let local_conv_id = cid.to_string();
        let local_msg_id = msg.msg_id.clone();
        let target_conv_id = match self.resolve_live_target_conv_id(cid) {
            Ok(id) => id,
            Err(reason) => {
                warn!("Live send blocked for {local_conv_id} ({local_msg_id}): {reason}");
                let _ = self.async_tx.send(AsyncEvent::MessageSendFailed {
                    conv_id: local_conv_id,
                    msg_id: local_msg_id,
                    reason,
                });
                waker.wake();
                return;
            }
        };
        let api = self.engine.api.clone();
        let tx = self.async_tx.clone();
        let is_group = self
            .engine
            .conversations
            .iter()
            .find(|c| c.id == cid)
            .map(|c| c.is_group)
            .unwrap_or(false);
        let visibility = if is_group {
            self.group_visibility_for(cid)
        } else {
            0
        };
        let content = msg.content.clone();
        let client_id = msg
            .cli_msg_id
            .parse::<i64>()
            .unwrap_or(msg.timestamp_ms);
        let ttl = msg.ttl_secs;
        let quote = msg.quote.clone();
        let mentions = msg.mentions.clone();
        let link_parts = if msg.msg_type == msg_type::LINK_CLIENT {
            msg.attachment.as_ref().and_then(|att| {
                att.url
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .map(|href| {
                        let (parsed_title, parsed_desc) = self
                            .link_previews
                            .get(&msg.msg_id)
                            .cloned()
                            .unwrap_or_default();
                        let title = if !parsed_title.is_empty() {
                            parsed_title
                        } else {
                            att.name.clone()
                        };
                        let thumb = att.thumb_url.clone().unwrap_or_default();
                        (href.to_string(), title, parsed_desc, thumb)
                    })
            })
        } else {
            None
        };

        self.rt.spawn(async move {
            let res: anyhow::Result<Value> = if let Some(wire_b64) = e2ee_wire_b64 {
                if is_group_e2ee {
                    api.send_e2ee_message_group_with_visibility(
                        &target_conv_id,
                        &wire_b64,
                        client_id,
                        visibility,
                    )
                    .await
                } else {
                    let entries: Vec<Value> = per_device_wire
                        .iter()
                        .map(|(dev_id, w)| {
                            json!({
                                "deviceId": dev_id,
                                "message": w,
                            })
                        })
                        .collect();
                    api.send_e2ee_message_1_1(&target_conv_id, &entries, client_id)
                        .await
                }
            } else if let Some(ref q) = quote {
                api.send_quote_with_visibility(
                    &target_conv_id,
                    is_group,
                    &content,
                    q,
                    client_id,
                    visibility,
                )
                .await
            } else if is_group && !mentions.is_empty() {
                let m_arr: Vec<Value> = mentions
                    .iter()
                    .map(|m| {
                        json!({
                            "uid": m.uid,
                            "pos": m.pos,
                            "len": m.len,
                            "type": if m.uid == "-1" { 1 } else { 0 },
                        })
                    })
                    .collect();
                api.send_mention_with_visibility(
                    &target_conv_id,
                    &content,
                    json!(m_arr),
                    client_id,
                    visibility,
                )
                .await
            } else if let Some((href, title, desc, thumb)) = link_parts {
                api.send_link_with_visibility(
                    &target_conv_id,
                    is_group,
                    &content,
                    &href,
                    &title,
                    &desc,
                    &thumb,
                    client_id,
                    visibility,
                )
                .await
            } else {
                api.send_text_with_options(
                    &target_conv_id,
                    is_group,
                    &content,
                    client_id,
                    ttl.saturating_mul(1000),
                    visibility,
                )
                .await
            };

            emit_live_send_result(&tx, local_conv_id, local_msg_id, res);
            waker.wake();
        });
    }

    pub(crate) fn retry_failed_message(&mut self, conv_id: &str, msg_id: &str, ui: &mut Ui<'_>) {
        let Some(msg) = self
            .engine
            .messages_by_conv
            .get(conv_id)
            .and_then(|l| l.iter().find(|m| m.msg_id == msg_id).cloned())
        else {
            return;
        };
        self.send_error_reasons.remove(msg_id);
        if let Some(list) = self.engine.messages_by_conv.get_mut(conv_id) {
            if let Some(m) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                m.status = msg_type::STATUS_SENT;
                let _ = self.engine.storage.upsert_message(m);
            }
        }
        if !self.is_live_session() {
            return;
        }

        let waker = ui.waker();
        match classify_retry_kind(&msg) {
            RetrySendKind::Text => {
                let wire = if msg.e2ee_status == msg_type::E2EE {
                    self.engine
                        .encrypt_outgoing_for_wire(conv_id, &msg.content)
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let (wire_b64, per_dev, is_grp) = match wire {
                    Some(w) => (Some(w.wire_b64), w.per_device_wire, w.is_group_e2ee),
                    None => (None, vec![], false),
                };
                self.dispatch_live_message_send(conv_id, &msg, wire_b64, per_dev, is_grp, waker);
            }
            kind => {
                let local_cid = conv_id.to_string();
                let local_msg_id = msg.msg_id.clone();
                let target_cid = match self.resolve_live_target_conv_id(conv_id) {
                    Ok(id) => id,
                    Err(reason) => {
                        warn!("Retry blocked for {local_cid} ({local_msg_id}): {reason}");
                        let _ = self.async_tx.send(AsyncEvent::MessageSendFailed {
                            conv_id: local_cid,
                            msg_id: local_msg_id,
                            reason,
                        });
                        waker.wake();
                        return;
                    }
                };
                let is_group = self
                    .engine
                    .conversations
                    .iter()
                    .find(|c| c.id == conv_id)
                    .is_some_and(|c| c.is_group);
                let visibility = if is_group {
                    self.group_visibility_for(conv_id)
                } else {
                    0
                };
                let client_id = msg
                    .cli_msg_id
                    .parse::<i64>()
                    .unwrap_or(msg.timestamp_ms);
                let api = self.engine.api.clone();
                let tx = self.async_tx.clone();

                match kind {
                    RetrySendKind::Photo => {
                        let Some(lp) = msg.attachment.as_ref().and_then(|a| a.local_path.clone()) else {
                            let _ = tx.send(AsyncEvent::MessageSendFailed {
                                conv_id: local_cid,
                                msg_id: local_msg_id,
                                reason: "Missing local photo path for retry".into(),
                            });
                            waker.wake();
                            return;
                        };
                        let img_dims = msg.attachment.as_ref().and_then(|a| a.width.zip(a.height));
                        let photo_bundle = msg.attachment.as_ref().and_then(|a| {
                            let gid = a.group_layout_id.as_ref().filter(|s| !s.is_empty())?;
                            let total = a.total_item_in_group.filter(|&t| t > 1)?;
                            Some(PhotoBundleMeta {
                                group_layout_id: gid.clone(),
                                id_in_group: a.id_in_group.unwrap_or(0),
                                total_item_in_group: total,
                            })
                        });
                        let fpath = PathBuf::from(lp);
                        self.rt.spawn(async move {
                            let res = match tokio::fs::read(&fpath).await {
                                Ok(bytes) => {
                                    let fname = fpath
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("photo.png")
                                        .to_string();
                                    let (img_w, img_h) = img_dims.unwrap_or_else(|| {
                                        image::image_dimensions(&fpath).unwrap_or((0, 0))
                                    });
                                    api.send_photo_multipart_with_bundle(
                                        &target_cid,
                                        is_group,
                                        &fname,
                                        bytes,
                                        img_w,
                                        img_h,
                                        "",
                                        client_id,
                                        photo_bundle.as_ref(),
                                    )
                                    .await
                                }
                                Err(e) => Err(anyhow::anyhow!(e)),
                            };
                            emit_live_send_result(&tx, local_cid, local_msg_id, res);
                            waker.wake();
                        });
                    }
                    RetrySendKind::File => {
                        let Some(lp) = msg.attachment.as_ref().and_then(|a| a.local_path.clone()) else {
                            let _ = tx.send(AsyncEvent::MessageSendFailed {
                                conv_id: local_cid,
                                msg_id: local_msg_id,
                                reason: "Missing local file path for retry".into(),
                            });
                            waker.wake();
                            return;
                        };
                        let fpath = PathBuf::from(lp);
                        self.rt.spawn(async move {
                            let res = api
                                .send_file_multipart(&target_cid, is_group, &fpath, client_id)
                                .await;
                            emit_live_send_result(&tx, local_cid, local_msg_id, res);
                            waker.wake();
                        });
                    }
                    RetrySendKind::Voice => {
                        let Some(lp) = msg.attachment.as_ref().and_then(|a| a.local_path.clone()) else {
                            let _ = tx.send(AsyncEvent::MessageSendFailed {
                                conv_id: local_cid,
                                msg_id: local_msg_id,
                                reason: "Missing local voice path for retry".into(),
                            });
                            waker.wake();
                            return;
                        };
                        let fname = Path::new(&lp)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("voice.wav")
                            .to_string();
                        self.rt.spawn(async move {
                            let res = match tokio::fs::read(&lp).await {
                                Ok(bytes) => {
                                    api.send_voice_multipart(
                                        &target_cid, is_group, &fname, bytes, client_id,
                                    )
                                    .await
                                }
                                Err(e) => Err(anyhow::anyhow!(e)),
                            };
                            emit_live_send_result(&tx, local_cid, local_msg_id, res);
                            waker.wake();
                        });
                    }
                    RetrySendKind::Gif => {
                        let url = msg
                            .attachment
                            .as_ref()
                            .and_then(|a| a.url.clone().or_else(|| a.thumb_url.clone()));
                        let thumb = msg
                            .attachment
                            .as_ref()
                            .and_then(|a| a.thumb_url.clone().or_else(|| a.url.clone()));
                        let Some(href) = url else {
                            let _ = tx.send(AsyncEvent::MessageSendFailed {
                                conv_id: local_cid,
                                msg_id: local_msg_id,
                                reason: "Missing GIF URL for retry".into(),
                            });
                            waker.wake();
                            return;
                        };
                        let thumb_url = thumb.unwrap_or_else(|| href.clone());
                        let w = msg.attachment.as_ref().and_then(|a| a.width).unwrap_or(320);
                        let h = msg.attachment.as_ref().and_then(|a| a.height).unwrap_or(240);
                        let title = msg.content.clone();
                        self.rt.spawn(async move {
                            let res = api
                                .send_gif_with_visibility(
                                    &target_cid,
                                    is_group,
                                    &href,
                                    &thumb_url,
                                    w,
                                    h,
                                    &title,
                                    client_id,
                                    visibility,
                                )
                                .await;
                            emit_live_send_result(&tx, local_cid, local_msg_id, res);
                            waker.wake();
                        });
                    }
                    RetrySendKind::Sticker => {
                        let Some(sid_str) = msg.sticker_id.as_deref() else {
                            let _ = tx.send(AsyncEvent::MessageSendFailed {
                                conv_id: local_cid,
                                msg_id: local_msg_id,
                                reason: "Missing sticker ID for retry".into(),
                            });
                            waker.wake();
                            return;
                        };
                        let Ok(sid) = sid_str.parse::<i32>() else {
                            let _ = tx.send(AsyncEvent::MessageSendFailed {
                                conv_id: local_cid,
                                msg_id: local_msg_id,
                                reason: format!("Invalid sticker ID '{sid_str}' for retry"),
                            });
                            waker.wake();
                            return;
                        };
                        let (cate_id, stype) = self
                            .engine
                            .sticker_categories
                            .iter()
                            .flat_map(|c| c.stickers.iter())
                            .find(|s| s.id == sid_str)
                            .map(|s| (s.cate_id, s.sticker_type))
                            .unwrap_or((0, 1));
                        self.rt.spawn(async move {
                            let res = api
                                .send_sticker_with_visibility(
                                    &target_cid,
                                    is_group,
                                    sid,
                                    cate_id,
                                    stype,
                                    client_id,
                                    visibility,
                                )
                                .await;
                            emit_live_send_result(&tx, local_cid, local_msg_id, res);
                            waker.wake();
                        });
                    }
                    RetrySendKind::Text => unreachable!(),
                }
            }
        }
    }

    pub(crate) fn send_attachments_batch_and_sync(
        &mut self,
        conv_id: &str,
        paths: &[PathBuf],
        ui: &mut Ui<'_>,
    ) {
        let is_image_flags: Vec<bool> = paths
            .iter()
            .map(|p| {
                let head = std::fs::read(p)
                    .map(|b| b.into_iter().take(16).collect::<Vec<_>>())
                    .unwrap_or_default();
                zalo_native::zfile::detect_mime(p, &head).starts_with("image/")
            })
            .collect();
        let image_count = is_image_flags.iter().filter(|&&v| v).count();
        let shared_gid = if image_count > 1 {
            Some(zalo_core::engine::next_unique_msg_ms_id().to_string())
        } else {
            None
        };
        let mut img_idx = 0u32;
        for (p, &is_img) in paths.iter().zip(is_image_flags.iter()) {
            let bundle = if is_img {
                shared_gid.as_ref().map(|gid| {
                    let meta = PhotoBundleMeta {
                        group_layout_id: gid.clone(),
                        id_in_group: img_idx,
                        total_item_in_group: image_count as u32,
                    };
                    img_idx += 1;
                    meta
                })
            } else {
                None
            };
            self.send_attachment_with_bundle_and_sync(conv_id, p, false, bundle.as_ref(), ui);
        }
    }

    pub(crate) fn send_attachment_and_sync(
        &mut self,
        conv_id: &str,
        path: &Path,
        is_doodle: bool,
        ui: &mut Ui<'_>,
    ) {
        self.send_attachment_with_bundle_and_sync(conv_id, path, is_doodle, None, ui);
    }

    pub(crate) fn send_attachment_with_bundle_and_sync(
        &mut self,
        conv_id: &str,
        path: &Path,
        is_doodle: bool,
        photo_bundle: Option<&PhotoBundleMeta>,
        ui: &mut Ui<'_>,
    ) {
        let lang = self.engine.settings.language;
        match self
            .engine
            .send_attachment_message_with_bundle(conv_id, path, is_doodle, photo_bundle)
        {
            Ok(sent) => {
                self.jump_to_bottom_requested = true;
                let fname = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file");

                if self.is_live_session() {
                    ui.toast(format!("{} {fname}...", bi(lang, "Đang gửi", "Sending")));
                    let local_cid = conv_id.to_string();
                    let local_msg_id = sent.msg_id.clone();
                    let target_cid = match self.resolve_live_target_conv_id(conv_id) {
                        Ok(id) => id,
                        Err(reason) => {
                            warn!("Live attachment send blocked for {local_cid}: {reason}");
                            let _ = self.async_tx.send(AsyncEvent::MessageSendFailed {
                                conv_id: local_cid,
                                msg_id: local_msg_id,
                                reason,
                            });
                            ui.waker().wake();
                            return;
                        }
                    };
                    let api = self.engine.api.clone();
                    let tx = self.async_tx.clone();
                    let w = ui.waker();
                    let is_group = self
                        .engine
                        .conversations
                        .iter()
                        .find(|c| c.id == conv_id)
                        .map(|c| c.is_group)
                        .unwrap_or(false);
                    let fpath = path.to_path_buf();
                    let is_photo = matches!(
                        sent.msg_type,
                        msg_type::PHOTO | msg_type::DOODLE | msg_type::PHOTO_2
                    );
                    let img_dims = sent.attachment.as_ref().and_then(|a| a.width.zip(a.height));
                    let client_id = sent
                        .cli_msg_id
                        .parse::<i64>()
                        .unwrap_or(sent.timestamp_ms);
                    let bundle_owned = if is_doodle {
                        None
                    } else {
                        photo_bundle.cloned()
                    };

                    self.rt.spawn(async move {
                        let res = if is_photo {
                            match tokio::fs::read(&fpath).await {
                                Ok(bytes) => {
                                    let fname = fpath
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("photo.png")
                                        .to_string();
                                    let (img_w, img_h) = img_dims.unwrap_or_else(|| {
                                        image::image_dimensions(&fpath).unwrap_or((0, 0))
                                    });
                                    api.send_photo_multipart_with_bundle(
                                        &target_cid,
                                        is_group,
                                        &fname,
                                        bytes,
                                        img_w,
                                        img_h,
                                        "",
                                        client_id,
                                        bundle_owned.as_ref(),
                                    )
                                    .await
                                }
                                Err(e) => Err(anyhow::anyhow!(e)),
                            }
                        } else {
                            api.send_file_multipart(&target_cid, is_group, &fpath, client_id)
                                .await
                        };
                        emit_live_send_result(&tx, local_cid, local_msg_id, res);
                        w.wake();
                    });
                } else {
                    ui.toast(format!("{} {fname}", bi(lang, "Đã gửi", "Sent")))
                        .success();
                }
            }
            Err(e) => {
                ui.toast(format!("{}: {e}", bi(lang, "Lỗi gửi tệp", "Send file error")))
                    .danger();
            }
        }
    }

    pub(crate) fn spawn_benchmark_async(&mut self, waker: Waker) {
        self.modals.benchmark_running = true;
        let tx = self.async_tx.clone();
        self.rt.spawn_blocking(move || {
            if let Ok(rep) = ZaloEngine::run_benchmark_suite() {
                let _ = tx.send(AsyncEvent::BenchmarkFinished(rep));
                waker.wake();
            }
        });
    }

    pub(crate) fn start_call_and_sync(
        &mut self,
        conv_id: &str,
        peer_name: &str,
        kind: CallKind,
        participants: Vec<String>,
    ) {
        let sess = self
            .engine
            .call_engine
            .start_outgoing(conv_id, peer_name, kind, participants);
        if self.is_live_session() {
            let api = self.engine.api.clone();
            let callee = conv_id.to_string();
            let call_id = sess.call_id;
            let is_video = matches!(kind, CallKind::Video | CallKind::GroupVideo);
            self.rt.spawn(async move {
                let _ = api.request_call(&callee, &call_id, is_video).await;
            });
        }
    }

    pub(crate) fn toggle_conv_pin_and_sync(&mut self, conv_id: &str) {
        self.engine.toggle_conv_pin(conv_id);
        if self.is_live_session() {
            let (is_pinned, is_group) = self
                .engine
                .conversations
                .iter()
                .find(|c| c.id == conv_id)
                .map(|c| (c.pinned, c.is_group))
                .unwrap_or((false, false));
            let Ok(target_cid) = self.resolve_live_target_conv_id(conv_id) else {
                return;
            };
            let wire_id = format_pinned_conv_wire_id(&target_cid, is_group);
            let api = self.engine.api.clone();
            self.rt.spawn(async move {
                let _ = api
                    .update_pinned_convs(&[wire_id], if is_pinned { 1 } else { 2 }, 0)
                    .await;
            });
        }
    }

    pub(crate) fn toggle_conv_mute_and_sync(&mut self, conv_id: &str) {
        self.engine.toggle_conv_mute(conv_id);
        if self.is_live_session() {
            let is_muted = self
                .engine
                .conversations
                .iter()
                .find(|c| c.id == conv_id)
                .map(|c| c.muted)
                .unwrap_or(false);
            let api = self.engine.api.clone();
            let cid = conv_id.to_string();
            self.rt.spawn(async move {
                let _ = api
                    .set_mute_conv(&cid, -1, if is_muted { 1 } else { 3 }, 1)
                    .await;
            });
        }
    }

    pub(crate) fn toggle_archive_conv_and_sync(&mut self, conv_id: &str) {
        self.engine.toggle_archive_conv(conv_id);
        if self.is_live_session() {
            let archived = self
                .engine
                .conversations
                .iter()
                .find(|c| c.id == conv_id)
                .map(|c| c.archived)
                .unwrap_or(false);
            let api = self.engine.api.clone();
            let cid = conv_id.to_string();
            self.rt.spawn(async move {
                let _ = api
                    .update_archived_convs(json!([cid]), 0, if archived { 1 } else { 2 })
                    .await;
            });
        }
    }

    pub(crate) fn toggle_mark_unread_and_sync(&mut self, conv_id: &str) {
        self.engine.toggle_mark_unread(conv_id);
        if self.is_live_session() {
            let marked = self
                .engine
                .conv_meta
                .get(conv_id)
                .is_some_and(|m| m.unread_marked);
            let is_group = self
                .engine
                .conversations
                .iter()
                .find(|c| c.id == conv_id)
                .is_some_and(|c| c.is_group);
            let api = self.engine.api.clone();
            let cid = conv_id.to_string();
            self.rt.spawn(async move {
                let (grps, usrs) = if is_group {
                    (vec![cid], vec![])
                } else {
                    (vec![], vec![cid])
                };
                if marked {
                    let _ = api.add_unread_mark(&grps, &usrs).await;
                } else {
                    let _ = api.remove_unread_mark(&grps, &usrs).await;
                }
            });
        }
    }

    pub(crate) fn delete_conv_and_sync(&mut self, conv_id: &str) {
        let is_group = self
            .engine
            .conversations
            .iter()
            .find(|c| c.id == conv_id)
            .is_some_and(|c| c.is_group);
        let _ = self.engine.delete_conversation(conv_id);
        if self.is_live_session() {
            let api = self.engine.api.clone();
            let cid = conv_id.to_string();
            let cli_id = chrono::Utc::now().timestamp_millis();
            self.rt.spawn(async move {
                let _ = api
                    .delete_conversation(&cid, is_group, cli_id, json!({ "id": cid }))
                    .await;
            });
        }
    }

    fn apply_modal_actions(&mut self, actions: Vec<ModalAction>, ui: &mut Ui<'_>) {
        let lang = self.engine.settings.language;
        for act in actions {
            match act {
                ModalAction::RunBenchmark => {
                    let w = ui.waker();
                    self.spawn_benchmark_async(w);
                }
                ModalAction::RefreshAvDevices => {
                    let tx = self.async_tx.clone();
                    let w = ui.waker();
                    self.rt.spawn_blocking(move || {
                        let devices = zalo_native::zaudio::list_audio_video_devices();
                        let backend = zalo_native::zcall::probe_linux_audio_video();
                        let _ = tx.send(AsyncEvent::AvDevicesRefreshed { devices, backend });
                        w.wake();
                    });
                }
                ModalAction::SyncSettingsLive => {
                    if self.is_live_session() {
                        let api = self.engine.api.clone();
                        let patch = json!({
                            "show_online_status": 1,
                            "display_seen_status": if self.engine.settings.send_seen_receipts { 1 } else { 0 },
                            "display_typing_status": if self.engine.settings.send_typing_indicator { 1 } else { 0 },
                        });
                        let tx = self.async_tx.clone();
                        let w = ui.waker();
                        self.rt.spawn(async move {
                            let res = api.update_settings(patch).await;
                            let _ = tx.send(AsyncEvent::ToastNotice {
                                text: match res {
                                    Ok(_) => bi(lang, "Đã đồng bộ cài đặt lên máy chủ Zalo!", "Synced settings to Zalo server!").into(),
                                    Err(e) => format!("{}: {e}", bi(lang, "Lỗi đồng bộ", "Sync error")),
                                },
                                is_err: false,
                            });
                            w.wake();
                        });
                    } else {
                        ui.toast(bi(lang, "Đã lưu cài đặt cục bộ (Demo mode)", "Saved locally (Demo mode)")).success();
                    }
                }
                ModalAction::SyncMessagesNow => {
                    self.request_message_sync_action(ui);
                }
                ModalAction::RequestMobileSync => {
                    if self.is_live_session() {
                        if self.trigger_mobile_sync_wakeup() {
                            ui.toast(bi(
                                lang,
                                "Đã gửi yêu cầu đồng bộ tin nhắn từ điện thoại!",
                                "Requested message sync from phone!",
                            ))
                            .success();
                        } else {
                            ui.toast(bi(
                                lang,
                                "Chưa kết nối WebSocket — đang đồng bộ lịch sử qua HTTP, thử lại khi realtime sẵn sàng.",
                                "WebSocket not connected yet — syncing history over HTTP; retry once realtime connects.",
                            ))
                            .warning();
                        }
                        let w2 = ui.waker();
                        self.trigger_live_message_sync(w2, true);
                    } else {
                        ui.toast(bi(
                            lang,
                            "Chế độ Demo: đăng nhập Zalo live để đồng bộ từ điện thoại.",
                            "Demo mode: sign in to live Zalo to sync from phone.",
                        ));
                    }
                }
                ModalAction::JumpToBlockedUsers => {
                    self.nav_tab = NavTab::Contacts;
                    self.contacts_sub = ContactsSubTab::Blocked;
                }
                ModalAction::JumpToQuickMessages => {
                    self.nav_tab = NavTab::Tools;
                }
                ModalAction::CreateGroup { name, members } => {
                    if self.engine.create_group_local(&name, members.clone()).is_ok() {
                        ui.toast(bi(lang, "Đã tạo nhóm mới!", "Group created!")).success();
                        if self.is_live_session() {
                            let api = self.engine.api.clone();
                            let cid = chrono::Utc::now().timestamp_millis();
                            self.rt.spawn(async move {
                                let _ = api.create_group_v2(&name, &members, cid, lang).await;
                            });
                        }
                    }
                }
                ModalAction::CreatePoll {
                    conv_id,
                    question,
                    options,
                    allow_multi,
                    anonymous,
                } => {
                    let clean_opts: Vec<String> = options
                        .into_iter()
                        .map(|o| o.trim().to_string())
                        .filter(|o| !o.is_empty())
                        .collect();
                    if self
                        .engine
                        .send_poll_message(&conv_id, &question, clean_opts.clone(), allow_multi, anonymous)
                        .is_ok()
                    {
                        ui.toast(bi(lang, "Đã tạo bình chọn!", "Poll created!")).success();
                        if self.is_live_session() {
                            let api = self.engine.api.clone();
                            self.rt.spawn(async move {
                                let _ = api
                                    .create_poll(&conv_id, &question, &clean_opts, allow_multi, anonymous)
                                    .await;
                            });
                        }
                    }
                }
                ModalAction::SaveTodo {
                    edit_id,
                    title,
                    description,
                    assignee_ids,
                    due_ms,
                    priority,
                    conv_id,
                } => {
                    if let Some(eid) = edit_id {
                        if self
                            .engine
                            .update_todo(&eid, &title, &description, assignee_ids.clone(), due_ms, priority)
                            .is_ok()
                        {
                            ui.toast(bi(lang, "Đã cập nhật To-Do!", "To-Do updated!")).success();
                            if self.is_live_session() {
                                let api = self.engine.api.clone();
                                self.rt.spawn(async move {
                                    let _ = api
                                        .update_todo(json!({
                                            "id": eid,
                                            "content": title,
                                            "description": description,
                                            "assignees": assignee_ids,
                                            "dueDate": due_ms.unwrap_or(-1),
                                        }))
                                        .await;
                                });
                            }
                        }
                    } else if self
                        .engine
                        .create_todo_full(&title, &description, assignee_ids.clone(), due_ms, priority, conv_id)
                        .is_ok()
                    {
                        ui.toast(bi(lang, "Đã tạo công việc To-Do!", "To-Do task created!")).success();
                        if self.is_live_session() {
                            let api = self.engine.api.clone();
                            self.rt.spawn(async move {
                                let _ = api
                                    .create_todo(&title, &description, &assignee_ids, due_ms)
                                    .await;
                            });
                        }
                    }
                }
                ModalAction::ForwardMessage {
                    msg,
                    target_conv_ids,
                } => match self.engine.forward_message_to(&msg, &target_conv_ids) {
                    Ok(fwds) => {
                        ui.toast(format!(
                            "{} {} {}",
                            bi(lang, "Đã chuyển tiếp tới", "Forwarded to"),
                            fwds.len(),
                            bi(lang, "hội thoại", "conversations")
                        ))
                        .success();
                        if self.is_live_session() {
                            let api = self.engine.api.clone();
                            let ftype = match msg.msg_type {
                                msg_type::FILE => forward_type::FILE,
                                msg_type::PHOTO | msg_type::PHOTO_2 => forward_type::PHOTO,
                                msg_type::VOICE => forward_type::VOICE,
                                msg_type::GIF => forward_type::GIF,
                                msg_type::VIDEO => forward_type::VIDEO,
                                msg_type::CONTACT => forward_type::CONTACT,
                                msg_type::LOCATION => forward_type::LOCATION,
                                msg_type::STICKER | msg_type::STICKER_2 => forward_type::STICKER,
                                msg_type::LINK_CLIENT => forward_type::LINK,
                                _ => forward_type::TEXT,
                            };
                            let (grp_targets, usr_targets): (Vec<String>, Vec<String>) =
                                target_conv_ids.into_iter().partition(|id| {
                                    self.engine
                                        .conversations
                                        .iter()
                                        .find(|c| c.id == *id)
                                        .is_some_and(|c| c.is_group)
                                });
                            let info_json = json!({
                                "message": msg.content,
                                "msgId": msg.msg_id,
                            });
                            let cid = chrono::Utc::now().timestamp_millis();
                            self.rt.spawn(async move {
                                if !usr_targets.is_empty() {
                                    let _ = api
                                        .forward_message(&usr_targets, false, info_json.clone(), ftype, cid)
                                        .await;
                                }
                                if !grp_targets.is_empty() {
                                    let _ = api
                                        .forward_message(&grp_targets, true, info_json, ftype, cid + 1)
                                        .await;
                                }
                            });
                        }
                    }
                    Err(e) => {
                        ui.toast(e.to_string()).danger();
                    }
                },
                ModalAction::UpdateProfile {
                    display_name,
                    status_text,
                } => {
                    if let Some(sess) = &mut self.engine.session {
                        sess.profile.display_name = display_name.clone();
                        sess.profile.status_text = status_text.clone();
                        let _ = self.engine.storage.save_session(sess);
                    }
                    ui.toast(bi(lang, "Đã cập nhật hồ sơ!", "Profile updated!")).success();
                    if self.is_live_session() {
                        let api = self.engine.api.clone();
                        self.rt.spawn(async move {
                            let _ = api
                                .update_profile(
                                    json!({
                                        "profile": {
                                            "name": display_name,
                                            "status": status_text,
                                        }
                                    }),
                                    lang,
                                )
                                .await;
                        });
                    }
                }
                ModalAction::SwitchAccount(uid) => {
                    self.qr_poll_generation.fetch_add(1, Ordering::SeqCst);
                    self.abort_live_tasks();
                    match self.engine.switch_account(&uid) {
                        Ok(()) => {
                            self.thumb_cache.clear();
                            self.avatar_cache.clear();
                            self.inflight_images.clear();
                            self.failed_images.clear();
                            self.sticker_url_cache.clear();
                            self.inflight_stickers.clear();
                            self.fetched_cloud_convs.clear();
                            self.send_error_reasons.clear();
                            self.avatar_wake_pending.store(false, Ordering::Release);
                            self.sidebar_stub_limit = 40;
                            self.last_conv_filter = ConversationFilter::All;
                            self.contacts_display_limit = 60;
                            self.sync_in_progress = false;
                            self.last_sync_time_ms = None;
                            self.last_sync_summary.clear();
                            apply_initial_tab_selection(&mut self.engine, self.nav_tab);
                            self.composer_text = self
                                .engine
                                .active_conversation()
                                .map(|c| c.draft_text.clone())
                                .unwrap_or_default();
                            if self.is_live_session() {
                                let w = ui.waker();
                                self.start_live_session_sync(w);
                            }
                            ui.toast(bi(lang, "Đã chuyển đổi tài khoản!", "Switched account!")).success();
                        }
                        Err(e) => {
                            ui.toast(e.to_string()).danger();
                        }
                    }
                }
                ModalAction::Logout => {
                    self.perform_logout(ui);
                }
                ModalAction::CreateLabel { name, color_rgb } => {
                    if self.engine.create_label(&name, color_rgb).is_ok() {
                        ui.toast(bi(lang, "Đã thêm thẻ phân loại!", "Label created!")).success();
                        self.sync_conv_labels_live();
                    }
                }
                ModalAction::UpdateLabel {
                    id,
                    name,
                    color_rgb,
                } => {
                    if self.engine.update_label(id, &name, color_rgb).is_ok() {
                        ui.toast(bi(lang, "Đã cập nhật thẻ!", "Label updated!")).success();
                        self.sync_conv_labels_live();
                    }
                }
                ModalAction::DeleteLabel(id) => {
                    if self.engine.delete_label(id).is_ok() {
                        if self.conv_filter == ConversationFilter::Label(id) {
                            self.set_conv_filter(ConversationFilter::All);
                        }
                        self.sync_conv_labels_live();
                    }
                }
                ModalAction::HiddenPinSubmit { mode, pin } => match mode {
                    HiddenPinMode::SetPin => match self.engine.set_hidden_chat_pin(&pin) {
                        Ok(()) => {
                            self.modals.hidden_pin_mode = None;
                            ui.close_dialog("hidden_pin");
                            ui.toast(bi(lang, "Đã đặt mã PIN trò chuyện ẩn!", "Hidden chat PIN set!")).success();
                        }
                        Err(e) => self.modals.hidden_pin_error = Some(e.to_string()),
                    },
                    HiddenPinMode::HideConv(cid) => {
                        match self.engine.hide_conv_with_pin(&cid, &pin) {
                            Ok(()) => {
                                self.modals.hidden_pin_mode = None;
                                ui.close_dialog("hidden_pin");
                                ui.toast(bi(lang, "Đã ẩn hội thoại!", "Conversation hidden!")).success();
                                if self.is_live_session() {
                                    let is_group = self
                                        .engine
                                        .conversations
                                        .iter()
                                        .find(|c| c.id == cid)
                                        .is_some_and(|c| c.is_group);
                                    let api = self.engine.api.clone();
                                    self.rt.spawn(async move {
                                        let _ = api
                                            .update_hidden_convs(
                                                &[json!({ "thread_id": cid, "is_group": if is_group { 1 } else { 0 } })],
                                                &[],
                                            )
                                            .await;
                                    });
                                }
                            }
                            Err(e) => self.modals.hidden_pin_error = Some(e.to_string()),
                        }
                    }
                    HiddenPinMode::UnlockHidden => {
                        if self.engine.unlock_hidden_convs(&pin) {
                            self.modals.hidden_pin_mode = None;
                            self.set_conv_filter(ConversationFilter::Hidden);
                            ui.close_dialog("hidden_pin");
                            ui.toast(bi(lang, "Đã mở khóa Trò chuyện ẩn!", "Hidden chats unlocked!")).success();
                        } else {
                            self.modals.hidden_pin_error = Some(
                                bi(lang, "Mã PIN không chính xác", "Incorrect PIN").to_string(),
                            );
                        }
                    }
                },
                ModalAction::JumpToMessage { conv_id, msg_id } => {
                    self.nav_tab = NavTab::Chats;
                    self.switch_conversation(&conv_id);
                    self.highlighted_msg_id = Some(msg_id);
                }
                ModalAction::SearchUserToAdd(query) => {
                    if self.is_live_session() {
                        let api = self.engine.api.clone();
                        let tx = self.async_tx.clone();
                        let w = ui.waker();
                        self.rt.spawn(async move {
                            let is_phone = query
                                .chars()
                                .filter(|c| !c.is_whitespace() && *c != '+' && *c != '-')
                                .all(|c| c.is_ascii_digit());
                            let resp = if is_phone {
                                api.find_user_by_phone(&query, lang).await
                            } else {
                                api.search_user_by_username(&query).await
                            };
                            let ev = match resp {
                                Ok(v) => {
                                    let d = &v["data"];
                                    let uid = d["uid"]
                                        .as_str()
                                        .or_else(|| d["userId"].as_str())
                                        .unwrap_or_default()
                                        .to_string();
                                    if uid.is_empty() {
                                        AsyncEvent::UserSearchResult(Ok(None))
                                    } else {
                                        let name = first_non_empty_str(
                                            d,
                                            &[
                                                "display_name",
                                                "displayName",
                                                "zalo_name",
                                                "zaloName",
                                                "dName",
                                            ],
                                        )
                                        .unwrap_or(&uid)
                                        .to_string();
                                        let avatar_url = first_non_empty_str(
                                            d,
                                            &["avatar", "avt", "avatar_url"],
                                        )
                                        .unwrap_or_default()
                                        .to_string();
                                        AsyncEvent::UserSearchResult(Ok(Some(FoundUserCandidate {
                                            user_id: uid,
                                            display_name: name,
                                            phone: query,
                                            avatar_url,
                                        })))
                                    }
                                }
                                Err(e) => AsyncEvent::UserSearchResult(Err(e.to_string())),
                            };
                            let _ = tx.send(ev);
                            w.wake();
                        });
                    } else {
                        self.modals.add_friend_searching = false;
                        let clean = query.trim().to_string();
                        self.modals.add_friend_result = Some(FoundUserCandidate {
                            user_id: format!("u_new_{}", chrono::Utc::now().timestamp_millis() % 100_000),
                            display_name: format!("Zalo User ({clean})"),
                            phone: clean,
                            avatar_url: String::new(),
                        });
                    }
                }
                ModalAction::SendFriendRequest {
                    user_id,
                    display_name,
                    phone,
                    message,
                } => {
                    if self
                        .engine
                        .add_friend_local_or_request(&user_id, &display_name, &phone, &message, false)
                        .is_ok()
                    {
                        ui.toast(format!(
                            "{} {display_name}!",
                            bi(lang, "Đã gửi lời mời kết bạn đến", "Sent friend request to")
                        ))
                        .success();
                        if self.is_live_session() {
                            let api = self.engine.api.clone();
                            self.rt.spawn(async move {
                                let _ = api.send_friend_request(&user_id, &message, lang).await;
                            });
                        }
                    }
                }
                ModalAction::UpdateFriendAlias { user_id, alias } => {
                    if self.engine.set_friend_alias(&user_id, alias.clone()).is_ok() {
                        ui.toast(bi(lang, "Đã cập nhật tên gợi nhớ!", "Alias updated!")).success();
                        if self.is_live_session() {
                            let api = self.engine.api.clone();
                            self.rt.spawn(async move {
                                match alias {
                                    Some(al) => {
                                        let _ = api.update_alias(&user_id, &al).await;
                                    }
                                    None => {
                                        let _ = api.remove_alias(&user_id).await;
                                    }
                                }
                            });
                        }
                    }
                }
                ModalAction::SendContactCard {
                    conv_id,
                    contact_uid,
                    display_name,
                    phone,
                } => {
                    if self
                        .engine
                        .send_contact_card_message(&conv_id, &contact_uid, &display_name, &phone)
                        .is_ok()
                    {
                        ui.toast(bi(lang, "Đã gửi danh thiếp!", "Contact card sent!")).success();
                    }
                }
                ModalAction::SendLocation {
                    conv_id,
                    lat,
                    lon,
                    label,
                } => {
                    if self
                        .engine
                        .send_location_message(&conv_id, lat, lon, &label)
                        .is_ok()
                    {
                        ui.toast(bi(lang, "Đã chia sẻ vị trí!", "Location shared!")).success();
                    }
                }
            }
        }
    }

    pub(crate) fn sync_conv_labels_live(&self) {
        if !self.is_live_session() {
            return;
        }
        let api = self.engine.api.clone();
        let data = serde_json::to_value(&self.engine.labels).unwrap_or(Value::Null);
        self.rt.spawn(async move {
            let _ = api.update_conv_labels(data, 1).await;
        });
    }

    fn drain_async_events(&mut self, ui: &mut Ui<'_>) {
        self.avatar_wake_pending.store(false, Ordering::Release);
        let lang = self.engine.settings.language;
        while let Ok(ev) = self.async_rx.try_recv() {
            match ev {
                AsyncEvent::ServerInfoLoaded(Ok(cfg)) => {
                    let prev_ws_urls = self
                        .engine
                        .session
                        .as_ref()
                        .map(|s| s.endpoints.ws_urls.clone())
                        .unwrap_or_default();
                    let prev_ping_secs = self.engine.server_config.socket_ping_interval_secs;
                    let prev_keepalive_secs = self.engine.server_config.keepalive_duration_secs;
                    let prev_establish_ms = self.engine.server_config.establish_timeout_ms;
                    let prev_authen_ms = self.engine.server_config.authen_timeout_ms;

                    self.engine.server_config = cfg;
                    self.engine.sync_endpoints_from_api();

                    if self.is_live_session() && !self.engine.auth_expired {
                        let new_ws_urls = self.engine.api.current_ws_urls();
                        let ws_urls_changed =
                            !new_ws_urls.is_empty() && new_ws_urls != prev_ws_urls;
                        let socket_timing_changed =
                            self.engine.server_config.socket_ping_interval_secs != prev_ping_secs
                                || self.engine.server_config.establish_timeout_ms
                                    != prev_establish_ms
                                || self.engine.server_config.authen_timeout_ms != prev_authen_ms;
                        let keepalive_changed =
                            self.engine.server_config.keepalive_duration_secs
                                != prev_keepalive_secs;

                        if (ws_urls_changed || socket_timing_changed)
                            && !self.engine.perf.ws_connected
                        {
                            info!(
                                ws_urls_changed,
                                socket_timing_changed,
                                ping_secs = self.engine.server_config.socket_ping_interval_secs,
                                "Restarting realtime socket after ServerInfoLoaded refresh"
                            );
                            self.restart_realtime_socket(ui.waker());
                        }
                        if keepalive_changed || self.keepalive_task.is_none() {
                            self.restart_keepalive_task();
                        }
                    }

                    if self.engine.qr_session.is_none() {
                        self.login_status = bi(
                            lang,
                            "Đã kết nối wpa.zalo.me (Protocol v697)",
                            "Connected to wpa.zalo.me (Protocol v697)",
                        )
                        .into();
                    }
                }
                AsyncEvent::ServerInfoLoaded(Err(e)) => {
                    self.login_status = format!("Offline / wpa.zalo.me: {e}");
                }
                AsyncEvent::QrLoaded(Ok(qr)) => {
                    if let Ok(dec) = zalo_native::zimage::decode_base64_rgba(&qr.qr_png_base64) {
                        self.qr_bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba);
                    }
                    self.qr_loaded_at = Some(Instant::now());
                    self.login_status = bi(
                        lang,
                        "Mã QR live sẵn sàng! Mở Zalo trên điện thoại để quét.",
                        "Live QR ready! Open Zalo on your phone to scan.",
                    )
                    .into();
                    self.engine.qr_session = Some(qr);
                }
                AsyncEvent::QrLoaded(Err(e)) => {
                    self.login_status = format!("{}: {e}", bi(lang, "Không thể tải QR", "QR load error"));
                }
                AsyncEvent::QrRenewed(qr) => {
                    if let Ok(dec) = zalo_native::zimage::decode_base64_rgba(&qr.qr_png_base64) {
                        self.qr_bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba);
                    }
                    self.qr_loaded_at = Some(Instant::now());
                    self.login_status = bi(
                        lang,
                        "Đã nhận mã QR bảo mật bước 2! Vui lòng quét lại trên điện thoại.",
                        "Received step-2 security QR! Please scan again on your phone.",
                    )
                    .into();
                    self.engine.qr_session = Some(qr);
                }
                AsyncEvent::QrScanned { name, avatar } => {
                    if let Some(q) = &mut self.engine.qr_session {
                        q.scanned_user_name = Some(name.clone());
                        q.scanned_user_avatar = Some(avatar.clone());
                    }
                    if !avatar.is_empty() {
                        let _ = self.get_or_fetch_remote_avatar(&avatar);
                    }
                    self.login_status = format!(
                        "{} {name} — {}",
                        bi(lang, "Đã quét bởi", "Scanned by"),
                        bi(
                            lang,
                            "Vui lòng bấm Đăng nhập trên điện thoại!",
                            "Please tap Confirm on your phone!"
                        )
                    );
                    ui.toast(self.login_status.clone()).success();
                }
                AsyncEvent::QrStatus(msg) => {
                    self.login_status = msg;
                }
                AsyncEvent::QrExpired => {
                    self.login_status = bi(
                        lang,
                        "Mã QR đã hết hạn — bấm 'Tải lại mã QR' để lấy mã mới.",
                        "QR expired — click 'Refresh QR Code' for a new code.",
                    )
                    .into();
                }
                AsyncEvent::QrRejected(msg) => {
                    if let Some(q) = &mut self.engine.qr_session {
                        q.scanned_user_name = None;
                    }
                    self.login_status = format!("{}: {msg}", bi(lang, "Đăng nhập bị từ chối", "Login rejected"));
                }
                AsyncEvent::QrConfirmed(Ok(sess)) => {
                    self.qr_poll_generation.fetch_add(1, Ordering::SeqCst);
                    let s2m = self.engine.api.send2me_id();
                    if let Err(e) = self.engine.activate_live_session(sess, s2m) {
                        warn!("activate_live_session error: {e}");
                    }
                    apply_initial_tab_selection(&mut self.engine, self.nav_tab);
                    self.composer_text = self
                        .engine
                        .active_conversation()
                        .map(|c| c.draft_text.clone())
                        .unwrap_or_default();
                    let w = ui.waker();
                    self.start_live_session_sync(w);
                    if let Some(dl) = self.pending_deep_link.take() {
                        self.handle_deep_link(&dl);
                    }
                    ui.toast(bi(lang, "Đăng nhập Zalo thành công!", "Signed in to Zalo!")).success();
                }
                AsyncEvent::QrConfirmed(Err(e)) => {
                    self.login_status = format!(
                        "{}: {e}",
                        bi(lang, "Xác nhận đăng nhập thất bại", "Sign-in confirmation failed")
                    );
                }
                AsyncEvent::ProfileMeLoaded(me) => {
                    self.engine.apply_profile_me(&me);
                }
                AsyncEvent::LiveSyncLoaded {
                    friends,
                    groups,
                    friends_ok,
                    groups_ok,
                } => {
                    let (fc, gc) = self
                        .engine
                        .ingest_live_sync_data(friends.as_ref(), groups.as_ref())
                        .unwrap_or((0, 0));
                    if let Some((text, kind)) =
                        format_live_sync_loaded_toast(friends_ok, groups_ok, fc, gc, lang)
                    {
                        match kind {
                            SyncToastKind::Success => {
                                ui.toast(text).success();
                            }
                            SyncToastKind::Warning => {
                                ui.toast(text).warning();
                            }
                            SyncToastKind::Error => {
                                ui.toast(text).danger();
                            }
                        }
                    }
                }
                AsyncEvent::GroupDetailsLoaded(raw) => {
                    let _ = self.engine.ingest_group_details(&raw);
                }
                AsyncEvent::GroupMembersProfilesLoaded { group_id, raw } => {
                    if !group_id.is_empty() {
                        if let Err(e) = self.engine.ingest_group_members_profiles(&group_id, &raw) {
                            warn!("ingest_group_members_profiles({group_id}) failed: {e}");
                        }
                    }
                }
                AsyncEvent::FriendRequestsLoaded(raw) => {
                    self.ingest_friend_requests_value(&raw, true);
                }
                AsyncEvent::SentFriendRequestsLoaded(raw) => {
                    self.ingest_friend_requests_value(&raw, false);
                }
                AsyncEvent::BlockedListLoaded(raw) => {
                    if let Err(e) = self.engine.ingest_blocked_list(&raw) {
                        warn!("ingest_blocked_list failed: {e}");
                    }
                }
                AsyncEvent::PreloadLastMsgsLoaded(raw) => {
                    if let Err(e) = self.engine.ingest_preload_last_msgs(&raw) {
                        warn!("ingest_preload_last_msgs failed: {e}");
                    }
                }
                AsyncEvent::CloudMgetLoaded(raw) => {
                    let data = raw.get("data").unwrap_or(&raw);
                    if let Some(gm_obj) = data.get("groupMsgs").and_then(|v| v.as_object()) {
                        for (gid, val) in gm_obj {
                            if let Err(e) = self.engine.ingest_group_cloud_messages(gid, val) {
                                warn!("ingest_group_cloud_messages({gid}) failed: {e}");
                            }
                        }
                    } else if let Err(e) = self.engine.ingest_group_cloud_messages("", &raw) {
                        warn!("ingest_group_cloud_messages(mget) failed: {e}");
                    }
                }
                AsyncEvent::GroupCloudMessagesLoaded { conv_id, raw } => {
                    if let Err(e) = self.engine.ingest_group_cloud_messages(&conv_id, &raw) {
                        warn!("ingest_group_cloud_messages({conv_id}) failed: {e}");
                    }
                }
                AsyncEvent::GroupCloudFetchFailed { conv_id } => {
                    self.fetched_cloud_convs.remove(&conv_id);
                }
                AsyncEvent::CloudRecentLoaded(raw) => {
                    let _ = self.engine.ingest_cloud_messages(&raw);
                }
                AsyncEvent::SyncCompleted {
                    summary,
                    succeeded,
                    failed,
                    manual,
                } => {
                    self.sync_in_progress = false;
                    self.last_sync_time_ms = Some(chrono::Utc::now().timestamp_millis());
                    if let Some((text, kind)) =
                        format_sync_completed_toast(succeeded, failed, manual, &summary, lang)
                    {
                        match kind {
                            SyncToastKind::Success => {
                                ui.toast(text).success();
                            }
                            SyncToastKind::Warning => {
                                ui.toast(text).warning();
                            }
                            SyncToastKind::Error => {
                                ui.toast(text).danger();
                            }
                        }
                    }
                    self.last_sync_summary = summary;
                }
                AsyncEvent::PinnedConvsLoaded(raw) => {
                    if let Some(arr) = raw["data"]["conversations"].as_array() {
                        for idv in arr {
                            let raw_id = idv
                                .as_str()
                                .map(str::to_string)
                                .or_else(|| idv.as_i64().map(|n| n.to_string()))
                                .or_else(|| idv.as_u64().map(|n| n.to_string()));
                            if let Some(cid) = raw_id
                                .as_deref()
                                .and_then(zalo_core::normalize_pinned_conv_id)
                            {
                                if let Some(c) =
                                    self.engine.conversations.iter_mut().find(|c| c.id == cid)
                                {
                                    c.pinned = true;
                                    let _ = self.engine.storage.upsert_conversation(c);
                                }
                            }
                        }
                        self.engine.sort_conversations();
                    }
                }
                AsyncEvent::MutedConvsLoaded(raw) => {
                    let extract_id = |item: &Value| -> Option<String> {
                        item.as_str()
                            .map(str::to_string)
                            .or_else(|| item.as_i64().map(|n| n.to_string()))
                            .or_else(|| item.as_u64().map(|n| n.to_string()))
                            .or_else(|| item["id"].as_str().map(str::to_string))
                            .or_else(|| item["id"].as_i64().map(|n| n.to_string()))
                            .or_else(|| item["id"].as_u64().map(|n| n.to_string()))
                    };
                    let collect_ids = |val: &Value, is_group: bool, out: &mut Vec<String>| {
                        let push_id = |id: String, out: &mut Vec<String>| {
                            if id.is_empty() {
                                return;
                            }
                            if is_group && !id.starts_with(limits::GROUPID_PREFIX) {
                                out.push(format!("{}{id}", limits::GROUPID_PREFIX));
                            } else {
                                out.push(id);
                            }
                        };
                        if let Some(arr) = val.as_array() {
                            for item in arr {
                                if let Some(id) = extract_id(item) {
                                    push_id(id, out);
                                }
                            }
                        } else if let Some(obj) = val.as_object() {
                            for (k, v) in obj {
                                let id = extract_id(v).unwrap_or_else(|| k.clone());
                                push_id(id, out);
                            }
                        }
                    };
                    let mut muted_ids: Vec<String> = Vec::new();
                    for key in ["chatEntries", "chatinfos"] {
                        collect_ids(&raw["data"][key], false, &mut muted_ids);
                    }
                    collect_ids(&raw["data"]["groupChatEntries"], true, &mut muted_ids);
                    for cid in muted_ids {
                        if let Some(c) = self.engine.conversations.iter_mut().find(|c| c.id == cid) {
                            c.muted = true;
                            let _ = self.engine.storage.upsert_conversation(c);
                        }
                    }
                }
                AsyncEvent::ArchivedConvsLoaded(raw) => {
                    let archived_ids = zalo_core::parse_archived_conv_ids(&raw);
                    if !archived_ids.is_empty() {
                        for cid in archived_ids {
                            if let Some(c) =
                                self.engine.conversations.iter_mut().find(|c| c.id == cid)
                            {
                                c.archived = true;
                                let _ = self.engine.storage.upsert_conversation(c);
                            }
                        }
                        self.engine.sort_conversations();
                    }
                }
                AsyncEvent::ConvLabelsLoaded(raw) => {
                    if let Some(arr) = raw["data"]["labelData"].as_array() {
                        for item in arr {
                            if let (Some(id), Some(name)) =
                                (item["id"].as_i64(), item["text"].as_str())
                            {
                                if !self.engine.labels.iter().any(|l| l.id == id as i32) {
                                    let _ = self.engine.create_label(name, [0x00, 0x68, 0xFF]);
                                }
                            }
                        }
                    }
                }
                AsyncEvent::TodosSynced(raw) => {
                    if let Some(arr) = raw["data"]["tasks"].as_array() {
                        for t in arr {
                            if let Some(title) = t["content"].as_str() {
                                let id = t["id"].as_str().unwrap_or_default();
                                if !id.is_empty() && !self.engine.todos.iter().any(|x| x.id == id) {
                                    let _ = self.engine.create_todo_item(
                                        title,
                                        t["description"].as_str().unwrap_or_default(),
                                        None,
                                    );
                                }
                            }
                        }
                    }
                }
                AsyncEvent::QuickMessagesSynced(raw) => {
                    if let Some(arr) = raw["data"]["items"].as_array() {
                        for item in arr {
                            if let (Some(kw), Some(msg)) =
                                (item["keyword"].as_str(), item["message"].as_str())
                            {
                                let sc = if kw.starts_with('/') {
                                    kw.to_string()
                                } else {
                                    format!("/{kw}")
                                };
                                if !self.engine.quick_messages.iter().any(|q| q.shortcut == sc) {
                                    let _ = self.engine.add_quick_message(&sc, msg);
                                }
                            }
                        }
                    }
                }
                AsyncEvent::CaptchaLoaded { token, png_b64 } => {
                    self.login_captcha_token = token;
                    if let Ok(dec) = zalo_native::zimage::decode_base64_rgba(&png_b64) {
                        self.captcha_bitmap = Bitmap::from_rgba(dec.width, dec.height, dec.rgba);
                    }
                    self.login_status = bi(
                        lang,
                        "Đã tải ảnh Captcha — vui lòng nhập mã bên trên.",
                        "Captcha loaded — please enter the code above.",
                    )
                    .into();
                }
                AsyncEvent::CaptchaFailed(e) => {
                    self.login_status = format!("{}: {e}", bi(lang, "Lỗi tải Captcha", "Captcha load failed"));
                }
                AsyncEvent::PasswordLoginResult { msg, need_captcha } => {
                    self.login_status = msg;
                    if need_captcha {
                        let w = ui.waker();
                        self.request_captcha_async(w);
                    }
                }
                AsyncEvent::ResetPasswordResult(res) => match res {
                    Ok(m) => {
                        self.login_status = m;
                        self.show_reset_pwd_panel = false;
                    }
                    Err(e) => {
                        self.login_status = format!("{}: {e}", bi(lang, "Đặt lại mật khẩu lỗi", "Reset password error"));
                    }
                },
                AsyncEvent::BenchmarkFinished(rep) => {
                    self.modals.benchmark_running = false;
                    self.modals.last_benchmark = Some(rep);
                    ui.toast(bi(
                        lang,
                        "Hoàn tất benchmark hiệu suất CPUI Rust!",
                        "CPUI Rust performance benchmark finished!",
                    ))
                    .success();
                }
                AsyncEvent::OcrFinished { path, text } => match text {
                    Ok(t) => {
                        self.ocr_tool_output = t;
                        ui.toast(format!("{}: {path}", bi(lang, "OCR hoàn tất", "OCR complete")))
                            .success();
                    }
                    Err(e) => {
                        self.ocr_tool_output = format!("{}: {e}", bi(lang, "Lỗi OCR", "OCR Error"));
                    }
                },
                AsyncEvent::PhotoViewerOcrFinished { path, result } => {
                    self.photo_viewer.apply_async_ocr_result(&path, result, lang);
                }
                AsyncEvent::NativeToolsProbed {
                    sys,
                    has_ocr,
                    has_ffmpeg,
                    inventory,
                } => {
                    self.sys_snapshot = sys;
                    self.has_ocr = has_ocr;
                    self.has_ffmpeg = has_ffmpeg;
                    self.native_inventory = inventory;
                }
                AsyncEvent::AvDevicesRefreshed { devices, backend } => {
                    self.engine.call_engine.devices = devices;
                    self.engine.call_engine.backend = backend;
                    ui.toast(bi(
                        lang,
                        "Đã cập nhật danh sách thiết bị âm thanh/camera",
                        "Audio/video devices refreshed",
                    ))
                    .success();
                }
                AsyncEvent::AvatarLoaded {
                    key,
                    bitmap,
                    rgba,
                    w,
                    h,
                } => {
                    self.inflight_images.remove(&key);
                    self.failed_images.remove(&key);
                    self.avatar_cache.insert_with_rgba(key, bitmap, rgba, w, h);
                }
                AsyncEvent::RemoteImageLoaded { key, bitmap } => {
                    self.inflight_images.remove(&key);
                    self.failed_images.remove(&key);
                    self.thumb_cache.insert(key, bitmap);
                }
                AsyncEvent::SingleInstanceCommand(cmd) => {
                    self.handle_deep_link(&cmd);
                }
                AsyncEvent::RemoteImageFailed(key) => {
                    self.inflight_images.remove(&key);
                    let next_count = self
                        .failed_images
                        .get(&key)
                        .map(|(_, c)| c.saturating_add(1))
                        .unwrap_or(1);
                    self.failed_images.insert(key, (Instant::now(), next_count));
                }
                AsyncEvent::RemoteFileDownloaded {
                    path,
                    open_mode,
                    conv_id,
                    msg_id,
                } => {
                    let path_str = path.to_string_lossy().to_string();
                    if let (Some(ref cid), Some(ref mid)) = (&conv_id, &msg_id) {
                        let mut updated = false;
                        if let Some(list) = self.engine.messages_by_conv.get_mut(cid) {
                            if let Some(m) = list.iter_mut().find(|m| {
                                m.msg_id == *mid
                                    || m.attachment.as_ref().is_some_and(|a| a.id == *mid)
                            }) {
                                if let Some(ref mut att) = m.attachment {
                                    att.local_path = Some(path_str.clone());
                                }
                                let _ = self.engine.storage.upsert_message(m);
                                updated = true;
                            }
                        }
                        if !updated {
                            if let Ok(Some(mut db_msg)) = self.engine.storage.get_message_by_id(mid)
                            {
                                if let Some(ref mut att) = db_msg.attachment {
                                    att.local_path = Some(path_str.clone());
                                }
                                let _ = self.engine.storage.upsert_message(&db_msg);
                            }
                        }
                    }
                    ui.toast(format!(
                        "{}: {}",
                        bi(lang, "Đã tải tệp", "Downloaded"),
                        path.display()
                    ))
                    .success();
                    match open_mode {
                        DownloadOpenMode::None => {}
                        DownloadOpenMode::System => {
                            let _ = zalo_native::zfile::open_with_system(&path_str);
                        }
                        DownloadOpenMode::PhotoViewer { title } => {
                            let carousel_msgs = conv_id
                                .as_deref()
                                .and_then(|cid| self.engine.messages_by_conv.get(cid))
                                .map(|v| v.as_slice())
                                .unwrap_or_else(|| self.engine.active_messages());
                            let carousel = crate::chat_view::build_photo_carousel(carousel_msgs);
                            let viewer_title = if title.is_empty() {
                                crate::chat_view::photo_display_title(Some(&path_str), "photo")
                            } else {
                                title
                            };
                            self.photo_viewer.apply_remote_entry_downloaded(
                                ui,
                                msg_id.as_deref(),
                                &path,
                                viewer_title,
                                carousel,
                                lang,
                            );
                        }
                    }
                }
                AsyncEvent::StickerCategoriesLoaded(cats) => {
                    if self.is_live_session() && !cats.is_empty() {
                        for cat in &cats {
                            for st in &cat.stickers {
                                if let Some(ref u) = st.url {
                                    if !u.is_empty() {
                                        self.sticker_url_cache.insert(st.id.clone(), u.clone());
                                    }
                                }
                            }
                        }
                        self.engine.sticker_categories = cats;
                        if self.active_sticker_cat != usize::MAX
                            && self.active_sticker_cat >= self.engine.sticker_categories.len()
                        {
                            self.active_sticker_cat = 0;
                        }
                    }
                }
                AsyncEvent::StickerDetailLoaded { sticker_id, url } => {
                    self.inflight_stickers.remove(&sticker_id);
                    if let Some(u) = url {
                        if !u.is_empty() {
                            self.sticker_url_cache.insert(sticker_id, u.clone());
                            let _ = self.get_or_fetch_remote_image(&u);
                        }
                    }
                }
                AsyncEvent::RemoteFileDownloadFailed(e) => {
                    self.photo_viewer.apply_remote_download_failed(&e, lang);
                    ui.toast(format!("{}: {e}", bi(lang, "Lỗi tải tệp", "Download failed")))
                        .danger();
                }
                AsyncEvent::ScreenshotCaptured { conv_id, path } => match path {
                    Ok(shot) => {
                        self.send_attachment_and_sync(&conv_id, &shot, false, ui);
                    }
                    Err(e) => {
                        ui.toast(format!("{}: {e}", bi(lang, "Chụp màn hình", "Screenshot")))
                            .warning();
                    }
                },
                AsyncEvent::MessageSendConfirmed {
                    conv_id,
                    local_msg_id,
                    server_msg_id,
                } => {
                    self.send_error_reasons.remove(&local_msg_id);
                    self.send_error_reasons.remove(&server_msg_id);
                    let _ = self.engine.update_sent_message_server_id(
                        &conv_id,
                        &local_msg_id,
                        &server_msg_id,
                    );
                }
                AsyncEvent::MessageSendFailed {
                    conv_id,
                    msg_id,
                    reason,
                } => {
                    self.log_info(
                        LogChannel::Net,
                        &format!("MessageSendFailed conv={conv_id} msg={msg_id}: {reason}"),
                    );
                    self.send_error_reasons.insert(msg_id.clone(), reason.clone());
                    self.engine.status_banner = Some(format!(
                        "{}: {reason}",
                        bi(lang, "Gửi tin nhắn thất bại", "Message send failed")
                    ));
                    self.engine.mark_message_send_failed(&conv_id, &msg_id);
                    ui.toast(format!("{}: {reason}", bi(lang, "Gửi thất bại", "Send failed")))
                        .danger();
                }
                AsyncEvent::GifSearchLoaded { items } => {
                    if !items.is_empty() {
                        self.gif_results = items;
                    }
                }
                AsyncEvent::LinkParsed {
                    msg_id,
                    title,
                    desc,
                } => {
                    self.link_previews.insert(msg_id, (title, desc));
                }
                AsyncEvent::AiTranslateResult { msg_id, translated } => match translated {
                    Ok(txt) => {
                        self.ai_translations.insert(msg_id, txt);
                    }
                    Err(e) => {
                        ui.toast(format!("{}: {e}", bi(lang, "Lỗi dịch", "Translate error")))
                            .warning();
                    }
                },
                AsyncEvent::AiVoice2TextResult { msg_id, transcript } => match transcript {
                    Ok(txt) => {
                        self.ai_transcripts.insert(msg_id, txt);
                    }
                    Err(e) => {
                        ui.toast(format!("{}: {e}", bi(lang, "Lỗi chuyển giọng nói", "Voice2Text error")))
                            .warning();
                    }
                },
                AsyncEvent::UserSearchResult(res) => {
                    self.modals.add_friend_searching = false;
                    match res {
                        Ok(Some(cand)) => {
                            self.modals.add_friend_result = Some(cand);
                        }
                        Ok(None) => {
                            self.modals.add_friend_result = None;
                            self.modals.add_friend_notice = Some(
                                bi(
                                    lang,
                                    "Không tìm thấy tài khoản Zalo khớp với thông tin này.",
                                    "No Zalo account matched this query.",
                                )
                                .to_string(),
                            );
                        }
                        Err(e) => {
                            self.modals.add_friend_notice =
                                Some(format!("{}: {e}", bi(lang, "Lỗi tìm kiếm", "Search error")));
                        }
                    }
                }
                AsyncEvent::GroupInviteLinkLoaded { group_id, link } => {
                    if let Some(g) = self
                        .engine
                        .groups
                        .iter_mut()
                        .find(|g| g.group_id == group_id)
                    {
                        g.invite_link = Some(link.clone());
                        let _ = self.engine.storage.upsert_group(g);
                    }
                    ui.copy_text(&link);
                    ui.toast(bi(
                        lang,
                        "Đã tạo & sao chép link mời nhóm mới!",
                        "Generated & copied new group invite link!",
                    ))
                    .success();
                }
                AsyncEvent::RealtimeEventReceived(rt_ev) => {
                    let is_auth_expired = matches!(rt_ev, RealtimeEvent::AuthExpired);
                    self.engine.handle_realtime_event(rt_ev);
                    if is_auth_expired {
                        self.abort_live_tasks();
                    }
                }
                AsyncEvent::ToastNotice { text, is_err } => {
                    if is_err {
                        ui.toast(text).danger();
                    } else {
                        ui.toast(text).success();
                    }
                }
            }
        }
    }

    fn handle_global_shortcuts(&mut self, ui: &mut Ui<'_>) {
        if !self.engine.is_logged_in() {
            return;
        }
        if ui.shortcut_pressed(Shortcut::command('k')) {
            self.nav_tab = NavTab::Chats;
            self.focus_search_requested = true;
        }
        if ui.shortcut_pressed(Shortcut::command('f')) {
            self.nav_tab = NavTab::Chats;
            self.in_chat_search_open = !self.in_chat_search_open;
            if self.in_chat_search_open {
                self.focus_in_chat_search = true;
            } else {
                self.in_chat_search.clear();
                self.in_chat_hits.clear();
                self.highlighted_msg_id = None;
            }
        }
        if ui.shortcut_pressed(Shortcut::command(',')) {
            ui.open_dialog("settings");
        }
        if ui.key_pressed(Key::Escape) {
            ui.close_popover();
            if self.reply_quote.is_some() {
                self.reply_quote = None;
            } else if self.in_chat_search_open {
                self.in_chat_search_open = false;
                self.in_chat_search.clear();
                self.in_chat_hits.clear();
                self.highlighted_msg_id = None;
            } else {
                for dlg in [
                    "settings",
                    "create_group",
                    "create_poll",
                    "create_todo",
                    "e2ee_verify",
                    "forward_msg",
                    "profile_account",
                    "manage_labels",
                    "hidden_pin",
                    "starred_msgs",
                    "add_friend",
                    "rename_alias",
                    "poll_voters",
                    "send_card_loc",
                    "doodle",
                    "photo_viewer",
                ] {
                    ui.close_dialog(dlg);
                }
            }
        }
    }
}

impl App for ZaloCpuiApp {
    fn close_requested(&mut self, _window: Window) -> bool {
        if self.allow_close_now || self.auto_exit_ms.is_some() {
            return true;
        }
        if self.engine.settings.close_to_tray {
            self.minimize_requested = true;
            let lang = self.engine.settings.language;
            self.engine.status_banner = Some(
                bi(
                    lang,
                    "Đã thu nhỏ cửa sổ (Chế độ Close-to-tray đang bật trong Cài đặt chung).",
                    "Window minimized (Close-to-tray is enabled in General Settings).",
                )
                .to_string(),
            );
            return false;
        }
        true
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        if app.windows().is_empty() {
            app.quit();
            return;
        }
        if let Some(ms) = self.auto_exit_ms {
            if self.launch_instant.elapsed().as_millis() as u64 >= ms {
                self.allow_close_now = true;
                app.quit();
            }
        }
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        if let Some(ms) = self.auto_exit_ms {
            if self.launch_instant.elapsed().as_millis() as u64 >= ms {
                self.allow_close_now = true;
                ui.quit();
                return;
            }
            ui.request_repaint_after(Duration::from_millis(80));
        }

        if !self.zoom_applied {
            self.zoom_applied = true;
            if (self.engine.settings.font_scale - 1.0).abs() > 0.005 {
                ui.set_zoom(self.engine.settings.font_scale);
            }
        }

        if !self.bootstrapped_net {
            let waker = ui.waker();
            self.bootstrap_network_once(waker);
        }

        self.handle_global_shortcuts(ui);

        let frame_start = Instant::now();
        let dt = self.last_frame_instant.elapsed().as_secs_f32().max(0.0001);
        self.last_frame_instant = frame_start;
        self.smoothed_fps = self.smoothed_fps * 0.9 + (1.0 / dt).clamp(1.0, 240.0) * 0.1;
        self.engine.perf.fps = self.smoothed_fps;
        if !self.engine.is_logged_in() || self.nav_tab == NavTab::Tools {
            let rss_due = match self.last_rss_sample {
                None => true,
                Some(prev) => prev.elapsed() >= Duration::from_secs(1),
            };
            if rss_due {
                self.last_rss_sample = Some(frame_start);
                self.engine.perf.rss_mb = zalo_native::os_linux::get_process_rss_mb();
            }
        }

        self.drain_async_events(ui);
        let _ = self.engine.poll_realtime_events();

        if std::mem::take(&mut self.minimize_requested) {
            ui.minimize_window();
        }
        if std::mem::take(&mut self.focus_window_requested) {
            ui.focus_window();
        }

        if !self.engine.typing_expiries.is_empty() {
            self.engine.prune_expired_typing();
            ui.request_repaint_after(Duration::from_secs(1));
        }
        if self.last_housekeeping.elapsed() >= Duration::from_secs(5) {
            self.last_housekeeping = Instant::now();
            if self.engine.storage.has_ttl_messages() {
                self.engine.purge_expired_messages();
            }
        }
        if self.playing_voice_id.is_some() {
            if !self.engine.audio_player.is_playing() {
                self.playing_voice_id = None;
            } else {
                ui.request_repaint_after(Duration::from_millis(250));
            }
        }
        if self.engine.voice_recorder.is_recording() {
            ui.request_repaint_after(Duration::from_millis(250));
        }
        if !self.engine.is_logged_in() && self.qr_loaded_at.is_some() {
            ui.request_repaint_after(Duration::from_secs(1));
        }

        let total_unread = self.engine.total_unread();
        if total_unread > 0 {
            ui.set_badge(total_unread.min(99));
        } else {
            ui.clear_badge();
        }

        let dropped: Vec<PathBuf> = ui.dropped_files().to_vec();
        if !dropped.is_empty() {
            if let Some(cid) = self.engine.active_conv_id.clone() {
                self.send_attachments_batch_and_sync(&cid, &dropped, ui);
            }
        }

        // Handle native Linux XDG file dialog result for chat attachment & OCR tool
        if let Some(paths) = ui.file_dialog_result("attach_chat") {
            let list: Vec<PathBuf> = paths.to_vec();
            if let Some(cid) = self.engine.active_conv_id.clone() {
                self.send_attachments_batch_and_sync(&cid, &list, ui);
            }
        }
        if let Some([ocr_path]) = ui.file_dialog_result("ocr_pick") {
            let p = ocr_path.to_string_lossy().to_string();
            self.ocr_tool_path = p.clone();
            let tx = self.async_tx.clone();
            let w = ui.waker();
            self.rt.spawn_blocking(move || {
                let res = zalo_native::zocr::recognize_image_file(Path::new(&p))
                    .map_err(|e| e.to_string());
                let _ = tx.send(AsyncEvent::OcrFinished { path: p, text: res });
                w.wake();
            });
        }

        let colors = ZaloColors::for_theme(self.engine.settings.theme);

        if !self.engine.is_logged_in() {
            self.render_login_screen(ui, &colors);
        } else {
            self.render_main_workspace(ui, &colors);
        }

        // Modals & viewers
        let lang = self.engine.settings.language;
        if let Some(doodle_path) = self.doodle.show(ui, &self.engine.data_dir, lang) {
            if let Some(cid) = self.engine.active_conv_id.clone() {
                self.send_attachment_and_sync(&cid, &doodle_path, true, ui);
            }
        }

        let dl_dir = self.engine.settings.download_dir.clone();
        if let Some(pv_action) = self.photo_viewer.show(ui, lang, &dl_dir) {
            match pv_action {
                PhotoViewerAction::RunAsyncOcr(p) => {
                    let tx = self.async_tx.clone();
                    let w = ui.waker();
                    self.rt.spawn_blocking(move || {
                        let res = zalo_native::zocr::recognize_image_file_structured(&p)
                            .map_err(|e| e.to_string());
                        let _ = tx.send(AsyncEvent::PhotoViewerOcrFinished {
                            path: p,
                            result: res,
                        });
                        w.wake();
                    });
                }
                PhotoViewerAction::FetchRemoteEntry { msg_id, url, title } => {
                    let conv_id = self.engine.active_conv_id.clone();
                    let fname = if title.trim().is_empty() {
                        format!("{msg_id}.jpg")
                    } else {
                        title.clone()
                    };
                    self.download_remote_attachment(
                        url,
                        fname,
                        DownloadOpenMode::PhotoViewer { title },
                        conv_id,
                        Some(msg_id),
                        ui,
                    );
                }
            }
        }

        let profile_ava_url = self
            .engine
            .session
            .as_ref()
            .map(|s| s.profile.avatar_url.clone())
            .unwrap_or_default();
        let add_friend_ava_url = self
            .modals
            .add_friend_result
            .as_ref()
            .map(|c| c.avatar_url.clone())
            .unwrap_or_default();
        let modal_avatars = ModalAvatars {
            profile: self.get_or_fetch_remote_avatar(&profile_ava_url),
            add_friend: self.get_or_fetch_remote_avatar(&add_friend_ava_url),
        };
        let sync_status = SyncUiStatus {
            in_progress: self.sync_in_progress,
            last_sync_time_ms: self.last_sync_time_ms,
            summary: &self.last_sync_summary,
            is_live: self.is_live_session(),
        };
        let modal_actions = self.modals.show_all(
            ui,
            &mut self.engine,
            &colors,
            &sync_status,
            &modal_avatars,
        );
        if !modal_actions.is_empty() {
            self.apply_modal_actions(modal_actions, ui);
        }

        let cpu_ms = frame_start.elapsed().as_secs_f32() * 1000.0;
        if self.engine.perf.frame_ms <= 0.01 {
            self.engine.perf.frame_ms = cpu_ms;
        } else {
            self.engine.perf.frame_ms = self.engine.perf.frame_ms * 0.7 + cpu_ms * 0.3;
        }
    }
}

impl ZaloCpuiApp {
    fn render_login_screen(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        let scanned_avatar_url = self
            .engine
            .qr_session
            .as_ref()
            .and_then(|q| q.scanned_user_avatar.clone())
            .unwrap_or_default();
        let scanned_avatar_bmp = self.get_or_fetch_remote_avatar(&scanned_avatar_url);

        ui.column()
            .fill()
            .bg(colors.chat_bg)
            .center()
            .gap(14)
            .p(24)
            .children(|ui| {
                ui.column().items_center().gap(4).children(|ui| {
                    ui.text("Zalo")
                        .text_size(44.0)
                        .font_bold()
                        .text_color(colors.primary);
                    ui.text(self.engine.i18n.t(lang, "LOGIN_SUBTITLE"))
                        .text_color(colors.text_secondary);
                });

                ui.column()
                    .w(440)
                    .bg(colors.panel_bg)
                    .border(1, colors.border)
                    .rounded_lg()
                    .shadow_md()
                    .p(22)
                    .gap(12)
                    .children(|ui| {
                        ui.tabs(
                            &mut self.login_tab,
                            &[
                                (LoginTab::Qr, self.engine.i18n.t(lang, "LOGIN_TAB_QR")),
                                (LoginTab::Password, self.engine.i18n.t(lang, "LOGIN_TAB_PASS")),
                                (LoginTab::Enterprise, self.engine.i18n.t(lang, "LOGIN_TAB_ENT")),
                            ],
                        )
                        .line();

                        match self.login_tab {
                            LoginTab::Qr => {
                                ui.column().w_fill().items_center().gap(10).children(|ui| {
                                    ui.row()
                                        .p(12)
                                        .bg(Color::hex(0xFFFFFF))
                                        .border(1, colors.border)
                                        .rounded_lg()
                                        .center()
                                        .children(|ui| {
                                            if let Some(scanned_name) = self
                                                .engine
                                                .qr_session
                                                .as_ref()
                                                .and_then(|q| q.scanned_user_name.as_ref())
                                                .cloned()
                                            {
                                                ui.column()
                                                    .size(204, 204)
                                                    .center()
                                                    .gap(8)
                                                    .p(10)
                                                    .children(|ui| {
                                                        zalo_avatar_with_bitmap(
                                                            ui,
                                                            &scanned_name,
                                                            &scanned_name,
                                                            64.0,
                                                            true,
                                                            false,
                                                            scanned_avatar_bmp.as_ref(),
                                                            colors,
                                                        );
                                                        ui.text(scanned_name)
                                                            .text_size(16.0)
                                                            .font_bold()
                                                            .text_color(Color::hex(0x081B3A));
                                                        ui.text(bi(
                                                            lang,
                                                            "Bấm 'Đăng nhập' trên điện thoại",
                                                            "Tap 'Confirm' on your phone",
                                                        ))
                                                        .text_sm()
                                                        .text_color(Color::hex(0x5A6981));
                                                        ui.spinner();
                                                    });
                                            } else if let Some(bmp) = &self.qr_bitmap {
                                                ui.image(bmp).size(204, 204);
                                            } else {
                                                ui.column()
                                                    .size(204, 204)
                                                    .center()
                                                    .gap(8)
                                                    .children(|ui| {
                                                        ui.spinner();
                                                        ui.text(bi(
                                                            lang,
                                                            "Đang tải mã QR live...",
                                                            "Loading live QR...",
                                                        ))
                                                        .text_sm()
                                                        .muted();
                                                    });
                                            }
                                        });

                                    if let (Some(qr), Some(loaded_at)) =
                                        (&self.engine.qr_session, self.qr_loaded_at)
                                    {
                                        if qr.scanned_user_name.is_none() {
                                            let elapsed = loaded_at.elapsed().as_secs();
                                            let rem = qr.timeout_secs.saturating_sub(elapsed);
                                            ui.text(format_args!(
                                                "{}: {:02}:{:02}",
                                                bi(lang, "Hiệu lực mã QR", "QR valid for"),
                                                rem / 60,
                                                rem % 60
                                            ))
                                            .text_size(12.0)
                                            .muted();
                                        }
                                    }

                                    ui.text(self.engine.i18n.t(lang, "LOGIN_QR_HINT"))
                                        .text_sm()
                                        .muted();
                                    if ui
                                        .button(self.engine.i18n.t(lang, "LOGIN_QR_REFRESH"))
                                        .icon(IconName::Refresh)
                                        .outline()
                                        .small()
                                        .clicked()
                                    {
                                        let w = ui.waker();
                                        self.request_live_qr(w);
                                    }
                                });
                            }
                            LoginTab::Password => {
                                ui.column().w_fill().gap(10).children(|ui| {
                                    ui.row().w_fill().gap(4).items_center().flex_wrap().children(|ui| {
                                        for (code, label) in [
                                            ("VN", "VN +84"),
                                            ("US", "US +1"),
                                            ("JP", "JP +81"),
                                            ("KR", "KR +82"),
                                            ("SG", "SG +65"),
                                        ] {
                                            let active = self.login_country == code;
                                            let b = ui.button(label).small();
                                            let hit = if active {
                                                b.primary().clicked()
                                            } else {
                                                b.outline().clicked()
                                            };
                                            if hit {
                                                self.login_country = code.to_string();
                                            }
                                        }
                                    });

                                    ui.text_input(&mut self.login_phone)
                                        .placeholder(self.engine.i18n.t(lang, "LOGIN_PHONE_PLACEHOLDER"))
                                        .w_fill();
                                    ui.text_input(&mut self.login_password)
                                        .placeholder(self.engine.i18n.t(lang, "LOGIN_PASS_PLACEHOLDER"))
                                        .password()
                                        .revealable()
                                        .w_fill();

                                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                                        if let Some(cb) = &self.captcha_bitmap {
                                            ui.image(cb).size(100, 32);
                                        }
                                        ui.text_input(&mut self.login_captcha_answer)
                                            .placeholder(bi(
                                                lang,
                                                "Mã Captcha (nếu cần)",
                                                "Captcha code (if required)",
                                            ))
                                            .w_fill();
                                        if ui
                                            .button("Captcha")
                                            .icon(IconName::Refresh)
                                            .small()
                                            .outline()
                                            .clicked()
                                        {
                                            let w = ui.waker();
                                            self.request_captcha_async(w);
                                        }
                                    });

                                    if ui
                                        .button(bi(
                                            lang,
                                            "Đăng nhập mật khẩu (AES-256-CBC)",
                                            "Sign in with Password (AES-256-CBC)",
                                        ))
                                        .icon(IconName::LogIn)
                                        .primary()
                                        .w_fill()
                                        .clicked()
                                    {
                                        let api = self.engine.api.clone();
                                        let phone = self.login_phone.clone();
                                        let pass = self.login_password.clone();
                                        let country = self.login_country.clone();
                                        let ctok = self.login_captcha_token.clone();
                                        let cans = self.login_captcha_answer.clone();
                                        let tx = self.async_tx.clone();
                                        let w = ui.waker();
                                        self.login_status = bi(
                                            lang,
                                            "Đang mã hóa PasswordCipher & xác thực...",
                                            "Encrypting PasswordCipher & authenticating...",
                                        )
                                        .into();
                                        self.rt.spawn(async move {
                                            match api
                                                .login_password_v2(
                                                    &phone, &pass, &ctok, &cans, &country, lang,
                                                )
                                                .await
                                            {
                                                Ok(v) if v["error_code"].as_i64() == Some(0) => {
                                                    let login = api
                                                        .get_login_info(lang, None)
                                                        .await
                                                        .map_err(|e| e.to_string());
                                                    let _ = tx.send(AsyncEvent::QrConfirmed(login));
                                                }
                                                Ok(v) => {
                                                    let code = v["error_code"].as_i64().unwrap_or(-1);
                                                    let emsg = v["error_message"]
                                                        .as_str()
                                                        .unwrap_or("Login error")
                                                        .to_string();
                                                    let need_captcha = emsg
                                                        .to_ascii_lowercase()
                                                        .contains("captcha")
                                                        || matches!(code, -12 | -13 | -25 | 216);
                                                    let _ = tx.send(AsyncEvent::PasswordLoginResult {
                                                        msg: format!("Zalo ({code}): {emsg}"),
                                                        need_captcha,
                                                    });
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(AsyncEvent::PasswordLoginResult {
                                                        msg: format!("{}: {e}", bi(lang, "Đăng nhập lỗi", "Login error")),
                                                        need_captcha: false,
                                                    });
                                                }
                                            }
                                            w.wake();
                                        });
                                    }

                                    ui.row().w_fill().justify_end().children(|ui| {
                                        if ui
                                            .button(bi(lang, "Quên mật khẩu?", "Forgot password?"))
                                            .small()
                                            .ghost()
                                            .clicked()
                                        {
                                            self.show_reset_pwd_panel = !self.show_reset_pwd_panel;
                                        }
                                    });
                                    if self.show_reset_pwd_panel {
                                        ui.card().w_fill().p(10).gap(6).children(|ui| {
                                            ui.text(bi(
                                                lang,
                                                "Đặt lại mật khẩu qua /api/login/loginByResetPwd:",
                                                "Reset password via /api/login/loginByResetPwd:",
                                            ))
                                            .text_sm()
                                            .font_semibold();
                                            ui.text_input(&mut self.reset_pwd_token)
                                                .placeholder(bi(lang, "Mã xác thực (reset token)", "Reset token"))
                                                .small();
                                            ui.text_input(&mut self.reset_pwd_new)
                                                .placeholder(bi(lang, "Mật khẩu mới", "New password"))
                                                .password()
                                                .revealable()
                                                .small();
                                            if ui
                                                .button(bi(lang, "Gửi yêu cầu đặt lại", "Submit Password Reset"))
                                                .small()
                                                .primary()
                                                .disabled(self.login_phone.trim().is_empty() || self.reset_pwd_new.is_empty())
                                                .clicked()
                                            {
                                                let api = self.engine.api.clone();
                                                let phone = self.login_phone.clone();
                                                let new_pw = self.reset_pwd_new.clone();
                                                let tok = self.reset_pwd_token.clone();
                                                let iso = self.login_country.clone();
                                                let tx = self.async_tx.clone();
                                                let w = ui.waker();
                                                self.rt.spawn(async move {
                                                    let res = api
                                                        .reset_password(
                                                            &phone, &new_pw, &tok, &iso, "+7", lang,
                                                        )
                                                        .await
                                                        .map(|v| {
                                                            format!(
                                                                "Reset ({}): {}",
                                                                v["error_code"],
                                                                v["error_message"].as_str().unwrap_or("OK")
                                                            )
                                                        })
                                                        .map_err(|e| e.to_string());
                                                    let _ = tx.send(AsyncEvent::ResetPasswordResult(res));
                                                    w.wake();
                                                });
                                            }
                                        });
                                    }
                                });
                            }
                            LoginTab::Enterprise => {
                                ui.column().w_fill().gap(10).children(|ui| {
                                    ui.text_input(&mut self.login_email)
                                        .placeholder(self.engine.i18n.t(lang, "LOGIN_EMAIL_PLACEHOLDER"))
                                        .w_fill();
                                    ui.text_input(&mut self.enterprise_password)
                                        .placeholder(bi(lang, "Mật khẩu Enterprise", "Enterprise password"))
                                        .password()
                                        .revealable()
                                        .w_fill();
                                    ui.text(bi(
                                        lang,
                                        "Hỗ trợ /api/enterprise/loginEmailPassword (QoS 11177)",
                                        "Supports /api/enterprise/loginEmailPassword (QoS 11177)",
                                    ))
                                    .text_sm()
                                    .muted();

                                    if ui
                                        .button(bi(
                                            lang,
                                            "Đăng nhập Zalo Enterprise",
                                            "Sign in with Enterprise Email",
                                        ))
                                        .icon(IconName::LogIn)
                                        .primary()
                                        .w_fill()
                                        .disabled(
                                            self.login_email.trim().is_empty()
                                                || self.enterprise_password.is_empty(),
                                        )
                                        .clicked()
                                    {
                                        let api = self.engine.api.clone();
                                        let email = self.login_email.trim().to_string();
                                        let pass = self.enterprise_password.clone();
                                        let ctok = self.login_captcha_token.clone();
                                        let cans = self.login_captcha_answer.clone();
                                        let tx = self.async_tx.clone();
                                        let w = ui.waker();
                                        self.login_status = bi(
                                            lang,
                                            "Đang xác thực Zalo Enterprise...",
                                            "Authenticating Zalo Enterprise...",
                                        )
                                        .into();
                                        self.rt.spawn(async move {
                                            match api
                                                .enterprise_login_email_password(
                                                    &email, &pass, &ctok, &cans, lang, true,
                                                )
                                                .await
                                            {
                                                Ok(v) if v["error_code"].as_i64() == Some(0) => {
                                                    let login = api
                                                        .get_login_info(lang, None)
                                                        .await
                                                        .map_err(|e| e.to_string());
                                                    let _ = tx.send(AsyncEvent::QrConfirmed(login));
                                                }
                                                Ok(v) => {
                                                    let code = v["error_code"].as_i64().unwrap_or(-1);
                                                    let emsg = v["error_message"]
                                                        .as_str()
                                                        .unwrap_or("Enterprise login failed")
                                                        .to_string();
                                                    let need_captcha =
                                                        emsg.to_ascii_lowercase().contains("captcha");
                                                    let _ = tx.send(AsyncEvent::PasswordLoginResult {
                                                        msg: format!("Enterprise ({code}): {emsg}"),
                                                        need_captcha,
                                                    });
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(AsyncEvent::PasswordLoginResult {
                                                        msg: format!("Enterprise error: {e}"),
                                                        need_captcha: false,
                                                    });
                                                }
                                            }
                                            w.wake();
                                        });
                                    }
                                });
                            }
                        }

                        ui.row().w_fill().justify_center().children(|ui| {
                            ui.text(&self.login_status)
                                .text_sm()
                                .text_color(colors.link_text);
                        });
                        ui.separator();

                        if ui
                            .button(self.engine.i18n.t(lang, "LOGIN_DEMO_BTN"))
                            .icon(IconName::Rocket)
                            .primary()
                            .w_fill()
                            .clicked()
                        {
                            self.qr_poll_generation.fetch_add(1, Ordering::SeqCst);
                            self.abort_live_tasks();
                            let _ = self.engine.enter_demo_workspace();
                            apply_initial_tab_selection(&mut self.engine, self.nav_tab);
                            self.composer_text = self
                                .engine
                                .active_conversation()
                                .map(|c| c.draft_text.clone())
                                .unwrap_or_default();
                        }
                    });

                ui.text(format_args!(
                    "Zalo PC 26.11.12 Rust CPUI  •  RAM {:.1} MB  •  89 SQLite Tables  •  Signal E2EE  •  Zero GPU",
                    self.engine.perf.rss_mb
                ))
                .text_sm()
                .muted();
            });
    }

    // =========================================================================
    // MAIN ZALO DESKTOP WORKSPACE
    // =========================================================================
    fn render_main_workspace(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        ui.row().fill().bg(colors.chat_bg).children(|ui| {
            self.render_left_rail(ui, colors);

            if matches!(self.nav_tab, NavTab::Chats | NavTab::Cloud) {
                self.render_conversation_sidebar(ui, colors);
                self.render_chat_area(ui, colors);
                if self.show_info_panel && !self.compact_mode {
                    self.render_right_info_panel(ui, colors);
                }
            } else {
                ui.column()
                    .fill()
                    .min_w(0)
                    .overflow_hidden()
                    .bg(colors.panel_bg)
                    .children(|ui| match self.nav_tab {
                    NavTab::Contacts => self.render_contacts_view(ui, colors),
                    NavTab::Todo => self.render_todo_view(ui, colors),
                    NavTab::Tools => self.render_tools_and_perf_view(ui, colors),
                    _ => {}
                });
            }
        });
    }

    // Left rail geometry is strictly preserved for control-zalo-rust targets:
    // tab-chats (32,103), tab-contacts (32,157), tab-todo (32,211), tab-cloud (32,265), tab-tools (32,319),
    // lang-toggle (32,589), theme-toggle (32,630), settings-btn (32,678).
    fn render_left_rail(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        let total_unread = self.engine.total_unread();
        let req_count = self.engine.friend_requests.len() as u32;
        let todo_open = self.engine.todos.iter().filter(|t| !t.done).count() as u32;
        let (my_uid, my_name, my_ava) = self
            .engine
            .session
            .as_ref()
            .map(|s| {
                (
                    s.uid.clone(),
                    s.profile.display_name.clone(),
                    s.profile.avatar_url.clone(),
                )
            })
            .unwrap_or_else(|| (String::new(), "Z".into(), String::new()));
        let my_ava_bmp = self.get_or_fetch_remote_avatar(&my_ava);
        let ws_online = !self.is_live_session() || self.engine.perf.ws_connected;
        let mut open_profile = false;

        ui.column()
            .w(64)
            .h_fill()
            .bg(colors.rail_bg)
            .py(14)
            .gap(8)
            .items_center()
            .children(|ui| {
                let (_, ava_resp) = ui
                    .row()
                    .size(42, 42)
                    .rounded_full()
                    .children_with_response(|ui| {
                        zalo_avatar_with_bitmap(
                            ui,
                            &my_uid,
                            &my_name,
                            42.0,
                            ws_online,
                            false,
                            my_ava_bmp.as_ref(),
                            colors,
                        );
                    });
                ui.tooltip(
                    &ava_resp,
                    format!(
                        "{} — {}",
                        my_name,
                        bi(lang, "Hồ sơ & Tài khoản", "Profile & Accounts")
                    ),
                );
                if ava_resp.clicked() {
                    open_profile = true;
                }

                ui.column().h(8);

                let nav_items = [
                    (NavTab::Chats, IconName::MessageCircle, self.engine.i18n.t(lang, "NAV_CHATS").to_string(), total_unread),
                    (NavTab::Contacts, IconName::Users, self.engine.i18n.t(lang, "NAV_CONTACTS").to_string(), req_count),
                    (NavTab::Todo, IconName::SquareCheck, self.engine.i18n.t(lang, "NAV_TODO").to_string(), todo_open),
                    (NavTab::Cloud, IconName::Cloud, self.engine.i18n.t(lang, "NAV_CLOUD").to_string(), 0),
                    (NavTab::Tools, IconName::Zap, self.engine.i18n.t(lang, "NAV_TOOLS").to_string(), 0),
                ];

                for (tab, ico, tip, badge) in nav_items {
                    let active = self.nav_tab == tab;
                    let bg = if active {
                        colors.rail_active
                    } else {
                        Color::hex(0x000000).alpha(0.0)
                    };
                    let (_, resp) = ui
                        .stack()
                        .size(46, 46)
                        .rounded(10)
                        .bg(bg)
                        .hover(|s| s.bg(Color::hex(0xFFFFFF).alpha(0.16)))
                        .children_with_response(|ui| {
                            ui.row().fill().center().children(|ui| {
                                ui.icon(ico).size(22).text_color(Color::hex(0xFFFFFF));
                            });
                            if badge > 0 {
                                ui.row()
                                    .px(5)
                                    .h(16)
                                    .rounded_full()
                                    .bg(colors.danger)
                                    .center()
                                    .offset(26, 2)
                                    .children(|ui| {
                                        ui.text(badge.min(99))
                                            .text_size(10.0)
                                            .font_bold()
                                            .text_color(Color::hex(0xFFFFFF));
                                    });
                            }
                        });
                    ui.tooltip(&resp, tip);
                    if resp.clicked() {
                        if self.nav_tab != tab {
                            self.in_chat_search_open = false;
                            self.in_chat_search.clear();
                            self.in_chat_hits.clear();
                            self.in_chat_hit_idx = 0;
                            self.highlighted_msg_id = None;
                        }
                        self.nav_tab = tab;
                        if tab == NavTab::Cloud {
                            let cloud_id = self.engine.cloud_conversation_id();
                            self.switch_conversation(&cloud_id);
                        }
                    }
                }

                ui.spacer();

                let lang_code = match self.engine.settings.language {
                    Language::Vietnamese => "VI",
                    Language::English => "EN",
                };
                let (_, lang_resp) = ui
                    .row()
                    .size(36, 26)
                    .rounded(6)
                    .bg(Color::hex(0xFFFFFF).alpha(0.2))
                    .center()
                    .children_with_response(|ui| {
                        ui.text(lang_code)
                            .text_size(11.5)
                            .font_bold()
                            .text_color(Color::hex(0xFFFFFF));
                    });
                ui.tooltip(
                    &lang_resp,
                    bi(lang, "Đổi Tiếng Việt / English", "Switch Vietnamese / English"),
                );
                if lang_resp.clicked() {
                    self.engine.settings.language = match self.engine.settings.language {
                        Language::Vietnamese => Language::English,
                        Language::English => Language::Vietnamese,
                    };
                    self.engine.refresh_status_banner_for_language();
                    let _ = self.engine.save_settings();
                }

                let theme_ico = match self.engine.settings.theme {
                    AppTheme::Light => IconName::Moon,
                    AppTheme::Dark => IconName::Sun,
                };
                let (_, th_resp) = ui
                    .row()
                    .size(40, 40)
                    .rounded(8)
                    .center()
                    .hover(|s| s.bg(Color::hex(0xFFFFFF).alpha(0.16)))
                    .children_with_response(|ui| {
                        ui.icon(theme_ico).size(20).text_color(Color::hex(0xFFFFFF));
                    });
                ui.tooltip(
                    &th_resp,
                    bi(lang, "Chế độ Sáng / Tối", "Toggle Light / Dark Theme"),
                );
                if th_resp.clicked() {
                    self.engine.settings.theme = match self.engine.settings.theme {
                        AppTheme::Light => AppTheme::Dark,
                        AppTheme::Dark => AppTheme::Light,
                    };
                    ui.set_appearance(match self.engine.settings.theme {
                        AppTheme::Light => Appearance::Light,
                        AppTheme::Dark => Appearance::Dark,
                    });
                    let _ = self.engine.save_settings();
                }

                let (_, set_resp) = ui
                    .row()
                    .size(40, 40)
                    .rounded(8)
                    .center()
                    .hover(|s| s.bg(Color::hex(0xFFFFFF).alpha(0.16)))
                    .children_with_response(|ui| {
                        ui.icon(IconName::Settings)
                            .size(20)
                            .text_color(Color::hex(0xFFFFFF));
                    });
                ui.tooltip(&set_resp, self.engine.i18n.t(lang, "NAV_SETTINGS"));
                if set_resp.clicked() {
                    ui.open_dialog("settings");
                }

                // Logout
                let (_, out_resp) = ui
                    .row()
                    .size(40, 40)
                    .rounded(8)
                    .center()
                    .hover(|s| s.bg(Color::hex(0xFFFFFF).alpha(0.16)))
                    .children_with_response(|ui| {
                        ui.icon(IconName::LogOut)
                            .size(19)
                            .text_color(Color::hex(0xFFFFFF));
                    });
                ui.tooltip(&out_resp, self.engine.i18n.t(lang, "LOGOUT"));
                if out_resp.clicked() {
                    self.perform_logout(ui);
                }
            });

        if open_profile {
            self.modals.open_profile(ui, &self.engine);
        }
    }

    // Sidebar geometry preserved strictly for control-zalo-rust:
    // search-box (190,22), search-result-1 (190,76), search-result-2 (190,102),
    // conv-row-1 (190,145), conv-row-2 (190,200), conv-row-3 (190,255).
    fn render_conversation_sidebar(&mut self, ui: &mut Ui<'_>, colors: &ZaloColors) {
        let lang = self.engine.settings.language;
        let width = if self.compact_mode { 250.0 } else { 300.0 };

        let mut select_req: Option<(String, Option<String>)> = None;
        let mut pin_req: Option<String> = None;
        let mut mute_req: Option<String> = None;
        let mut unread_req: Option<String> = None;
        let mut e2ee_req: Option<String> = None;
        let mut other_req: Option<String> = None;
        let mut hide_req: Option<String> = None;
        let mut unhide_req: Option<String> = None;
        let mut archive_req: Option<String> = None;
        let mut delete_req: Option<String> = None;
        let mut label_assign_req: Option<(String, i32)> = None;
        let mut open_label_mgr = false;
        let mut open_unlock_hidden = false;
        let mut trigger_sync_now = false;
        let mut load_more_stubs = false;

        if self.conv_filter != self.last_conv_filter {
            self.sidebar_stub_limit = 40;
            self.last_conv_filter = self.conv_filter;
        }

        let (visible_convs, hidden_stub_count) = select_visible_sidebar_conversations(
            &self.engine.conversations,
            &self.engine.conv_meta,
            self.conv_filter,
            self.engine.hidden_convs_unlocked,
            self.sidebar_stub_limit,
        );
        let mut conv_avatars: HashMap<String, Bitmap> = HashMap::new();
        for c in &visible_convs {
            if let Some(bmp) = self.resolve_conv_avatar(&c.id, &c.avatar_url, c.is_group, c.is_cloud) {
                conv_avatars.insert(c.id.clone(), bmp);
            }
        }

        ui.column()
            .w(width)
            .h_fill()
            .bg(colors.sidebar_bg)
            .border(1, colors.border)
            .p(10)
            .gap(8)
            .children(|ui| {
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    let search_placeholder = if self.compact_mode {
                        bi(lang, "Tìm (Ctrl+K)", "Search (Ctrl+K)")
                    } else {
                        bi(lang, "Tìm kiếm (Ctrl+K)", "Search (Ctrl+K)")
                    };
                    let search_resp = ui
                        .text_input(&mut self.search_query)
                        .placeholder(search_placeholder)
                        .icon(IconName::Search)
                        .small()
                        .w_fill()
                        .response();
                    if std::mem::take(&mut self.focus_search_requested) {
                        ui.focus(&search_resp);
                    }
                    if search_resp.changed() {
                        self.engine.global_search(&self.search_query.clone());
                    }
                    if ui
                        .button(self.engine.i18n.t(lang, "CREATE_GROUP"))
                        .icon(IconName::UserPlus)
                        .icon_only()
                        .small()
                        .outline()
                        .tooltip(self.engine.i18n.t(lang, "CREATE_GROUP"))
                        .clicked()
                    {
                        ui.open_dialog("create_group");
                    }
                    let sync_lbl = if self.sync_in_progress {
                        bi(lang, "Đang đồng bộ...", "Syncing...")
                    } else {
                        bi(lang, "Đồng bộ", "Sync")
                    };
                    if ui
                        .button(sync_lbl)
                        .icon(IconName::Sync)
                        .small()
                        .outline()
                        .disabled(self.sync_in_progress)
                        .tooltip(bi(lang, "Đồng bộ tin nhắn", "Sync messages"))
                        .clicked()
                    {
                        trigger_sync_now = true;
                    }
                });

                if !self.search_query.trim().is_empty() {
                    let hits = self.engine.search_results.clone();
                    ui.text(format_args!(
                        "{} ({} — {:.0} µs FTS5):",
                        bi(lang, "Kết quả", "Results"),
                        hits.len(),
                        self.engine.perf.search_us
                    ))
                    .text_sm()
                    .text_color(colors.primary);
                    ui.scroll().w_fill().max_h(210).children(|ui| {
                        ui.column().w_fill().gap(3).children(|ui| {
                            for (i, h) in hits.iter().enumerate() {
                                ui.key(i, |ui| {
                                    let ico = match h.kind {
                                        SearchResultKind::Message => IconName::MessageSquare,
                                        SearchResultKind::Conversation => IconName::MessageCircle,
                                        SearchResultKind::Group => IconName::Users,
                                        SearchResultKind::Friend => IconName::User,
                                        SearchResultKind::File => IconName::FileText,
                                        SearchResultKind::Link => IconName::Link,
                                    };
                                    if ui
                                        .button(format!(
                                            "{} — {}",
                                            h.title,
                                            truncate_str(&h.snippet, 24)
                                        ))
                                        .icon(ico)
                                        .ghost()
                                        .small()
                                        .w_fill()
                                        .clicked()
                                    {
                                        let jump_msg = matches!(
                                            h.kind,
                                            SearchResultKind::Message
                                                | SearchResultKind::File
                                                | SearchResultKind::Link
                                        )
                                        .then(|| h.id.clone());
                                        select_req = Some((h.conv_id.clone(), jump_msg));
                                        self.search_query.clear();
                                        self.engine.search_results.clear();
                                    }
                                });
                            }
                        });
                    });
                    ui.separator();
                }

                // Filter bar: strictly 2 compact rows (Row 1 = All / Unread / Groups / More dropdown,
                // Row 2 = single-line compact label pills) so conv-row-1..3 stay dead-center at y=145, 200, 255!
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().w_fill().gap(4).items_center().children(|ui| {
                        let primary_filters = [
                            (
                                ConversationFilter::All,
                                self.engine.i18n.t(lang, "FILTER_ALL").to_string(),
                            ),
                            (
                                ConversationFilter::Unread,
                                self.engine.i18n.t(lang, "FILTER_UNREAD").to_string(),
                            ),
                            (
                                ConversationFilter::Groups,
                                self.engine.i18n.t(lang, "FILTER_GROUPS").to_string(),
                            ),
                        ];
                        for (f, label) in primary_filters {
                            let active = self.conv_filter == f;
                            let btn = ui.button(&label).small();
                            let clicked = if active {
                                btn.primary().clicked()
                            } else {
                                btn.ghost().clicked()
                            };
                            if clicked {
                                self.set_conv_filter(f);
                            }
                        }

                        ui.spacer();

                        let extra_active = matches!(
                            self.conv_filter,
                            ConversationFilter::Focused
                                | ConversationFilter::Other
                                | ConversationFilter::Archived
                                | ConversationFilter::Hidden
                        );
                        let extra_btn = ui
                            .button(bi(lang, "Khác", "More"))
                            .icon(IconName::Filter)
                            .icon_only()
                            .small()
                            .tooltip(bi(
                                lang,
                                "Ưu tiên / Khác / Lưu trữ / Ẩn / Quản lý thẻ",
                                "Focused / Other / Archived / Hidden / Labels",
                            ));
                        let extra_resp = if extra_active {
                            extra_btn.primary().response()
                        } else {
                            extra_btn.ghost().response()
                        };
                        ui.dropdown_menu(&extra_resp).children(|ui| {
                            if ui
                                .menu_item(self.engine.i18n.t(lang, "FILTER_FOCUSED"))
                                .icon(IconName::Inbox)
                                .clicked()
                            {
                                self.set_conv_filter(ConversationFilter::Focused);
                            }
                            if ui
                                .menu_item(self.engine.i18n.t(lang, "FILTER_OTHER"))
                                .icon(IconName::Folder)
                                .clicked()
                            {
                                self.set_conv_filter(ConversationFilter::Other);
                            }
                            if ui
                                .menu_item(self.engine.i18n.t(lang, "FILTER_ARCHIVED"))
                                .icon(IconName::Archive)
                                .clicked()
                            {
                                self.set_conv_filter(ConversationFilter::Archived);
                            }
                            if ui
                                .menu_item(self.engine.i18n.t(lang, "FILTER_HIDDEN"))
                                .icon(IconName::EyeOff)
                                .clicked()
                            {
                                if self.engine.hidden_convs_unlocked {
                                    self.set_conv_filter(ConversationFilter::Hidden);
                                } else {
                                    open_unlock_hidden = true;
                                }
                            }
                            if !self.engine.labels.is_empty() {
                                ui.menu_separator();
                                for lbl in self.engine.labels.clone() {
                                    if ui
                                        .menu_item(format!("{} {}", bi(lang, "Thẻ:", "Label:"), lbl.name))
                                        .icon(IconName::Tag)
                                        .clicked()
                                    {
                                        self.set_conv_filter(ConversationFilter::Label(lbl.id));
                                    }
                                }
                            }
                            ui.menu_separator();
                            if ui
                                .menu_item(bi(lang, "Tin nhắn đánh dấu sao", "Starred Messages"))
                                .icon(IconName::Star)
                                .clicked()
                            {
                                ui.open_dialog("starred_msgs");
                            }
                            if ui
                                .menu_item(bi(lang, "Quản lý thẻ phân loại...", "Manage Labels..."))
                                .icon(IconName::Tag)
                                .clicked()
                            {
                                open_label_mgr = true;
                            }
                        });
                    });

                    if !self.engine.labels.is_empty() {
                        let all_labels = self.engine.labels.clone();
                        let max_pills = if self.compact_mode { 2 } else { 3 };
                        let pill_max_w = if self.compact_mode { 88.0 } else { 82.0 };
                        ui.row().w_fill().gap(4).items_center().overflow_hidden().children(|ui| {
                            for lbl in all_labels.iter().take(max_pills) {
                                let c = color_from_rgb(lbl.color_rgb);
                                let active =
                                    self.conv_filter == ConversationFilter::Label(lbl.id);
                                let (_, r) = ui
                                    .row()
                                    .max_w(pill_max_w)
                                    .px(6)
                                    .py(2)
                                    .gap(4)
                                    .rounded_full()
                                    .items_center()
                                    .overflow_hidden()
                                    .bg(if active { c } else { colors.surface })
                                    .children_with_response(|ui| {
                                        if !active {
                                            status_dot(ui, c, 6.5);
                                        }
                                        ui.text(&lbl.name)
                                            .text_size(11.0)
                                            .truncate()
                                            .text_color(if active {
                                                Color::hex(0xFFFFFF)
                                            } else {
                                                colors.text_primary
                                            });
                                    });
                                if r.clicked() {
                                    self.set_conv_filter(ConversationFilter::Label(lbl.id));
                                }
                            }
                            if all_labels.len() > max_pills {
                                let (_, more_lbl) = ui
                                    .row()
                                    .px(5)
                                    .py(2)
                                    .rounded_full()
                                    .bg(colors.surface)
                                    .children_with_response(|ui| {
                                        ui.text(format!("+{}", all_labels.len() - max_pills))
                                            .text_size(10.5)
                                            .muted();
                                    });
                                if more_lbl.clicked() {
                                    open_label_mgr = true;
                                }
                            }
                        });
                    }
                });

                ui.separator();

                // Conversation list
                let active_id = self.engine.active_conv_id.clone();
                let labels_snapshot = self.engine.labels.clone();

                ui.scroll().fill().children(|ui| {
                    ui.column().w_fill().gap(3).children(|ui| {
                        for c in visible_convs {
                            let meta = self.engine.conv_meta.get(&c.id).cloned().unwrap_or_default();
                            let selected = active_id.as_deref() == Some(c.id.as_str());
                            let is_dark = self.engine.settings.theme == AppTheme::Dark;
                            let row_bg = if selected {
                                if is_dark {
                                    colors.primary.alpha(0.26)
                                } else {
                                    colors.bubble_out
                                }
                            } else {
                                Color::hex(0x000000).alpha(0.0)
                            };
                            let pin_color = if selected && is_dark {
                                colors.link_text
                            } else {
                                colors.primary
                            };
                            let ava_bmp = conv_avatars.get(&c.id);

                            ui.key(&c.id, |ui| {
                                let (_, resp) = ui
                                    .row()
                                    .w_fill()
                                    .p(8)
                                    .gap(10)
                                    .rounded(8)
                                    .items_center()
                                    .bg(row_bg)
                                    .hover(|s| {
                                        if !selected {
                                            s.bg(colors.surface)
                                        } else {
                                            s
                                        }
                                    })
                                    .children_with_response(|ui| {
                                        zalo_avatar_with_bitmap(
                                            ui,
                                            &c.id,
                                            &c.title,
                                            40.0,
                                            c.is_online,
                                            c.is_cloud,
                                            ava_bmp,
                                            colors,
                                        );
                                        ui.column().w_fill().gap(3).children(|ui| {
                                            ui.row().w_fill().gap(4).items_center().children(|ui| {
                                                if c.pinned {
                                                    ui.icon(IconName::Pin)
                                                        .size(12)
                                                        .text_color(pin_color);
                                                }
                                                if c.e2ee_enabled {
                                                    ui.icon(IconName::Lock)
                                                        .size(12)
                                                        .text_color(colors.e2ee);
                                                }
                                                if let Some(lid) = c.label_id {
                                                    if let Some(lbl) = labels_snapshot.iter().find(|l| l.id == lid) {
                                                        status_dot(ui, color_from_rgb(lbl.color_rgb), 7.0);
                                                    }
                                                }
                                                ui.text(&c.title)
                                                    .font_semibold()
                                                    .truncate()
                                                    .w_fill();
                                                ui.text(format_short_time(c.last_message_time_ms))
                                                    .text_size(11.0)
                                                    .muted();
                                            });
                                            ui.row().w_fill().gap(6).items_center().children(|ui| {
                                                let preview = if !c.typing_users.is_empty() {
                                                    self.engine.i18n.t(lang, "TYPING").to_string()
                                                } else if !selected && !c.draft_text.trim().is_empty() {
                                                    format!(
                                                        "[{}] {}",
                                                        bi(lang, "Nháp", "Draft"),
                                                        c.draft_text.trim()
                                                    )
                                                } else {
                                                    c.last_message_preview.clone()
                                                };
                                                if !c.typing_users.is_empty() {
                                                    ui.text(preview)
                                                        .text_sm()
                                                        .truncate()
                                                        .w_fill()
                                                        .text_color(colors.primary);
                                                } else if !selected && !c.draft_text.trim().is_empty() {
                                                    ui.text(preview)
                                                        .text_sm()
                                                        .truncate()
                                                        .w_fill()
                                                        .text_color(colors.danger);
                                                } else if c.unread_count == 0 {
                                                    ui.text(preview).text_sm().truncate().w_fill().muted();
                                                } else {
                                                    ui.text(preview).text_sm().truncate().w_fill();
                                                }
                                                if c.muted {
                                                    ui.icon(IconName::BellOff)
                                                        .size(13)
                                                        .text_color(colors.text_secondary);
                                                }
                                                if c.unread_count > 0 {
                                                    ui.row()
                                                        .px(6)
                                                        .h(18)
                                                        .rounded_full()
                                                        .bg(colors.danger)
                                                        .center()
                                                        .children(|ui| {
                                                            ui.text(c.unread_count)
                                                                .text_size(10.5)
                                                                .font_bold()
                                                                .text_color(Color::hex(0xFFFFFF));
                                                        });
                                                }
                                            });
                                        });
                                    });

                                if resp.clicked() {
                                    select_req = Some((c.id.clone(), None));
                                }

                                ui.context_menu(&resp).children(|ui| {
                                    if ui
                                        .menu_item(if c.pinned {
                                            self.engine.i18n.t(lang, "UNPIN")
                                        } else {
                                            self.engine.i18n.t(lang, "PIN")
                                        })
                                        .icon(IconName::Pin)
                                        .clicked()
                                    {
                                        pin_req = Some(c.id.clone());
                                    }
                                    if ui
                                        .menu_item(if c.muted {
                                            self.engine.i18n.t(lang, "UNMUTE")
                                        } else {
                                            self.engine.i18n.t(lang, "MUTE")
                                        })
                                        .icon(if c.muted { IconName::Bell } else { IconName::BellOff })
                                        .clicked()
                                    {
                                        mute_req = Some(c.id.clone());
                                    }
                                    if ui
                                        .menu_item(if c.unread_count > 0 || meta.unread_marked {
                                            self.engine.i18n.t(lang, "MARK_READ")
                                        } else {
                                            self.engine.i18n.t(lang, "MARK_UNREAD")
                                        })
                                        .icon(IconName::Mail)
                                        .clicked()
                                    {
                                        unread_req = Some(c.id.clone());
                                    }
                                    if ui
                                        .menu_item(if c.e2ee_enabled {
                                            bi(lang, "Tắt Signal E2EE", "Disable Signal E2EE")
                                        } else {
                                            bi(lang, "Bật Signal E2EE", "Enable Signal E2EE")
                                        })
                                        .icon(IconName::Lock)
                                        .clicked()
                                    {
                                        e2ee_req = Some(c.id.clone());
                                    }
                                    if ui
                                        .menu_item(if meta.is_other_tab {
                                            bi(lang, "Chuyển sang Ưu tiên", "Move to Focused")
                                        } else {
                                            bi(lang, "Chuyển sang Khác", "Move to Other")
                                        })
                                        .icon(IconName::Folder)
                                        .clicked()
                                    {
                                        other_req = Some(c.id.clone());
                                    }
                                    ui.menu_separator();
                                    for lbl in &labels_snapshot {
                                        let has = c.label_id == Some(lbl.id)
                                            || meta.label_ids.contains(&lbl.id);
                                        if ui
                                            .menu_item(format!(
                                                "{} {}",
                                                if has { "✓" } else { " " },
                                                lbl.name
                                            ))
                                            .icon(IconName::Tag)
                                            .clicked()
                                        {
                                            label_assign_req = Some((c.id.clone(), lbl.id));
                                        }
                                    }
                                    ui.menu_separator();
                                    if meta.hidden {
                                        if ui
                                            .menu_item(bi(lang, "Bỏ ẩn trò chuyện", "Unhide chat"))
                                            .icon(IconName::Eye)
                                            .clicked()
                                        {
                                            unhide_req = Some(c.id.clone());
                                        }
                                    } else if ui
                                        .menu_item(self.engine.i18n.t(lang, "HIDE_CHAT"))
                                        .icon(IconName::EyeOff)
                                        .clicked()
                                    {
                                        hide_req = Some(c.id.clone());
                                    }
                                    if ui
                                        .menu_item(if c.archived {
                                            bi(lang, "Bỏ lưu trữ", "Unarchive")
                                        } else {
                                            self.engine.i18n.t(lang, "ARCHIVE")
                                        })
                                        .icon(IconName::Archive)
                                        .clicked()
                                    {
                                        archive_req = Some(c.id.clone());
                                    }
                                    if !c.is_cloud
                                        && ui
                                            .menu_item(bi(lang, "Xóa hội thoại", "Delete conversation"))
                                            .icon(IconName::Trash)
                                            .danger()
                                            .clicked()
                                    {
                                        delete_req = Some(c.id.clone());
                                    }
                                });
                            });
                        }
                        if hidden_stub_count > 0 {
                            ui.row().w_fill().justify_center().py(4).children(|ui| {
                                if ui
                                    .button(format!(
                                        "{} (+{hidden_stub_count})",
                                        bi(lang, "Hiển thị thêm", "Show more")
                                    ))
                                    .small()
                                    .ghost()
                                    .clicked()
                                {
                                    load_more_stubs = true;
                                }
                            });
                        }
                    });
                });
            });

        if trigger_sync_now {
            self.request_message_sync_action(ui);
        }
        if load_more_stubs {
            self.sidebar_stub_limit += 60;
        }

        if let Some((id, jump_mid)) = select_req {
            self.switch_conversation(&id);
            if let Some(mid) = jump_mid {
                self.highlighted_msg_id = Some(mid);
            }
        }
        if let Some(id) = pin_req {
            self.toggle_conv_pin_and_sync(&id);
        }
        if let Some(id) = mute_req {
            self.toggle_conv_mute_and_sync(&id);
        }
        if let Some(id) = unread_req {
            self.toggle_mark_unread_and_sync(&id);
        }
        if let Some(id) = e2ee_req {
            self.engine.toggle_conv_e2ee(&id);
        }
        if let Some(id) = other_req {
            self.engine.toggle_other_tab(&id);
        }
        if let Some((cid, lid)) = label_assign_req {
            let _ = self.engine.toggle_conv_label(&cid, lid);
            self.sync_conv_labels_live();
        }
        if let Some(id) = hide_req {
            self.modals.open_hidden_pin(ui, HiddenPinMode::HideConv(id));
        }
        if let Some(id) = unhide_req {
            let _ = self.engine.unhide_conv(&id);
            if self.is_live_session() {
                let api = self.engine.api.clone();
                let is_group = self
                    .engine
                    .conversations
                    .iter()
                    .find(|c| c.id == id)
                    .is_some_and(|c| c.is_group);
                self.rt.spawn(async move {
                    let _ = api
                        .update_hidden_convs(
                            &[],
                            &[json!({ "thread_id": id, "is_group": if is_group { 1 } else { 0 } })],
                        )
                        .await;
                });
            }
        }
        if let Some(id) = archive_req {
            self.toggle_archive_conv_and_sync(&id);
        }
        if let Some(id) = delete_req {
            self.delete_conv_and_sync(&id);
        }
        if open_label_mgr {
            ui.open_dialog("manage_labels");
        }
        if open_unlock_hidden {
            if self.engine.settings.hidden_chat_pin_hash.is_empty() {
                self.modals.open_hidden_pin(ui, HiddenPinMode::SetPin);
            } else {
                self.modals.open_hidden_pin(ui, HiddenPinMode::UnlockHidden);
            }
        }
    }

    fn ingest_friend_requests_value(&mut self, raw: &Value, is_incoming: bool) {
        let data = &raw["data"];
        let arr = if is_incoming {
            data["recommItems"].as_array().or_else(|| data.as_array())
        } else {
            data["requestedList"]
                .as_array()
                .or_else(|| data["list"].as_array())
                .or_else(|| data["items"].as_array())
                .or_else(|| data["recommItems"].as_array())
                .or_else(|| data.as_array())
        };
        let Some(items) = arr else {
            return;
        };
        for item in items {
            let info = item.get("dataInfo").unwrap_or(item);
            if is_incoming {
                let recomm_type = item
                    .get("recommType")
                    .or_else(|| info.get("recommType"))
                    .and_then(|v| v.as_i64());
                if recomm_type.is_some_and(|t| t != 2) {
                    continue;
                }
            }
            let uid = info["userId"]
                .as_str()
                .map(str::to_string)
                .or_else(|| info["userId"].as_i64().map(|n| n.to_string()))
                .or_else(|| info["uid"].as_str().map(str::to_string))
                .or_else(|| info["uid"].as_i64().map(|n| n.to_string()))
                .or_else(|| info["toUid"].as_str().map(str::to_string))
                .or_else(|| info["toUid"].as_i64().map(|n| n.to_string()))
                .unwrap_or_default();
            if uid.is_empty() {
                continue;
            }
            let name =
                first_non_empty_str(info, &["displayName", "zaloName", "dName"]).unwrap_or(&uid);
            let msg =
                first_non_empty_str(info, &["fReqMessage", "message"]).unwrap_or("Kết bạn Zalo!");
            let avatar = first_non_empty_str(info, &["avatar", "avt"])
                .unwrap_or_default()
                .to_string();
            if self
                .engine
                .add_friend_local_or_request(&uid, name, "", msg, is_incoming)
                .is_ok()
                && !avatar.is_empty()
            {
                if let Some(req) = self
                    .engine
                    .friend_requests
                    .iter_mut()
                    .find(|r| r.user_id == uid)
                {
                    req.avatar_url = avatar;
                    let _ = self.engine.storage.upsert_friend_request(req);
                }
            }
        }
    }
}

pub(crate) fn apply_initial_tab_selection(engine: &mut ZaloEngine, tab: NavTab) {
    if tab == NavTab::Cloud && engine.is_logged_in() {
        let cloud_id = engine.cloud_conversation_id();
        let _ = engine.select_conversation(&cloud_id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetrySendKind {
    Text,
    Photo,
    File,
    Voice,
    Gif,
    Sticker,
}

pub(crate) fn classify_retry_kind(msg: &Message) -> RetrySendKind {
    match msg.msg_type {
        msg_type::PHOTO | msg_type::DOODLE | msg_type::PHOTO_2 | msg_type::PHOTO_GROUP => {
            RetrySendKind::Photo
        }
        msg_type::FILE | msg_type::VIDEO | msg_type::FOLDER => RetrySendKind::File,
        msg_type::VOICE => RetrySendKind::Voice,
        msg_type::GIF => RetrySendKind::Gif,
        msg_type::STICKER
        | msg_type::STICKER_2
        | msg_type::AI_STICKER
        | msg_type::FSS_STICKER
        | msg_type::NATIVE_STICKER
        | msg_type::PHOTO_STICKER
        | msg_type::STICKER_SET
        | msg_type::STICKER_GROUP => RetrySendKind::Sticker,
        _ => RetrySendKind::Text,
    }
}

pub(crate) fn parse_api_error_code(v: &Value) -> i64 {
    match v.get("error_code") {
        Some(code) => code
            .as_i64()
            .or_else(|| code.as_u64().map(|n| n as i64))
            .or_else(|| code.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            .unwrap_or(-1),
        None => -1,
    }
}

pub(crate) fn avatar_disk_cache_path(data_dir: &Path, url: &str) -> PathBuf {
    let digest = zalo_protocol::crypto::sha256_hex(url.trim().as_bytes());
    data_dir
        .join("cache")
        .join("avatars")
        .join(format!("{}.bin", &digest[..32]))
}

pub(crate) fn conversation_has_sidebar_activity(c: &Conversation) -> bool {
    c.is_cloud
        || c.pinned
        || c.last_message_time_ms > 0
        || !c.last_message_preview.is_empty()
        || !c.draft_text.trim().is_empty()
        || c.unread_count > 0
}

pub(crate) fn select_visible_sidebar_conversations(
    convs: &[Conversation],
    conv_meta: &HashMap<String, ConversationMeta>,
    filter: ConversationFilter,
    hidden_unlocked: bool,
    stub_limit: usize,
) -> (Vec<Conversation>, usize) {
    let mut active: Vec<&Conversation> = Vec::new();
    let mut stubs: Vec<&Conversation> = Vec::with_capacity(stub_limit.min(convs.len()));
    let mut total_stubs = 0usize;
    for c in convs {
        let meta = conv_meta.get(&c.id);
        let hidden = meta.is_some_and(|m| m.hidden);
        let is_other_tab = meta.is_some_and(|m| m.is_other_tab);
        let unread_marked = meta.is_some_and(|m| m.unread_marked);
        let matches = match filter {
            ConversationFilter::All => !c.archived && !hidden,
            ConversationFilter::Focused => !c.archived && !hidden && !is_other_tab,
            ConversationFilter::Other => !c.archived && !hidden && is_other_tab,
            ConversationFilter::Unread => !hidden && (c.unread_count > 0 || unread_marked),
            ConversationFilter::Groups => !hidden && c.is_group,
            ConversationFilter::Archived => !hidden && c.archived,
            ConversationFilter::Hidden => hidden_unlocked && hidden,
            ConversationFilter::Label(lid) => {
                !hidden
                    && (c.label_id == Some(lid)
                        || meta.is_some_and(|m| m.label_ids.contains(&lid)))
            }
        };
        if !matches {
            continue;
        }
        if conversation_has_sidebar_activity(c) {
            active.push(c);
        } else {
            total_stubs += 1;
            if stubs.len() < stub_limit {
                stubs.push(c);
            }
        }
    }
    let hidden_stub_count = total_stubs.saturating_sub(stub_limit);
    let mut out = Vec::with_capacity(active.len() + stubs.len());
    out.extend(active.into_iter().cloned());
    out.extend(stubs.into_iter().cloned());
    (out, hidden_stub_count)
}

pub(crate) fn first_non_empty_str<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(s) = val.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

pub(crate) fn check_api_response_ok(res: anyhow::Result<Value>) -> Result<Value, String> {
    match res {
        Ok(v) => {
            let code = parse_api_error_code(&v);
            if code == 0 {
                Ok(v)
            } else {
                let msg = first_non_empty_str(&v, &["error_message", "error_message_localize"])
                    .unwrap_or("API error");
                Err(format!("{msg} (error_code={code})"))
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn format_pinned_conv_wire_id(conv_id: &str, is_group: bool) -> String {
    if is_group {
        if conv_id.starts_with(limits::GROUPID_PREFIX) {
            conv_id.to_string()
        } else {
            format!("{}{conv_id}", limits::GROUPID_PREFIX)
        }
    } else if conv_id.starts_with('u')
        && conv_id.len() > 1
        && conv_id[1..].chars().all(|c| c.is_ascii_digit())
    {
        conv_id.to_string()
    } else {
        format!("u{conv_id}")
    }
}

pub(crate) fn normalize_remote_media_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("//") {
        if rest.is_empty() {
            None
        } else {
            Some(format!("https://{rest}"))
        }
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub(crate) fn image_retry_delay(failures: u8) -> Option<Duration> {
    match failures {
        0 => Some(Duration::ZERO),
        1 => Some(Duration::from_secs(15)),
        2 => Some(Duration::from_secs(60)),
        3 => Some(Duration::from_secs(300)),
        _ => None,
    }
}

pub(crate) fn should_skip_failed_image(
    failed_images: &HashMap<String, (Instant, u8)>,
    key: &str,
    now: Instant,
) -> bool {
    let Some(&(failed_at, failures)) = failed_images.get(key) else {
        return false;
    };
    match image_retry_delay(failures) {
        Some(delay) => now.saturating_duration_since(failed_at) < delay,
        None => true,
    }
}

pub(crate) fn claim_coalesced_wake(pending: &AtomicBool) -> bool {
    pending
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

fn wake_coalesced(pending: &AtomicBool, waker: &Option<Waker>) {
    if claim_coalesced_wake(pending) {
        if let Some(w) = waker {
            w.wake();
        }
    }
}

async fn write_file_atomic(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("ava"),
        std::process::id(),
        ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = dest.with_file_name(tmp_name);
    tokio::fs::write(&tmp_path, bytes).await?;
    if let Err(e) = tokio::fs::rename(&tmp_path, dest).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(e);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncToastKind {
    Success,
    Warning,
    Error,
}

pub(crate) fn format_live_sync_loaded_toast(
    friends_ok: bool,
    groups_ok: bool,
    fc: usize,
    gc: usize,
    lang: Language,
) -> Option<(String, SyncToastKind)> {
    match (friends_ok, groups_ok) {
        (false, false) => Some((
            bi(
                lang,
                "Đồng bộ bạn bè & nhóm thất bại — kiểm tra kết nối hoặc đăng nhập lại.",
                "Failed to sync friends & groups — check connection or sign in again.",
            )
            .to_string(),
            SyncToastKind::Error,
        )),
        (true, false) => Some((
            format!(
                "{} {fc} {} ({})",
                bi(lang, "Đã đồng bộ", "Synced"),
                bi(lang, "bạn bè", "friends"),
                bi(lang, "lỗi đồng bộ danh sách nhóm", "failed to sync groups")
            ),
            SyncToastKind::Warning,
        )),
        (false, true) => Some((
            format!(
                "{} {gc} {} ({})",
                bi(lang, "Đã đồng bộ", "Synced"),
                bi(lang, "nhóm", "groups"),
                bi(lang, "lỗi đồng bộ danh sách bạn bè", "failed to sync friends")
            ),
            SyncToastKind::Warning,
        )),
        (true, true) if fc > 0 || gc > 0 => Some((
            format!(
                "{} {fc} {} & {gc} {}!",
                bi(lang, "Đã đồng bộ", "Synced"),
                bi(lang, "bạn bè", "friends"),
                bi(lang, "nhóm", "groups")
            ),
            SyncToastKind::Success,
        )),
        (true, true) => None,
    }
}

pub(crate) fn format_sync_completed_toast(
    succeeded: usize,
    failed: usize,
    manual: bool,
    summary: &str,
    lang: Language,
) -> Option<(String, SyncToastKind)> {
    if succeeded == 0 && failed > 0 {
        Some((
            format!("{}: {summary}", bi(lang, "Đồng bộ thất bại", "Sync failed")),
            SyncToastKind::Error,
        ))
    } else if failed > 0 {
        Some((
            format!(
                "{} ({succeeded} {}, {failed} {})",
                bi(lang, "Đồng bộ hoàn tất một phần", "Sync partially completed"),
                bi(lang, "thành công", "ok"),
                bi(lang, "lỗi", "failed")
            ),
            SyncToastKind::Warning,
        ))
    } else if manual {
        Some((summary.to_string(), SyncToastKind::Success))
    } else {
        None
    }
}

fn is_newer_numeric_msg_id(candidate: &str, existing: &str) -> bool {
    (candidate.len(), candidate) > (existing.len(), existing)
}

pub(crate) fn build_preload_thread_msg_ids(
    conversations: &[Conversation],
    db_latest: &[(String, String)],
    mem_msgs: &HashMap<String, Vec<Message>>,
) -> HashMap<String, String> {
    let conv_flags: HashMap<&str, (bool, bool)> = conversations
        .iter()
        .map(|c| (c.id.as_str(), (c.is_group, c.is_cloud)))
        .collect();
    let mut out: HashMap<String, String> = HashMap::new();

    let mut insert_candidate = |conv_id: &str, msg_id: &str| {
        if msg_id.is_empty() || !msg_id.chars().all(|ch| ch.is_ascii_digit()) {
            return;
        }
        let (is_group, is_cloud) = conv_flags.get(conv_id).copied().unwrap_or_else(|| {
            (
                conv_id.starts_with(limits::GROUPID_PREFIX),
                conv_id == "cloud_of_me",
            )
        });
        if is_cloud || conv_id == "cloud_of_me" {
            return;
        }
        let key = if is_group {
            format!("{}_1", conv_id.trim_start_matches(limits::GROUPID_PREFIX))
        } else {
            format!("{}_0", conv_id)
        };
        match out.get(&key) {
            Some(existing) if !is_newer_numeric_msg_id(msg_id, existing) => {}
            _ => {
                out.insert(key, msg_id.to_string());
            }
        }
    };

    for (conv_id, msg_id) in db_latest {
        insert_candidate(conv_id, msg_id);
    }
    for (conv_id, msgs) in mem_msgs {
        if let Some(latest_id) = msgs
            .iter()
            .rev()
            .find(|m| !m.msg_id.is_empty() && m.msg_id.chars().all(|ch| ch.is_ascii_digit()))
            .map(|m| m.msg_id.as_str())
        {
            insert_candidate(conv_id, latest_id);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub(crate) struct LocalGroupHydration {
    pub version: i64,
    pub name: String,
    pub members_hydrated: bool,
}

impl LocalGroupHydration {
    pub(crate) fn from_group(g: &Group) -> Self {
        Self {
            version: g.version,
            name: g.name.clone(),
            members_hydrated: group_has_hydrated_members(g),
        }
    }

    pub(crate) fn needs_hydration(&self, server_ver: i64) -> bool {
        zalo_core::is_placeholder_group_name(&self.name)
            || !self.members_hydrated
            || self.version != server_ver
    }
}

pub(crate) fn group_has_hydrated_members(g: &Group) -> bool {
    !g.members.is_empty()
        && g.members.iter().any(|m| {
            let dn = m.display_name.trim();
            !dn.is_empty() && dn != m.user_id && !dn.chars().all(|c| c.is_ascii_digit())
        })
}

pub(crate) fn build_stale_group_ver_batches(
    server_grid_ver_map: &HashMap<String, i64>,
    local_groups: &HashMap<String, LocalGroupHydration>,
    chunk_size: usize,
) -> Vec<HashMap<String, i64>> {
    let mut stale_ids: Vec<String> = server_grid_ver_map
        .iter()
        .filter_map(|(raw_gid, &server_ver)| {
            let is_stale = match local_groups.get(raw_gid) {
                None => true,
                Some(st) => st.needs_hydration(server_ver),
            };
            is_stale.then(|| raw_gid.clone())
        })
        .collect();
    stale_ids.sort();
    let cap = chunk_size.clamp(1, 100);
    stale_ids
        .chunks(cap)
        .map(|chunk| chunk.iter().map(|gid| (gid.clone(), 0i64)).collect())
        .collect()
}

fn collect_group_mem_ver_tokens(
    details: &Value,
    cached_uids: &HashSet<String>,
    max_tokens: usize,
    seen_tokens: &mut HashSet<String>,
    out_tokens: &mut Vec<String>,
    uid_to_groups: &mut HashMap<String, Vec<String>>,
) {
    let Some(map) = details
        .get("data")
        .and_then(|d| d.get("gridInfoMap"))
        .or_else(|| details.get("gridInfoMap"))
        .and_then(|m| m.as_object())
    else {
        return;
    };

    let mut group_entries: Vec<(&String, &Value)> = map.iter().collect();
    group_entries.sort_by(|a, b| a.0.cmp(b.0));

    let mut per_group_uncached: Vec<Vec<String>> = Vec::with_capacity(group_entries.len());

    for (raw_gid, info) in group_entries {
        let Some(arr) = info.get("memVerList").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut group_uids: Vec<String> = Vec::new();
        let mut group_seen: HashSet<String> = HashSet::new();
        for entry in arr {
            let token = entry
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_default();
            if token.is_empty() {
                continue;
            }
            let uid = match token.rsplit_once('_') {
                Some((prefix, ver))
                    if !prefix.is_empty() && ver.chars().all(|c| c.is_ascii_digit()) =>
                {
                    prefix.to_string()
                }
                _ => token,
            };
            let gids = uid_to_groups.entry(uid.clone()).or_default();
            if !gids.iter().any(|g| g == raw_gid) {
                gids.push(raw_gid.clone());
            }
            if !cached_uids.contains(&uid) && group_seen.insert(uid.clone()) {
                group_uids.push(uid);
            }
        }
        if !group_uids.is_empty() {
            per_group_uncached.push(group_uids);
        }
    }

    for uids in &per_group_uncached {
        for uid in uids.iter().take(4) {
            if out_tokens.len() >= max_tokens {
                return;
            }
            let zero_token = format!("{uid}_0");
            if seen_tokens.insert(zero_token.clone()) {
                out_tokens.push(zero_token);
            }
        }
    }

    for uids in &per_group_uncached {
        for uid in uids.iter().skip(4) {
            if out_tokens.len() >= max_tokens {
                return;
            }
            let zero_token = format!("{uid}_0");
            if seen_tokens.insert(zero_token.clone()) {
                out_tokens.push(zero_token);
            }
        }
    }
}

pub(crate) fn split_profiles_by_group(
    raw: &Value,
    uid_to_groups: &HashMap<String, Vec<String>>,
) -> Vec<(String, Value)> {
    let parsed_data: Value;
    let raw_data = raw.get("data").unwrap_or(raw);
    let data = if let Some(s) = raw_data.as_str() {
        parsed_data = serde_json::from_str::<Value>(s).unwrap_or(Value::Null);
        &parsed_data
    } else {
        raw_data
    };
    let Some(profiles_val) = data.get("profiles").or_else(|| raw.get("profiles")) else {
        return Vec::new();
    };

    let mut per_group: HashMap<String, serde_json::Map<String, Value>> = HashMap::new();
    let mut assign = |uid: String, profile_val: &Value| {
        if let Some(gids) = uid_to_groups.get(&uid) {
            for gid in gids {
                per_group
                    .entry(gid.clone())
                    .or_default()
                    .insert(uid.clone(), profile_val.clone());
            }
        }
    };

    if let Some(obj) = profiles_val.as_object() {
        for (k, v) in obj {
            if !v.is_object() {
                continue;
            }
            let uid = v["id"]
                .as_str()
                .or_else(|| v["uid"].as_str())
                .or_else(|| v["userId"].as_str())
                .map(str::to_string)
                .or_else(|| v["id"].as_i64().map(|n| n.to_string()))
                .or_else(|| v["uid"].as_i64().map(|n| n.to_string()))
                .unwrap_or_else(|| k.clone());
            assign(uid, v);
        }
    } else if let Some(arr) = profiles_val.as_array() {
        for v in arr {
            if !v.is_object() {
                continue;
            }
            let uid = v["id"]
                .as_str()
                .or_else(|| v["uid"].as_str())
                .or_else(|| v["userId"].as_str())
                .map(str::to_string)
                .or_else(|| v["id"].as_i64().map(|n| n.to_string()))
                .or_else(|| v["uid"].as_i64().map(|n| n.to_string()))
                .unwrap_or_default();
            if !uid.is_empty() {
                assign(uid, v);
            }
        }
    }

    let mut out: Vec<(String, Value)> = per_group
        .into_iter()
        .map(|(gid, profs)| (gid, json!({ "data": { "profiles": profs } })))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn extract_server_msg_id(v: &Value) -> String {
    let data = v.get("data").unwrap_or(v);
    for key in ["msgId", "globalMsgId", "msg_id"] {
        if let Some(field) = data.get(key) {
            if let Some(s) = field.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            } else if let Some(n) = field.as_i64() {
                return n.to_string();
            } else if let Some(n) = field.as_u64() {
                return n.to_string();
            }
        }
    }
    String::new()
}

pub(crate) fn emit_live_send_result(
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    conv_id: String,
    local_msg_id: String,
    res: anyhow::Result<Value>,
) {
    match res {
        Ok(v) => {
            let code = parse_api_error_code(&v);
            if code == 0 {
                let srv_id = extract_server_msg_id(&v);
                if !srv_id.is_empty() {
                    let _ = tx.send(AsyncEvent::MessageSendConfirmed {
                        conv_id,
                        local_msg_id,
                        server_msg_id: srv_id,
                    });
                }
            } else {
                let msg = first_non_empty_str(&v, &["error_message", "error_message_localize"])
                    .unwrap_or("Send failed");
                let reason = format!("{msg} (error_code={code})");
                warn!("Live send failed (conv_id={conv_id}, msg_id={local_msg_id}): {reason}");
                let _ = tx.send(AsyncEvent::MessageSendFailed {
                    conv_id,
                    msg_id: local_msg_id,
                    reason,
                });
            }
        }
        Err(e) => {
            let reason = e.to_string();
            warn!("Live send error (conv_id={conv_id}, msg_id={local_msg_id}): {reason}");
            let _ = tx.send(AsyncEvent::MessageSendFailed {
                conv_id,
                msg_id: local_msg_id,
                reason,
            });
        }
    }
}

pub(crate) fn build_seen_v2_payload(
    conv_id: &str,
    is_group: bool,
    is_cloud: bool,
    my_uid: &str,
    last_msg: &Message,
) -> Option<Value> {
    if is_cloud {
        return None;
    }
    let dest_id = if is_group {
        conv_id.trim_start_matches(limits::GROUPID_PREFIX)
    } else if last_msg.from_uid == my_uid {
        conv_id
    } else {
        my_uid
    };
    let sender_id = if last_msg.from_uid.is_empty() {
        conv_id
    } else {
        last_msg.from_uid.as_str()
    };
    let entry = json!({
        "cmi": last_msg.cli_msg_id,
        "gmi": last_msg.msg_id,
        "si": sender_id,
        "di": dest_id,
        "mt": last_msg.msg_type.to_string(),
        "st": 0,
        "at": 0,
        "cmd": 0,
        "ts": last_msg.timestamp_ms,
    });
    let inner = if is_group {
        json!({
            "data": [entry],
            "grid": conv_id.trim_start_matches(limits::GROUPID_PREFIX),
        })
    } else {
        json!({
            "data": [entry],
            "senderId": conv_id,
        })
    };
    let serialized = serde_json::to_string(&inner).ok()?;
    Some(json!({ "msgInfos": serialized }))
}

fn json_val_to_i32(v: &Value) -> Option<i32> {
    v.as_i64()
        .map(|n| n as i32)
        .or_else(|| v.as_str().and_then(|s| s.parse::<i32>().ok()))
}

pub(crate) fn extract_sticker_image_url(v: &Value) -> Option<String> {
    let data = v.get("data").unwrap_or(v);
    let candidate = if let Some(arr) = data.as_array() {
        arr.first().unwrap_or(data)
    } else {
        data
    };
    for key in ["stickerWebpUrl", "stickerUrl", "stickerSpriteUrl", "url"] {
        if let Some(u) = candidate[key].as_str().filter(|s| !s.trim().is_empty()) {
            return Some(u.trim().to_string());
        }
    }
    None
}

fn parse_sticker_items_from_value(raw: &Value, fallback_cate_id: i32) -> Vec<StickerItem> {
    let arr = raw["data"]["stickers"]
        .as_array()
        .or_else(|| raw["data"]["list"].as_array())
        .or_else(|| raw["data"].as_array())
        .or_else(|| raw["stickers"].as_array())
        .or_else(|| raw["list"].as_array());
    let Some(items) = arr else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(sid) = json_val_to_i32(&item["id"]).or_else(|| json_val_to_i32(&item["stickerId"]))
        else {
            continue;
        };
        let cate_id = json_val_to_i32(&item["cateId"]).unwrap_or(fallback_cate_id);
        let sticker_type = json_val_to_i32(&item["type"]).unwrap_or(1);
        let url = extract_sticker_image_url(item);
        let label = item["text"]
            .as_str()
            .or_else(|| item["name"].as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("#{sid}"));
        out.push(StickerItem {
            id: sid.to_string(),
            cate_id,
            sticker_type,
            label,
            emoji_fallback: "✨".into(),
            url,
        });
    }
    out
}

fn parse_sticker_categories_response(raw: &Value) -> Vec<StickerCategory> {
    let arr = raw["data"]["categories"]
        .as_array()
        .or_else(|| raw["data"]["cates"].as_array())
        .or_else(|| raw["data"]["list"].as_array())
        .or_else(|| raw["data"].as_array());
    let Some(list) = arr else {
        return Vec::new();
    };
    let mut cats = Vec::new();
    for entry in list {
        let Some(cid) = json_val_to_i32(&entry["id"]).or_else(|| json_val_to_i32(&entry["cateId"]))
        else {
            continue;
        };
        let name = entry["name"]
            .as_str()
            .or_else(|| entry["cateName"].as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Pack #{cid}"));
        let stickers = parse_sticker_items_from_value(entry, cid);
        cats.push(StickerCategory {
            id: cid,
            name,
            stickers,
        });
    }
    cats
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "zalo_rust_app_{label}_{}_{}",
                std::process::id(),
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            let _ = std::fs::create_dir_all(&dir);
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_repro_initial_cloud_tab_selects_cloud_conversation() {
        let dir = TempDirGuard::new("tab_cloud");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        engine.enter_demo_workspace().unwrap();
        let expected_cloud_id = engine.cloud_conversation_id();
        assert_ne!(
            engine.active_conv_id.as_deref(),
            Some(expected_cloud_id.as_str()),
            "demo workspace starts on first chat, not Cloud"
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Cloud,
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            app.engine.active_conv_id.as_deref(),
            Some(expected_cloud_id.as_str()),
            "--tab cloud must select Cloud conversation at startup"
        );
    }

    #[test]
    fn test_repro_build_seen_v2_payload_uses_msginfos_and_skips_cloud() {
        let msg = Message {
            msg_id: "888001".into(),
            cli_msg_id: "1700000000555".into(),
            conv_id: "u_peer".into(),
            from_uid: "u_peer".into(),
            sender_name: "Peer".into(),
            msg_type: msg_type::TEXT,
            content: "hello".into(),
            timestamp_ms: 1_700_000_000_555,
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
        };

        assert!(
            build_seen_v2_payload("s2m_1", false, true, "u_me", &msg).is_none(),
            "send_seen_v2 must skip Cloud conversations"
        );

        let one_to_one = build_seen_v2_payload("u_peer", false, false, "u_me", &msg)
            .expect("1:1 seen payload");
        let infos_str = one_to_one["msgInfos"]
            .as_str()
            .expect("1:1 payload must contain JSON string msgInfos");
        let inner: Value = serde_json::from_str(infos_str).unwrap();
        assert_eq!(inner["senderId"], "u_peer");
        assert_eq!(inner["data"][0]["cmi"], "1700000000555");
        assert_eq!(inner["data"][0]["gmi"], "888001");
        assert_eq!(inner["data"][0]["si"], "u_peer");
        assert_eq!(inner["data"][0]["di"], "u_me");
        assert_eq!(inner["data"][0]["mt"], "1");
        assert_eq!(inner["data"][0]["st"], 0);
        assert_eq!(inner["data"][0]["at"], 0);
        assert_eq!(inner["data"][0]["cmd"], 0);
        assert_eq!(inner["data"][0]["ts"], 1_700_000_000_555_i64);

        let group = build_seen_v2_payload("g777888", true, false, "u_me", &msg)
            .expect("group seen payload");
        let g_str = group["msgInfos"]
            .as_str()
            .expect("group payload must contain JSON string msgInfos");
        let g_inner: Value = serde_json::from_str(g_str).unwrap();
        assert_eq!(g_inner["grid"], "777888");
        assert_eq!(g_inner["data"][0]["di"], "777888");
    }

    #[test]
    fn test_repro_parse_api_error_code_and_emit_live_send_result_failures() {
        assert_eq!(parse_api_error_code(&json!({ "error_code": 0 })), 0);
        assert_eq!(parse_api_error_code(&json!({ "error_code": "0" })), 0);
        assert_eq!(parse_api_error_code(&json!({ "error_code": "215" })), 215);
        assert_eq!(parse_api_error_code(&json!({ "data": {} })), -1);

        let (tx, mut rx) = mpsc::unbounded_channel();
        emit_live_send_result(
            &tx,
            "u_1".into(),
            "m_str".into(),
            Ok(json!({ "error_code": "215", "error_message": "Rate limited" })),
        );
        match rx.try_recv() {
            Ok(AsyncEvent::MessageSendFailed { conv_id, msg_id, reason }) => {
                assert_eq!(conv_id, "u_1");
                assert_eq!(msg_id, "m_str");
                assert!(
                    reason.contains("error_code=215"),
                    "expected error_code=215 in reason, got: {reason}"
                );
            }
            _ => panic!("string error_code \"215\" must emit MessageSendFailed"),
        }

        emit_live_send_result(
            &tx,
            "u_1".into(),
            "m_missing".into(),
            Ok(json!({ "data": { "msgId": "999" } })),
        );
        match rx.try_recv() {
            Ok(AsyncEvent::MessageSendFailed { msg_id, reason, .. }) => {
                assert_eq!(msg_id, "m_missing");
                assert!(
                    reason.contains("error_code=-1"),
                    "expected error_code=-1 in reason, got: {reason}"
                );
            }
            _ => panic!("missing error_code must emit MessageSendFailed"),
        }

        emit_live_send_result(
            &tx,
            "u_1".into(),
            "m_num".into(),
            Ok(json!({ "error_code": 500, "error_message": "Server busy" })),
        );
        match rx.try_recv() {
            Ok(AsyncEvent::MessageSendFailed { reason, .. }) => {
                assert!(
                    reason.contains("error_code=500"),
                    "expected error_code=500 in reason, got: {reason}"
                );
            }
            _ => panic!("numeric non-zero error_code must emit MessageSendFailed"),
        }
    }

    #[test]
    fn test_repro_classify_retry_kind_routes_non_text_messages() {
        let make_msg = |mtype: i32| Message {
            msg_id: "m1".into(),
            cli_msg_id: "1".into(),
            conv_id: "u1".into(),
            from_uid: "u_me".into(),
            sender_name: "Me".into(),
            msg_type: mtype,
            content: String::new(),
            timestamp_ms: 1,
            status: msg_type::STATUS_FAIL,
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
        };

        assert_eq!(classify_retry_kind(&make_msg(msg_type::PHOTO)), RetrySendKind::Photo);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::DOODLE)), RetrySendKind::Photo);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::PHOTO_2)), RetrySendKind::Photo);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::FILE)), RetrySendKind::File);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::VOICE)), RetrySendKind::Voice);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::GIF)), RetrySendKind::Gif);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::STICKER)), RetrySendKind::Sticker);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::STICKER_2)), RetrySendKind::Sticker);
        assert_eq!(classify_retry_kind(&make_msg(msg_type::TEXT)), RetrySendKind::Text);
    }

    #[test]
    fn test_repro_select_visible_sidebar_conversations_keeps_active_and_bounds_stubs() {
        let make_conv = |id: &str, pinned: bool, is_cloud: bool, ts: i64, preview: &str, unread: u32, draft: &str| {
            Conversation {
                id: id.into(),
                title: id.into(),
                avatar_url: String::new(),
                is_group: false,
                is_cloud,
                is_online: false,
                pinned,
                muted: false,
                archived: false,
                e2ee_enabled: false,
                unread_count: unread,
                label_id: None,
                last_message_preview: preview.into(),
                last_message_sender: String::new(),
                last_message_time_ms: ts,
                pinned_msg_id: None,
                typing_users: vec![],
                draft_text: draft.into(),
                auto_delete_ttl_secs: 0,
            }
        };

        let mut convs = Vec::new();
        for i in 0..30 {
            convs.push(make_conv(&format!("stub_early_{i:02}"), false, false, 0, "", 0, ""));
        }
        convs.push(make_conv("cloud", false, true, 0, "", 0, ""));
        convs.push(make_conv("pinned", true, false, 0, "", 0, ""));
        convs.push(make_conv("unread", false, false, 0, "", 2, ""));
        convs.push(make_conv("draft", false, false, 0, "", 0, "hello draft"));
        for i in 0..46 {
            convs.push(make_conv(
                &format!("active_{i:02}"),
                false,
                false,
                1_700_000_000_000 + i,
                "hi",
                0,
                "",
            ));
        }
        for i in 30..120 {
            convs.push(make_conv(&format!("stub_late_{i:03}"), false, false, 0, "", 0, ""));
        }

        let (visible, hidden_stubs) = select_visible_sidebar_conversations(
            &convs,
            &HashMap::new(),
            ConversationFilter::All,
            false,
            40,
        );
        assert_eq!(hidden_stubs, 80, "120 stubs with cap 40 must hide 80 stubs");
        assert_eq!(visible.len(), 90, "50 active + 40 stubs must be visible");
        assert!(
            visible.iter().take(50).all(|c| {
                c.is_cloud
                    || c.pinned
                    || c.last_message_time_ms > 0
                    || !c.last_message_preview.is_empty()
                    || !c.draft_text.trim().is_empty()
                    || c.unread_count > 0
            }),
            "all 50 active conversations must appear before zero-activity stubs"
        );
    }

    #[test]
    fn test_repro_avatar_cache_capacity_and_deterministic_disk_path() {
        assert!(
            AVATAR_CACHE_MAX >= 512,
            "AVATAR_CACHE_MAX must be >= 512 to prevent sidebar/contacts avatar churn, got {AVATAR_CACHE_MAX}"
        );

        let mut cache = LruBitmapCache::with_byte_budget(AVATAR_CACHE_MAX, AVATAR_CACHE_MAX_BYTES);
        for i in 0..512 {
            let bmp = Bitmap::from_rgba(1, 1, vec![255, 0, 0, 255]).unwrap();
            cache.insert(format!("https://ava.example/{i}.jpg"), bmp);
        }
        assert!(
            cache.get("https://ava.example/0.jpg").is_some(),
            "avatar cache must retain at least 512 avatars without eviction"
        );

        let base = Path::new("/tmp/zalo-cache-test");
        let url_a = "https://s120-ava-talk.zadn.vn/avatar_a.jpg";
        let url_b = "https://s120-ava-talk.zadn.vn/avatar_b.jpg";
        let path_a1 = avatar_disk_cache_path(base, url_a);
        let path_a2 = avatar_disk_cache_path(base, "  https://s120-ava-talk.zadn.vn/avatar_a.jpg  ");
        let path_b = avatar_disk_cache_path(base, url_b);
        assert_eq!(path_a1, path_a2, "avatar disk path must be deterministic and trim whitespace");
        assert_ne!(path_a1, path_b, "distinct avatar URLs must map to distinct cache files");
        assert!(
            path_a1.starts_with(base.join("cache").join("avatars")),
            "avatar disk path must live under data_dir/cache/avatars, got {}",
            path_a1.display()
        );
        let fname = path_a1.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        assert!(
            fname.len() == 36 && fname.ends_with(".bin"),
            "avatar cache filename must be <32-hex>.bin, got {fname}"
        );
    }

    #[test]
    fn test_avatar_cache_isolated_from_thumb_cache_overflow() {
        let dir = TempDirGuard::new("ava_iso");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        engine.enter_demo_workspace().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );

        let ava_key = "https://ava.example/friend.jpg".to_string();
        app.avatar_cache
            .insert(ava_key.clone(), Bitmap::from_rgba(1, 1, vec![10, 20, 30, 255]).unwrap());
        for i in 0..(THUMB_CACHE_MAX + 64) {
            app.thumb_cache.insert(
                format!("https://photo.example/{i}.jpg"),
                Bitmap::from_rgba(1, 1, vec![200, 100, 50, 255]).unwrap(),
            );
        }
        assert!(
            app.avatar_cache.get(&ava_key).is_some(),
            "overflowing thumb_cache must never evict cached avatars"
        );
    }

    #[test]
    fn test_resolve_live_target_conv_id_substitutes_send2me_id_or_errors() {
        let dir = TempDirGuard::new("s2m_resolve");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );

        assert!(app.resolve_live_target_conv_id("cloud_of_me").is_err());
        app.engine.session_meta.send2me_id = Some("99887766".into());
        assert_eq!(
            app.resolve_live_target_conv_id("cloud_of_me").unwrap(),
            "99887766"
        );
        assert_eq!(
            app.resolve_live_target_conv_id("g12345").unwrap(),
            "g12345"
        );
    }

    #[test]
    fn test_build_stale_group_ver_batches_requests_zero_and_splits_profiles_safely() {
        let mut server = HashMap::new();
        for i in 0..75 {
            server.insert(format!("{i:04}"), 50 + i);
        }
        server.insert("9999".into(), 10);

        let mut local = HashMap::new();
        local.insert(
            "9999".into(),
            LocalGroupHydration {
                version: 10,
                name: "Hydrated Team".into(),
                members_hydrated: true,
            },
        );
        local.insert(
            "0000".into(),
            LocalGroupHydration {
                version: 50,
                name: "Nhóm Zalo #0000".into(),
                members_hydrated: true,
            },
        );
        local.insert(
            "0001".into(),
            LocalGroupHydration {
                version: 49,
                name: "Older Team".into(),
                members_hydrated: true,
            },
        );

        let batches = build_stale_group_ver_batches(&server, &local, 50);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), 50);
        assert_eq!(batches[1].len(), 25);
        for batch in &batches {
            assert!(!batch.contains_key("9999"), "up-to-date non-placeholder group skipped");
            for (&ver, gid) in batch.values().zip(batch.keys()) {
                assert_eq!(ver, 0, "stale group {gid} must request version 0, never server_ver");
            }
        }

        let details = json!({
            "data": {
                "gridInfoMap": {
                    "100": { "memVerList": ["u1_1", "u2_3"] },
                    "200": { "memVerList": ["u3_2"] }
                }
            }
        });
        let mut seen = HashSet::new();
        let mut tokens = Vec::new();
        let mut uid_to_groups = HashMap::new();
        collect_group_mem_ver_tokens(
            &details,
            &HashSet::new(),
            400,
            &mut seen,
            &mut tokens,
            &mut uid_to_groups,
        );
        assert_eq!(tokens, vec!["u1_0", "u2_0", "u3_0"]);

        let raw_profiles = json!({
            "data": {
                "profiles": {
                    "u1": { "id": "u1", "dName": "An" },
                    "u2": { "id": "u2", "dName": "Bình" },
                    "u3": { "id": "u3", "dName": "Chi" }
                }
            }
        });
        let split = split_profiles_by_group(&raw_profiles, &uid_to_groups);
        assert_eq!(split.len(), 2);
        let g100 = split.iter().find(|(g, _)| g == "100").unwrap();
        assert!(g100.1["data"]["profiles"].get("u1").is_some());
        assert!(g100.1["data"]["profiles"].get("u2").is_some());
        assert!(g100.1["data"]["profiles"].get("u3").is_none());
        let g200 = split.iter().find(|(g, _)| g == "200").unwrap();
        assert!(g200.1["data"]["profiles"].get("u3").is_some());
        assert!(g200.1["data"]["profiles"].get("u1").is_none());
    }

    #[test]
    fn test_repro_collect_group_mem_ver_tokens_emits_zero_ver_and_prioritizes_per_group_fairness() {
        let group_a: Vec<String> = (0..20).map(|i| format!("a{i}_{}", i + 5)).collect();
        let group_b: Vec<String> = (0..5).map(|i| format!("b{i}_{}", i + 7)).collect();
        let details = json!({
            "data": {
                "gridInfoMap": {
                    "100": { "memVerList": group_a },
                    "200": { "memVerList": group_b }
                }
            }
        });
        let mut seen = HashSet::new();
        let mut tokens = Vec::new();
        let mut uid_to_groups = HashMap::new();
        let cached = HashSet::from(["a0".to_string()]);
        collect_group_mem_ver_tokens(
            &details,
            &cached,
            10,
            &mut seen,
            &mut tokens,
            &mut uid_to_groups,
        );

        assert_eq!(tokens.len(), 10);
        assert!(
            !tokens.iter().any(|t| t == "a0_0"),
            "already-cached member UIDs must be skipped from token budget"
        );
        assert!(
            tokens.iter().all(|t| t.ends_with("_0")),
            "all member profile tokens must request version 0, got: {tokens:?}"
        );
        for i in 0..4 {
            let expected = format!("b{i}_0");
            assert!(
                tokens.contains(&expected),
                "group 200 top-4 member {expected} must be prioritized fairly, got: {tokens:?}"
            );
        }
    }

    #[test]
    fn test_repro_stale_group_batches_hydrates_placeholder_empty_and_uid_only_members() {
        let make_group = |id: &str, name: &str, members: Vec<GroupMember>| Group {
            group_id: id.into(),
            name: name.into(),
            avatar_url: String::new(),
            description: String::new(),
            creator_id: String::new(),
            member_count: members.len(),
            members,
            invite_link: None,
            version: 10,
            visibility: 0,
            is_e2ee: false,
        };

        let empty_mems = make_group("g100", "Real Team", vec![]);
        let uid_only_mems = make_group(
            "g200",
            "Nhóm (2 thành viên)",
            vec![
                GroupMember {
                    user_id: "111222".into(),
                    display_name: "111222".into(),
                    avatar_url: String::new(),
                    is_admin: false,
                    is_creator: false,
                    is_online: false,
                },
                GroupMember {
                    user_id: "333444".into(),
                    display_name: "333444".into(),
                    avatar_url: String::new(),
                    is_admin: false,
                    is_creator: false,
                    is_online: false,
                },
            ],
        );
        let hydrated = make_group(
            "g300",
            "Rust Team",
            vec![GroupMember {
                user_id: "555666".into(),
                display_name: "Minh Anh".into(),
                avatar_url: String::new(),
                is_admin: true,
                is_creator: true,
                is_online: false,
            }],
        );

        assert!(LocalGroupHydration::from_group(&empty_mems).needs_hydration(10));
        assert!(LocalGroupHydration::from_group(&uid_only_mems).needs_hydration(10));
        assert!(!LocalGroupHydration::from_group(&hydrated).needs_hydration(10));

        let server = HashMap::from([
            ("100".to_string(), 10i64),
            ("200".to_string(), 10i64),
            ("300".to_string(), 10i64),
        ]);
        let local = HashMap::from([
            ("100".to_string(), LocalGroupHydration::from_group(&empty_mems)),
            ("200".to_string(), LocalGroupHydration::from_group(&uid_only_mems)),
            ("300".to_string(), LocalGroupHydration::from_group(&hydrated)),
        ]);
        let batches = build_stale_group_ver_batches(&server, &local, 50);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].get("100"), Some(&0));
        assert_eq!(batches[0].get("200"), Some(&0));
        assert!(!batches[0].contains_key("300"));
    }

    #[test]
    fn test_repro_first_non_empty_str_and_empty_string_shadowing_in_friend_requests_and_send() {
        let sample = json!({
            "displayName": "",
            "zaloName": "Trần Bình",
            "avatar": "   ",
            "avt": "https://ava.example/binh.jpg"
        });
        assert_eq!(
            first_non_empty_str(&sample, &["displayName", "zaloName"]),
            Some("Trần Bình")
        );
        assert_eq!(
            first_non_empty_str(&sample, &["avatar", "avt"]),
            Some("https://ava.example/binh.jpg")
        );

        let dir = TempDirGuard::new("freq_shadow");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );
        app.ingest_friend_requests_value(
            &json!({
                "data": {
                    "recommItems": [{
                        "recommType": 2,
                        "dataInfo": {
                            "userId": "u_binh",
                            "displayName": "",
                            "zaloName": "Trần Bình",
                            "avatar": "",
                            "avt": "https://ava.example/binh.jpg",
                            "fReqMessage": "",
                            "message": "Chào bạn"
                        }
                    }]
                }
            }),
            true,
        );
        let req = app
            .engine
            .friend_requests
            .iter()
            .find(|r| r.user_id == "u_binh")
            .expect("ingested friend request");
        assert_eq!(req.display_name, "Trần Bình");
        assert_eq!(req.avatar_url, "https://ava.example/binh.jpg");
        assert_eq!(req.message, "Chào bạn");

        let (tx, mut rx) = mpsc::unbounded_channel();
        emit_live_send_result(
            &tx,
            "u_1".into(),
            "m_err".into(),
            Ok(json!({
                "error_code": 215,
                "error_message": "",
                "error_message_localize": "Bạn không thể gửi tin nhắn"
            })),
        );
        match rx.try_recv() {
            Ok(AsyncEvent::MessageSendFailed { reason, .. }) => {
                assert!(
                    reason.contains("Bạn không thể gửi tin nhắn"),
                    "localized error must not be shadowed by empty error_message, got: {reason}"
                );
            }
            _ => panic!("expected MessageSendFailed"),
        }

        emit_live_send_result(
            &tx,
            "u_1".into(),
            "m_global".into(),
            Ok(json!({ "error_code": 0, "data": { "globalMsgId": 987654321_i64 } })),
        );
        match rx.try_recv() {
            Ok(AsyncEvent::MessageSendConfirmed { server_msg_id, .. }) => {
                assert_eq!(server_msg_id, "987654321");
            }
            _ => panic!("data.globalMsgId must emit MessageSendConfirmed"),
        }

        emit_live_send_result(
            &tx,
            "u_1".into(),
            "m_snake".into(),
            Ok(json!({ "error_code": 0, "data": { "msg_id": "555666" } })),
        );
        match rx.try_recv() {
            Ok(AsyncEvent::MessageSendConfirmed { server_msg_id, .. }) => {
                assert_eq!(server_msg_id, "555666");
            }
            _ => panic!("data.msg_id must emit MessageSendConfirmed"),
        }
    }

    #[test]
    fn test_repro_pinned_conv_wire_id_prefixes_one_to_one_with_u() {
        assert_eq!(format_pinned_conv_wire_id("123456", false), "u123456");
        assert_eq!(format_pinned_conv_wire_id("u123456", false), "u123456");
        assert_eq!(format_pinned_conv_wire_id("g98765", true), "g98765");
        assert_eq!(format_pinned_conv_wire_id("98765", true), "g98765");
    }

    #[test]
    fn test_repro_avatar_cache_capacity_4096_protocol_relative_url_and_backoff() {
        assert!(
            AVATAR_CACHE_MAX >= 4096,
            "AVATAR_CACHE_MAX must be >= 4096, got {AVATAR_CACHE_MAX}"
        );
        assert_eq!(
            normalize_remote_media_url("//s120-ava-talk.zadn.vn/a.jpg"),
            Some("https://s120-ava-talk.zadn.vn/a.jpg".to_string())
        );
        assert_eq!(
            normalize_remote_media_url("https://s120-ava-talk.zadn.vn/b.jpg"),
            Some("https://s120-ava-talk.zadn.vn/b.jpg".to_string())
        );
        assert_eq!(normalize_remote_media_url("   "), None);

        assert_eq!(image_retry_delay(1), Some(Duration::from_secs(15)));
        assert_eq!(image_retry_delay(2), Some(Duration::from_secs(60)));
        assert_eq!(image_retry_delay(3), Some(Duration::from_secs(300)));
        assert_eq!(image_retry_delay(4), None);

        let now = Instant::now();
        let mut failed = HashMap::new();
        failed.insert("https://dead.example/x.jpg".to_string(), (now - Duration::from_secs(3600), 4));
        assert!(
            should_skip_failed_image(&failed, "https://dead.example/x.jpg", now),
            "permanently failed URL (>3 failures) must never retry again in session"
        );
    }

    #[test]
    fn test_repro_group_composite_avatar_caches_from_member_avatars() {
        let dir = TempDirGuard::new("grp_comp");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );

        let mut members = Vec::new();
        for (i, rgb) in [
            [220u8, 40, 40],
            [40, 220, 40],
            [40, 40, 220],
            [220, 220, 40],
        ]
        .iter()
        .enumerate()
        {
            let url = format!("https://ava.example/m{i}.jpg");
            let mut rgba = vec![0u8; (96 * 96 * 4) as usize];
            for px in rgba.chunks_exact_mut(4) {
                px.copy_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
            }
            let arc: Arc<[u8]> = rgba.into();
            let bmp = Bitmap::from_rgba(96, 96, Arc::clone(&arc)).unwrap();
            app.avatar_cache.insert_with_rgba(url.clone(), bmp, arc, 96, 96);
            members.push(GroupMember {
                user_id: format!("u{i}"),
                display_name: format!("Member {i}"),
                avatar_url: url,
                is_admin: false,
                is_creator: i == 0,
                is_online: false,
            });
        }
        app.engine.groups.push(Group {
            group_id: "g_comp".into(),
            name: "No Avatar Group".into(),
            avatar_url: String::new(),
            description: String::new(),
            creator_id: "u0".into(),
            member_count: 4,
            members,
            invite_link: None,
            version: 1,
            visibility: 0,
            is_e2ee: false,
        });

        let bmp = app
            .build_group_composite_avatar("g_comp")
            .expect("composite group avatar must be built from cached member avatars");
        assert_eq!(bmp.size(), (96, 96));
    }

    #[test]
    fn test_repro_sync_honesty_toasts_and_preload_thread_ids_from_sqlite() {
        let both_failed = format_live_sync_loaded_toast(false, false, 0, 0, Language::Vietnamese);
        assert_eq!(
            both_failed.as_ref().map(|(_, k)| *k),
            Some(SyncToastKind::Error),
            "total sync failure must emit Error toast, never green 0 friends & 0 groups"
        );
        assert!(
            format_live_sync_loaded_toast(true, true, 0, 0, Language::Vietnamese).is_none(),
            "0 friends & 0 groups must not emit misleading green toast"
        );

        let partial = format_sync_completed_toast(10, 2, true, "done", Language::English);
        assert_eq!(partial.as_ref().map(|(_, k)| *k), Some(SyncToastKind::Warning));
        let all_fail = format_sync_completed_toast(0, 5, false, "err", Language::English);
        assert_eq!(all_fail.as_ref().map(|(_, k)| *k), Some(SyncToastKind::Error));
        let manual_ok = format_sync_completed_toast(12, 0, true, "Sync complete", Language::English);
        assert_eq!(manual_ok.as_ref().map(|(_, k)| *k), Some(SyncToastKind::Success));

        let convs = vec![
            Conversation {
                id: "u_db_only".into(),
                title: "DB Only".into(),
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
            },
            Conversation {
                id: "g888002".into(),
                title: "DB Group".into(),
                avatar_url: String::new(),
                is_group: true,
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
            },
        ];
        let db_latest = vec![
            ("u_db_only".into(), "777001".into()),
            ("g888002".into(), "888002".into()),
            ("cloud_of_me".into(), "999003".into()),
            ("u_local_only".into(), "local_temp_1".into()),
        ];
        let map = build_preload_thread_msg_ids(&convs, &db_latest, &HashMap::new());
        assert_eq!(map.get("u_db_only_0").map(String::as_str), Some("777001"));
        assert_eq!(map.get("888002_1").map(String::as_str), Some("888002"));
        assert!(!map.contains_key("cloud_of_me_0"));
        assert!(!map.contains_key("u_local_only_0"));
    }

    #[test]
    fn test_repro_conv_filter_change_resets_sidebar_stub_limit() {
        let dir = TempDirGuard::new("filter_reset");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );
        app.sidebar_stub_limit = 160;
        app.set_conv_filter(ConversationFilter::Groups);
        assert_eq!(app.sidebar_stub_limit, 40);
    }

    #[test]
    fn test_repro_group_visibility_lookup_and_wake_coalescing() {
        let dir = TempDirGuard::new("vis_wake");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );
        app.engine.groups.push(Group {
            group_id: "g_vis".into(),
            name: "Hidden History Group".into(),
            avatar_url: String::new(),
            description: String::new(),
            creator_id: "u1".into(),
            member_count: 2,
            members: vec![],
            invite_link: None,
            version: 1,
            visibility: 1,
            is_e2ee: false,
        });
        assert_eq!(app.group_visibility_for("g_vis"), 1);
        assert_eq!(app.group_visibility_for("g_unknown"), 0);

        let pending = AtomicBool::new(false);
        assert!(claim_coalesced_wake(&pending));
        assert!(!claim_coalesced_wake(&pending));
        pending.store(false, Ordering::Release);
        assert!(claim_coalesced_wake(&pending));
    }

    #[test]
    fn test_repro_unit2_live_sync_and_mobile_wakeup_zero_404_on_retired_routes() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use zalo_protocol::crypto::ZpwSekCipher;
        use zalo_protocol::endpoints::ServiceEndpoints;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let enk_b64 = B64.encode([0x5Au8; 32]);
        let cipher_srv = ZpwSekCipher::from_base64(&enk_b64).unwrap();
        let recorded_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_http = recorded_paths.clone();

        let (http_base, http_srv) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let rec = rec_http.clone();
                    let cipher = cipher_srv.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 16384];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req_text = String::from_utf8_lossy(&buf[..n]);
                        let target = req_text
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let path = target.split('?').next().unwrap_or("").to_string();
                        rec.lock().unwrap().push(path.clone());

                        if path == "/api/social/friend/onlines"
                            || path == "/api/transfer-sync-v2/request-sync"
                        {
                            let body = r#"{"error_code":404,"error_message":"Retired"}"#;
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            return;
                        }

                        let resp_body = if path == "/api/login/getServerInfo" {
                            json!({
                                "error_code": 0,
                                "data": {
                                    "settings": { "features": {} }
                                }
                            })
                            .to_string()
                        } else {
                            let inner = match path.as_str() {
                                "/api/social/profile/me" => json!({
                                    "error_code": 0,
                                    "data": { "userId": "222135", "displayName": "Test User" }
                                }),
                                "/api/social/friend/getfriends" => json!({
                                    "error_code": 0,
                                    "data": []
                                }),
                                "/api/group/getlg/v4" => json!({
                                    "error_code": 0,
                                    "data": { "gridVerMap": {} }
                                }),
                                "/api/message/sticker/category/list/v2" => json!({
                                    "error_code": 0,
                                    "data": []
                                }),
                                _ => json!({
                                    "error_code": 0,
                                    "data": {}
                                }),
                            };
                            let ct = cipher.encode_aes(&inner.to_string()).unwrap();
                            json!({ "error_code": 0, "data": ct }).to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            (base, task)
        });

        let dir = TempDirGuard::new("unit2_zero_404_sync");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;

        let mut ep = ServiceEndpoints::for_domain("zalo.me");
        ep.auth = http_base.clone();
        ep.chat = http_base.clone();
        ep.group = http_base.clone();
        ep.group_poll = http_base.clone();
        ep.friend = http_base.clone();
        ep.profile = http_base.clone();
        ep.sticker = http_base.clone();
        ep.file = http_base.clone();
        ep.media_store = http_base.clone();
        ep.voice_call = http_base.clone();
        ep.conversation = http_base.clone();
        ep.group_board = http_base.clone();
        ep.board = http_base.clone();
        ep.label = http_base.clone();
        ep.alias = http_base.clone();
        ep.lan_friend = http_base.clone();
        ep.cloud = http_base.clone();
        ep.reaction = http_base.clone();
        ep.quick_message = http_base.clone();
        ep.send_to_me_media = http_base.clone();

        let session = LoginSession {
            uid: "222135".into(),
            zpw_sek: "sek_sync_test".into(),
            zpw_enk: enk_b64,
            dkey: None,
            imei: "imei-sync-test".into(),
            domain: "zalo.me".into(),
            cookies: HashMap::from([("zpw_sek".into(), "sek_sync_test".into())]),
            endpoints: ep,
            profile: UserProfile {
                uid: "222135".into(),
                display_name: "Test User".into(),
                zalo_name: "Test User".into(),
                phone: String::new(),
                avatar_url: String::new(),
                cover_url: String::new(),
                status_text: String::new(),
                gender: 0,
                dob: String::new(),
                is_online: true,
                last_seen_ms: 0,
            },
            is_demo: false,
        };
        engine.activate_live_session(session, None).unwrap();

        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );

        assert!(
            !app.trigger_mobile_sync_wakeup(),
            "trigger_mobile_sync_wakeup must return false when WS is not connected"
        );
        assert!(app.trigger_live_message_sync(Waker::new(|| {}), true));

        let mut completed: Option<(String, usize, usize)> = None;
        for _ in 0..120 {
            while let Ok(ev) = app.async_rx.try_recv() {
                if let AsyncEvent::SyncCompleted {
                    summary,
                    succeeded,
                    failed,
                    ..
                } = ev
                {
                    completed = Some((summary, succeeded, failed));
                }
            }
            if completed.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        std::thread::sleep(Duration::from_millis(120));
        http_srv.abort();

        let (summary, succeeded, failed) =
            completed.expect("trigger_live_message_sync must emit AsyncEvent::SyncCompleted");
        assert_eq!(
            failed, 0,
            "live message sync must complete with 0 failed endpoints; summary={summary}"
        );
        assert!(succeeded > 0, "expected active sync calls to succeed");
        assert!(
            summary.contains("Đồng bộ hoàn tất") || summary.contains("Sync complete"),
            "expected complete sync summary, got: {summary}"
        );

        let paths = recorded_paths.lock().unwrap().clone();
        assert!(
            !paths.iter().any(|p| p == "/api/social/friend/onlines"),
            "live sync must NEVER call retired /api/social/friend/onlines; paths={paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p == "/api/transfer-sync-v2/request-sync"),
            "mobile sync wakeup must NEVER call retired HTTP /api/transfer-sync-v2/request-sync; paths={paths:?}"
        );
    }

    #[test]
    fn test_lru_bitmap_cache_byte_budget_evicts_oldest_and_bounds_memory() {
        const MB: usize = 1024 * 1024;
        let mut cache = LruBitmapCache::with_byte_budget(128, 4 * MB);
        for i in 0..8 {
            let bmp = Bitmap::from_rgba(512, 512, vec![i as u8; MB]).unwrap();
            cache.insert(format!("img_{i}"), bmp);
        }

        assert!(
            cache.total_bytes() <= 4 * MB,
            "byte-bounded cache must stay <= 4 MiB, got {}",
            cache.total_bytes()
        );
        assert_eq!(cache.total_bytes(), 4 * MB);
        for i in 0..4 {
            assert!(
                cache.get(&format!("img_{i}")).is_none(),
                "oldest entry img_{i} must be evicted under 4 MiB cap"
            );
        }
        for i in 4..8 {
            assert!(
                cache.get(&format!("img_{i}")).is_some(),
                "newest entry img_{i} must remain cached under 4 MiB cap"
            );
        }
    }

    #[test]
    fn test_conv_ui_cache_and_friend_avatar_cache_hit_and_invalidate_on_rev_or_conv_switch() {
        let dir = TempDirGuard::new("conv_ui_cache");
        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        engine.enter_demo_workspace().unwrap();

        let conv_ids: Vec<String> = engine
            .conversations
            .iter()
            .take(2)
            .map(|c| c.id.clone())
            .collect();
        assert!(conv_ids.len() >= 2, "demo workspace must have >= 2 conversations");
        let c1 = conv_ids[0].clone();
        let c2 = conv_ids[1].clone();
        let pin_target_id = engine
            .messages_by_conv
            .get(&c1)
            .and_then(|msgs| msgs.iter().find(|m| !m.is_pinned))
            .map(|m| m.msg_id.clone())
            .expect("first demo conversation must have at least one unpinned message");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );

        let q1 = app.cached_conv_ui(&c1).query_count;
        let q2 = app.cached_conv_ui(&c1).query_count;
        assert_eq!(q1, 1, "first cached_conv_ui call must query SQLite once");
        assert_eq!(
            q2, 1,
            "second cached_conv_ui call with unchanged (conv_id, data_rev) must hit cache without re-querying SQLite"
        );

        app.engine.toggle_pin_message(&c1, &pin_target_id);
        let cache_after_pin = app.cached_conv_ui(&c1);
        assert_eq!(
            cache_after_pin.query_count, 2,
            "pinning a message must invalidate ConvUiCache"
        );
        assert!(
            cache_after_pin
                .pinned_msgs
                .iter()
                .any(|m| m.msg_id == pin_target_id),
            "refreshed ConvUiCache must immediately reflect newly pinned message"
        );

        let poll = Poll {
            id: "poll_cache_test".into(),
            conv_id: c1.clone(),
            question: "Cache invalidation?".into(),
            creator_id: "u1".into(),
            creator_name: "Test".into(),
            options: vec![PollOption {
                id: "o1".into(),
                text: "Yes".into(),
                voter_ids: vec![],
            }],
            allow_multi_choice: false,
            anonymous: false,
            closed: false,
            created_ms: 1_700_000_000_000,
            expire_ms: None,
        };
        app.engine.storage.upsert_poll(&poll).unwrap();
        let cache_after_poll = app.cached_conv_ui(&c1);
        assert_eq!(
            cache_after_poll.query_count, 3,
            "upserting a poll must invalidate ConvUiCache"
        );
        assert!(
            cache_after_poll.polls.iter().any(|p| p.id == "poll_cache_test"),
            "refreshed ConvUiCache must immediately include newly upserted poll"
        );

        let media_msg = Message {
            msg_id: "m_cache_media".into(),
            cli_msg_id: "cli_cache_media".into(),
            conv_id: c1.clone(),
            from_uid: "u1".into(),
            sender_name: "Test".into(),
            msg_type: zalo_protocol::constants::msg_type::PHOTO,
            content: String::new(),
            timestamp_ms: 1_700_000_001_000,
            status: zalo_protocol::constants::msg_type::STATUS_SENT,
            is_outgoing: true,
            is_recalled: false,
            is_starred: false,
            is_pinned: false,
            e2ee_status: 0,
            quote: None,
            mentions: vec![],
            reactions: vec![],
            attachment: Some(Attachment {
                id: "att_cache_media".into(),
                name: "photo.jpg".into(),
                mime_type: "image/jpeg".into(),
                size_bytes: 12345,
                local_path: None,
                url: Some("https://cdn.zalo.me/cache_media.jpg".into()),
                thumb_url: None,
                width: Some(800),
                height: Some(600),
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
        };
        app.engine.storage.upsert_message(&media_msg).unwrap();
        let cache_after_media = app.cached_conv_ui(&c1);
        assert_eq!(
            cache_after_media.query_count, 4,
            "upserting a media message must invalidate ConvUiCache"
        );
        assert!(
            cache_after_media
                .mfl
                .media
                .iter()
                .any(|img| img.media_id == "att_cache_media"),
            "refreshed ConvUiCache must immediately include newly upserted media in mfl"
        );

        let cache_c2 = app.cached_conv_ui(&c2);
        assert_eq!(
            cache_c2.query_count, 5,
            "switching conv_id must refresh ConvUiCache"
        );
        assert!(
            !cache_c2.polls.iter().any(|p| p.id == "poll_cache_test"),
            "ConvUiCache for c2 must not leak c1 polls"
        );

        let _ = app.cached_friend_avatar_urls();
        let rev_before = app.friend_avatar_cache.0;
        let _ = app.cached_friend_avatar_urls();
        assert_eq!(
            app.friend_avatar_cache.0, rev_before,
            "friend_avatar_cache must stay pinned to current data_rev"
        );

        let new_friend = Friend {
            user_id: "u_cache_ava".into(),
            display_name: "Avatar Cache Test".into(),
            alias: None,
            phone: String::new(),
            avatar_url: "https://ava.example/new_friend.jpg".into(),
            status_text: String::new(),
            is_online: false,
            last_online_ms: 0,
            is_close_friend: false,
            is_blocked: false,
        };
        app.engine.storage.upsert_friend(&new_friend).unwrap();
        app.engine.friends.push(new_friend);
        let urls = app.cached_friend_avatar_urls();
        assert_eq!(
            urls.get("u_cache_ava").map(String::as_str),
            Some("https://ava.example/new_friend.jpg"),
            "friend_avatar_cache must refresh immediately after friend mutation"
        );
    }

    #[test]
    fn test_local_thumb_loads_asynchronously_and_bounded_off_ui_thread() {
        let dir = TempDirGuard::new("async_local_thumb");
        let img_path = dir.0.join("large_2400x1800.jpg");
        {
            let img = image::RgbImage::from_fn(2400, 1800, |x, y| {
                image::Rgb([(x % 256) as u8, (y % 256) as u8, 128])
            });
            let mut out = std::io::Cursor::new(Vec::new());
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 70);
            enc.encode_image(&img).unwrap();
            std::fs::write(&img_path, out.into_inner()).unwrap();
        }

        let mut engine = ZaloEngine::initialize(dir.0.clone(), None).unwrap();
        engine.suppress_os_side_effects = true;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let mut app = ZaloCpuiApp::new(
            engine,
            rt.handle().clone(),
            false,
            NavTab::Chats,
            None,
            None,
            None,
            None,
        );

        let path_str = img_path.to_string_lossy().to_string();
        assert!(
            app.get_or_load_thumb(&path_str).is_none(),
            "local disk thumbnail miss must return None immediately and decode off the UI thread"
        );
        assert!(app.inflight_images.contains(&path_str));

        let mut loaded_bmp: Option<Bitmap> = None;
        for _ in 0..100 {
            while let Ok(ev) = app.async_rx.try_recv() {
                if let AsyncEvent::RemoteImageLoaded { key, bitmap } = ev {
                    if key == path_str {
                        loaded_bmp = Some(bitmap);
                    }
                }
            }
            if loaded_bmp.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let bmp = loaded_bmp.expect("background task must emit AsyncEvent::RemoteImageLoaded");
        assert_eq!(
            bmp.size(),
            (640, 480),
            "async local thumbnail must be bounded to THUMB_MAX_EDGE (640px)"
        );
    }
}
